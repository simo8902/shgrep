#include "repl.hpp"
#include "repl_compiler_api.hpp"
#include "repl_ipc.hpp"
#if defined(_WIN32)
#include <windows.h>
#else
#include <dlfcn.h>
#include <unistd.h>
#include <cerrno>
#include <cstring>
#include <vector>
#endif
#include <filesystem>
#include <stdexcept>
#include <string>

namespace {
shgrep::compiler_api::Entry compiler_entry() {
    // Keep the module loaded for process lifetime, including TLS notifications.
    static const auto entry = [] {
#if defined(_WIN32)
        std::wstring executable(32768, L'\0');
        const DWORD length = GetModuleFileNameW(nullptr, executable.data(), static_cast<DWORD>(executable.size()));
        if (!length || length >= executable.size())
            throw std::runtime_error("cannot locate shgrep-compiler.dll beside shgrep.exe");
        executable.resize(length);
        const auto path = std::filesystem::path(executable).parent_path() / L"shgrep-compiler.dll";
        const HMODULE module = LoadLibraryExW(path.c_str(), nullptr,
            LOAD_LIBRARY_SEARCH_DLL_LOAD_DIR | LOAD_LIBRARY_SEARCH_SYSTEM32);
        if (!module)
            throw std::runtime_error("cannot load shgrep-compiler.dll beside shgrep.exe (Windows error " +
                std::to_string(GetLastError()) + "); keep the DLL from the same build beside the executable");
        const auto address = GetProcAddress(module, shgrep::compiler_api::entry_name);
        if (!address) {
            FreeLibrary(module); // No backend operation has started.
            throw std::runtime_error("incompatible shgrep-compiler.dll: missing versioned compiler entry point");
        }
        return reinterpret_cast<shgrep::compiler_api::Entry>(address);
#else
        std::vector<char> executable(4096);
        for (;;) {
            const ssize_t length = readlink("/proc/self/exe", executable.data(), executable.size());
            if (length < 0)
                throw std::runtime_error(std::string("cannot locate shgrep executable: ") + std::strerror(errno));
            if (static_cast<size_t>(length) < executable.size()) {
                const auto path = std::filesystem::path(std::string(executable.data(),
                    static_cast<size_t>(length))).parent_path() / "libshgrep-compiler.so";
                void* module = dlopen(path.c_str(), RTLD_NOW | RTLD_LOCAL);
                if (!module)
                    throw std::runtime_error(std::string("cannot load compiler backend: ") + dlerror());
                dlerror();
                void* address = dlsym(module, shgrep::compiler_api::entry_name);
                if (const char* error = dlerror()) {
                    const std::string message = error;
                    dlclose(module);
                    throw std::runtime_error("incompatible compiler backend: " + message);
                }
                // Match Windows: retain the successful module for process lifetime.
                return reinterpret_cast<shgrep::compiler_api::Entry>(address);
            }
            if (executable.size() >= (1u << 20))
                throw std::runtime_error("shgrep executable path exceeds 1 MiB");
            executable.resize(executable.size() * 2);
        }
#endif
    }();
    return entry;
}

int invoke_compiler(uint32_t operation) {
    char error[4096]{};
    const int result = compiler_entry()(shgrep::compiler_api::version, operation, error, sizeof(error));
    error[sizeof(error) - 1] = '\0';
    if (error[0]) throw std::runtime_error(error);
    return result;
}
}

int shgrep::run_repl_worker() {
    // Loader failures must use the worker protocol, not raw text on stdout.
    try {
        return invoke_compiler(compiler_api::worker);
    } catch (const std::exception& error) {
        try {
#if defined(_WIN32)
            const auto output = GetStdHandle(STD_OUTPUT_HANDLE);
#else
            const auto output = STDOUT_FILENO;
#endif
            repl_ipc::write(output, Json::Object{
                {"kind", "fatal"}, {"ok", false}, {"error", error.what()}});
        } catch (...) {}
        return 1;
    }
}


