#pragma once
#include <filesystem>
#include <memory>
#include <optional>
#include <string>

// Windows REPL cells run in the worker through Cling's ORC JIT, set up here for JITLink and COFFPlatform with
// compiler-rt's ORC runtime and the shared MSVC runtime. Cling's own COFF default (RuntimeDyld) registers no unwind
// tables, so C++ exceptions could not pass through cell code (REPL-CLING-PORT.md).
namespace shgrep::coff_jit {

struct Options {
    std::filesystem::path orc_runtime;  // orc_rt-x86_64.lib
    std::filesystem::path vc_runtime;   // one directory with vcruntime.lib, msvcrt.lib, msvcprt.lib and ucrt.lib
    std::filesystem::path oldnames;     // the toolset's oldnames.lib: POSIX names (strdup) for CRT names (_strdup)
    std::filesystem::path zlib_dll;     // optional zlib1.dll whose C exports cells may call
    const void* bridge = nullptr;       // shgrep_cpp_bridge; also locates the compiler backend module
    // Cling's runtime prelude registers atexit-style functions through __cxa_atexit(f, arg, __dso_handle), where its
    // __dso_handle macro is the Interpreter. The worker forwards them to Interpreter::AddAtExitFunc.
    int (*cxa_atexit)(void (*)(void*), void*, void*) = nullptr;
    void (*fatal)(const char*) = nullptr;  // reports that JIT memory cannot be committed; must not return
};

// Installs the process-wide cling::JITConfiguration for the next cling::Interpreter. Throws std::runtime_error when
// an option is missing or the compiler backend module cannot be located.
void install_cling_jit(Options options);

// After the bootstrap cell: cells run their static initializers through this bootstrap function, which catches
// every C++ exception and reports it through shgrep_cell_failed. Returns 0 on success.
void set_cell_runner(int (*runner)(void (*)()));

enum class FailureKind : int { exception = 0, index_warming = 1, symbol_lookup = 2, unknown = 3 };
struct CellFailure {
    FailureKind kind = FailureKind::unknown;
    std::string type;     // type_info::name() of the exception, empty when unknown
    std::string message;
    std::string details;  // JSON text for facade errors
};
// The first exception that left a cell initializer since the last call.
std::optional<CellFailure> take_cell_failure();

// ORC reports the root cause of a failed link (for example a missing symbol or a relocation out of range) to its
// session error reporter and returns only "Failed to materialize symbols" with every dependent symbol. This puts
// the root causes collected since the last call first and shortens the dependent list.
std::string with_jit_errors(std::string error);

// Names the JIT symbol that contains address, as "<demangled name>+0x<offset> in <object>", for worker crash
// reports: JIT code lies in no module, and its frames cannot be walked from the exception filter. Empty when the
// address is in no linked symbol, or when the table is busy (the crash happened during a link).
std::string describe_jit_address(const void* address);

} // namespace shgrep::coff_jit
