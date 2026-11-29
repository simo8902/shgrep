#pragma once
#if defined(__linux__)
#include "process.hpp"
#include "repl_ipc_posix.hpp"
#include <map>
#include <optional>
#include <sys/types.h>

namespace shgrep {
class PosixProcess {
    pid_t pid_ = -1;
    std::optional<uint32_t> exit_code_;
public:
    repl_ipc::Handle input, output;
    PosixProcess(const std::vector<std::string>& arguments,
                 const std::filesystem::path& directory,
                 const std::vector<std::pair<std::string, std::string>>& environment = {},
                 bool merge_stderr = false,
                 int output_descriptor = -1); // borrowed, duplicated only into child stdout/stderr
    ~PosixProcess();
    PosixProcess(const PosixProcess&) = delete;
    PosixProcess& operator=(const PosixProcess&) = delete;
    bool poll();
    void terminate() noexcept;
    std::optional<uint32_t> exit_code() const noexcept { return exit_code_; }
    pid_t pid() const noexcept { return pid_; }
};
}
#endif
