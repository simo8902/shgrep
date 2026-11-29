#if defined(__linux__)
#ifndef _GNU_SOURCE
#define _GNU_SOURCE
#endif
#include "process_posix.hpp"
#include <array>
#include <cerrno>
#include <cstring>
#include <cstdlib>
#include <fcntl.h>
#include <poll.h>
#include <signal.h>
#include <spawn.h>
#include <stdexcept>
#include <sys/wait.h>
#include <unistd.h>
extern char** environ;

namespace shgrep {
namespace {
void checked(int result, const char* operation) {
    if (result) throw std::runtime_error(std::string(operation) + ": " + std::strerror(result));
}
struct Pipe {
    repl_ipc::Handle read, write;
    Pipe() {
        int fds[2];
        if (pipe2(fds, O_CLOEXEC) != 0) checked(errno, "creating child pipe");
        read.reset(fds[0]);
        write.reset(fds[1]);
        // Keep file-action source descriptors away from stdin/stdout/stderr.
        if (read.value < 3) read = repl_ipc::duplicate(read.value, 3);
        if (write.value < 3) write = repl_ipc::duplicate(write.value, 3);
    }
};
std::string ascii(const std::wstring& text) {
    std::string result;
    for (wchar_t c : text) {
        if (c < 0 || c > 127) throw std::runtime_error("non-ASCII mandatory child environment");
        result += static_cast<char>(c);
    }
    return result;
}
uint32_t status_code(int status) {
    return WIFEXITED(status) ? static_cast<uint32_t>(WEXITSTATUS(status)) :
        static_cast<uint32_t>(128 + WTERMSIG(status));
}
}

PosixProcess::PosixProcess(const std::vector<std::string>& arguments,
    const std::filesystem::path& directory,
    const std::vector<std::pair<std::string, std::string>>& overrides, bool merge_stderr,
    int output_descriptor) {
    if (output_descriptor < -1) throw std::runtime_error("invalid child output descriptor");
    if (arguments.empty() || arguments.size() > 256 || arguments.front().empty())
        throw std::runtime_error("child process needs 1-256 command arguments");
    for (const auto& argument : arguments)
        if (argument.find('\0') != std::string::npos)
            throw std::runtime_error("NUL in command argument");
    if (directory.native().find('\0') != std::string::npos)
        throw std::runtime_error("NUL in child working directory");

    std::map<std::string, std::string> variables;
    for (char** at = environ; at && *at; ++at) {
        const std::string entry(*at);
        const auto equal = entry.find('=');
        if (equal != std::string::npos) variables[entry.substr(0, equal)] = entry.substr(equal + 1);
    }
    for (const auto& [key, value] : overrides) {
        if (key.empty() || key.find_first_of("=\0", 0, 2) != std::string::npos ||
            value.find('\0') != std::string::npos)
            throw std::runtime_error("invalid child environment variable");
        variables[key] = value;
    }
    for (const auto& [key, value] : offline_environment()) variables[ascii(key)] = ascii(value);

    // Resolve PATH before spawn: posix_spawnp searches the parent's PATH rather
    // than the supplied envp on glibc. Explicit relative paths use the child cwd.
    std::filesystem::path program(arguments.front());
    if (!program.has_parent_path()) {
        bool found = false;
        const auto path = variables.find("PATH");
        const std::string search = path == variables.end() ? "/usr/bin:/bin" : path->second;
        size_t begin = 0;
        for (;;) {
            const size_t end = search.find(':', begin);
            const auto part = search.substr(begin, end == std::string::npos ? end : end - begin);
            std::filesystem::path folder = part.empty() ? directory : std::filesystem::path(part);
            if (folder.is_relative()) folder = directory / folder;
            const auto candidate = folder / program;
            if (access(candidate.c_str(), X_OK) == 0) {
                program = candidate;
                found = true;
                break;
            }
            if (end == std::string::npos) break;
            begin = end + 1;
        }
        if (!found) throw std::runtime_error("configured executable was not found: " + arguments.front());
    } else if (program.is_relative()) {
        program = directory / program;
    }
    program = std::filesystem::absolute(program).lexically_normal();
    const std::string old_path = variables.contains("PATH") ? variables["PATH"] : "/usr/bin:/bin";
    variables["PATH"] = program.parent_path().string() + ":" + old_path;

    std::vector<std::string> environment_storage;
    for (const auto& [key, value] : variables) environment_storage.push_back(key + "=" + value);
    std::vector<char*> environment;
    for (auto& entry : environment_storage) environment.push_back(entry.data());
    environment.push_back(nullptr);
    std::vector<std::string> argument_storage = arguments;
    argument_storage.front() = program.string();
    std::vector<char*> argv;
    for (auto& argument : argument_storage) argv.push_back(argument.data());
    argv.push_back(nullptr);

    Pipe to_child, from_child;
    // Never let a file-action source alias a standard descriptor being replaced.
    repl_ipc::Handle redirected;
    if (output_descriptor >= 0) redirected = repl_ipc::duplicate(output_descriptor, 3);
    const int child_output = redirected.value >= 0 ? redirected.value : from_child.write.value;
    posix_spawn_file_actions_t actions;
    checked(posix_spawn_file_actions_init(&actions), "initializing child file actions");
    struct ActionsOwner {
        posix_spawn_file_actions_t* value;
        ~ActionsOwner() { posix_spawn_file_actions_destroy(value); }
    } actions_owner{&actions};
    checked(posix_spawn_file_actions_adddup2(&actions, to_child.read.value, STDIN_FILENO), "setting child stdin");
    checked(posix_spawn_file_actions_adddup2(&actions, child_output, STDOUT_FILENO), "setting child stdout");
    if (merge_stderr)
        checked(posix_spawn_file_actions_adddup2(&actions, child_output, STDERR_FILENO), "setting child stderr");
    checked(posix_spawn_file_actions_addchdir_np(&actions, directory.c_str()), "setting child directory");
    checked(posix_spawn_file_actions_addclosefrom_np(&actions, 3), "isolating child descriptors");

    posix_spawnattr_t attributes;
    checked(posix_spawnattr_init(&attributes), "initializing child attributes");
    struct AttributesOwner {
        posix_spawnattr_t* value;
        ~AttributesOwner() { posix_spawnattr_destroy(value); }
    } attributes_owner{&attributes};
    sigset_t mask, defaults;
    sigemptyset(&mask);
    sigemptyset(&defaults);
    sigaddset(&defaults, SIGPIPE);
    sigaddset(&defaults, SIGINT);
    sigaddset(&defaults, SIGTERM);
    checked(posix_spawnattr_setsigmask(&attributes, &mask), "setting child signal mask");
    checked(posix_spawnattr_setsigdefault(&attributes, &defaults), "setting child signals");
    checked(posix_spawnattr_setpgroup(&attributes, 0), "setting child process group");
    checked(posix_spawnattr_setflags(&attributes,
        POSIX_SPAWN_SETPGROUP | POSIX_SPAWN_SETSIGMASK | POSIX_SPAWN_SETSIGDEF), "setting spawn flags");
    checked(posix_spawn(&pid_, program.c_str(), &actions, &attributes, argv.data(), environment.data()),
        "starting configured executable");
    input = std::move(to_child.write);
    if (output_descriptor < 0) output = std::move(from_child.read);
}

PosixProcess::~PosixProcess() { terminate(); }

bool PosixProcess::poll() {
    if (pid_ < 0) return true;
    siginfo_t info{};
    int result;
    do { result = waitid(P_PID, static_cast<id_t>(pid_), &info, WEXITED | WNOHANG | WNOWAIT); }
    while (result < 0 && errno == EINTR);
    if (result < 0) throw std::runtime_error(std::string("waiting for child: ") + std::strerror(errno));
    if (!info.si_pid) return false;
    // Kill remaining group members while the leader's zombie still pins its ID.
    kill(-pid_, SIGKILL);
    int status = 0;
    pid_t waited;
    do { waited = waitpid(pid_, &status, 0); } while (waited < 0 && errno == EINTR);
    if (waited < 0) throw std::runtime_error(std::string("reaping child: ") + std::strerror(errno));
    exit_code_ = status_code(status);
    pid_ = -1;
    return true;
}

void PosixProcess::terminate() noexcept {
    if (pid_ < 0) return;
    kill(-pid_, SIGKILL);
    int status = 0;
    pid_t waited;
    do { waited = waitpid(pid_, &status, 0); } while (waited < 0 && errno == EINTR);
    if (waited > 0) exit_code_ = status_code(status);
    pid_ = -1;
}

CapturedProcess capture_process(const std::vector<std::string>& arguments,
    const std::filesystem::path& directory, std::chrono::steady_clock::time_point deadline,
    const std::shared_ptr<std::atomic_bool>& cancelled, size_t max_output_bytes) {
    using Clock = std::chrono::steady_clock;
    if (cancelled && cancelled->load()) throw std::runtime_error("external check cancelled");
    if (Clock::now() >= deadline)
        return {"timed_out", {}, "request deadline expired before launch", {}, false};
    std::unique_ptr<PosixProcess> process;
    try { process = std::make_unique<PosixProcess>(arguments, directory,
        std::vector<std::pair<std::string, std::string>>{}, true); }
    catch (const std::exception& error) { return {"not_started", {}, error.what(), {}, false}; }
    process->input.reset();
    const int flags = fcntl(process->output.value, F_GETFL, 0);
    if (flags < 0 || fcntl(process->output.value, F_SETFL, flags | O_NONBLOCK) < 0)
        throw std::runtime_error("cannot configure external check output");
    CapturedProcess result{"completed", {}, {}, {}, false, true};
    bool eof = false, finished = false;
    char buffer[16384];
    for (;;) {
        if (cancelled && cancelled->load()) throw std::runtime_error("external check cancelled");
        if (Clock::now() >= deadline) {
            result.status = "timed_out";
            result.error = "external check exceeded request deadline";
            process->terminate();
            break;
        }
        const ssize_t count = ::read(process->output.value, buffer, sizeof(buffer));
        if (count > 0) {
            const auto got = static_cast<size_t>(count);
            const size_t remaining = max_output_bytes - result.output.size();
            result.output.append(buffer, std::min(remaining, got));
            if (got > remaining) {
                result.truncated = true;
                result.status = "output_limit";
                result.error = "external check exceeded output limit";
                process->terminate();
                break;
            }
            // Also reap/check the deadline during a continuous output stream.
            finished = process->poll();
            continue;
        }
        if (count == 0) eof = true;
        else if (errno != EAGAIN && errno != EWOULDBLOCK && errno != EINTR) {
            result.status = "failed";
            result.error = std::string("external check output read failed: ") + std::strerror(errno);
            process->terminate();
            break;
        }
        finished = process->poll();
        if (finished && eof) break;
        pollfd descriptor{process->output.value, POLLIN, 0};
        if (::poll(eof ? nullptr : &descriptor, eof ? 0 : 1, 20) < 0 && errno != EINTR)
            throw std::runtime_error("cannot poll external check output");
    }
    result.exit_code = process->exit_code();
    if (result.status == "completed" && (!result.exit_code || *result.exit_code != 0))
        result.status = "failed";
    return result;
}
}
#endif
