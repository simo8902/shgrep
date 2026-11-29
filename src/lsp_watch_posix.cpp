#if defined(__linux__)
#include "lsp_watch.hpp"
#include "repl_ipc_posix.hpp"
#include "filesystem_posix.hpp"
#include "ignore.hpp"
#include <atomic>
#include <cerrno>
#include <condition_variable>
#include <cstring>
#include <fcntl.h>
#include <map>
#include <iterator>
#include <memory>
#include <mutex>
#include <poll.h>
#include <set>
#include <string>
#include <sys/eventfd.h>
#include <sys/inotify.h>
#include <sys/stat.h>
#include <thread>
#include <unistd.h>

namespace shgrep {
namespace fs = std::filesystem;
namespace {
constexpr size_t max_pending = 100000;
constexpr uint32_t watch_mask = IN_CREATE | IN_DELETE | IN_CLOSE_WRITE | IN_MODIFY |
    IN_ATTRIB | IN_MOVED_FROM | IN_MOVED_TO | IN_DELETE_SELF | IN_MOVE_SELF;
using Descriptor = repl_ipc::Handle;

Descriptor cookies_directory(int root) {
    try {
        auto directory = posix_fs::child_directory(root, ".shgrep", true);
        return posix_fs::child_directory(directory.value, "cookies", true);
    } catch (const std::runtime_error&) { return {}; }
}

bool excluded(const fs::path& relative, bool git_excludes) {
    const auto first = relative.begin();
    if (first == relative.end() || *first != ".git") return false;
    if (!git_excludes) return true;
    return relative != ".git" && relative != fs::path(".git/info") &&
        relative != fs::path(".git/info/exclude");
}
}

struct DirectoryWatch::State {
    fs::path root;
    Descriptor notifications, stop, root_directory;
    bool git_excludes = false;
    std::thread thread;
    mutable std::mutex mutex;
    std::condition_variable cv;
    std::map<int, fs::path> directories;
    std::set<fs::path> pending;
    std::map<std::string, bool> cookies;
    bool reload = false, failed = false;

    void add_tree(const fs::path& relative) {
        if (excluded(relative, git_excludes)) return;
        // #108: this runs before the language server starts, on the thread that asked for the symbol, so a tree the
        // workspace ignores (bench/ in .shignore) could hold the first read for minutes while every directory under
        // it was registered. Rule files are read once per top-level entry; deeper entries keep the cheap check,
        // because rereading them per directory is the cost this avoids.
        if (std::distance(relative.begin(), relative.end()) == 1) {
            try {
                auto directory = posix_fs::open_directory(root);
                auto scope = std::make_shared<IgnoreScope>();
                read_ignore_rules({}, {}, true, true, scope->rules, directory.value);
                if (ignored_path(scope.get(), relative.native(), true)) return;
            } catch (const std::runtime_error&) {
                // No rules or an unreadable root: keep watching, as before.
            }
        }
        if (std::distance(relative.begin(), relative.end()) > 256 || directories.size() >= 100000) {
            failed = true;
            reload = true;
            return;
        }
        // .shgrep is watched only to establish sync-cookie ordering.
        if (!relative.empty()) {
            auto first = relative.begin();
            if (*first == ".shgrep" && relative != ".shgrep" &&
                relative != fs::path(".shgrep/cookies")) return;
        }
        auto directory = [&] {
            if (relative.empty()) return repl_ipc::duplicate(root_directory.value);
            auto parent = posix_fs::resolve_parent(root_directory.value, relative);
            return posix_fs::child_directory(parent.directory.value, parent.name);
        }();
        // The proc descriptor path names the opened inode even if an ancestor
        // is replaced after traversal. Its final component is a real directory.
        const std::string path = "/proc/self/fd/" + std::to_string(directory.value) + "/.";
        const int wd = inotify_add_watch(notifications.value, path.c_str(),
            watch_mask | IN_ONLYDIR | IN_DONT_FOLLOW);
        if (wd < 0) { failed = true; reload = true; return; }
        directories[wd] = relative;
        for (const auto& entry : posix_fs::entries(directory.value))
            if (entry.metadata.directory()) add_tree(relative / entry.name);
    }

    void parse(const char* data, size_t bytes) {
        size_t offset = 0;
        while (bytes - offset >= sizeof(inotify_event)) {
            inotify_event event{};
            std::memcpy(&event, data + offset, sizeof(event));
            if (event.len > bytes - offset - sizeof(event)) { reload = true; return; }
            offset += sizeof(event);
            const size_t name_size = strnlen(data + offset, event.len);
            const std::string name(data + offset, name_size);
            offset += event.len;
            if (event.mask & IN_Q_OVERFLOW) { failed = true; reload = true; continue; }
            const auto found = directories.find(event.wd);
            if (found == directories.end()) { reload = true; continue; }
            const auto directory = found->second;
            const fs::path relative = name.empty() ? directory : directory / name;
            if (directory == fs::path(".shgrep/cookies") && !name.empty())
                if (const auto it = cookies.find(name); it != cookies.end()) it->second = true;
            if (event.mask & (IN_DELETE_SELF | IN_MOVE_SELF | IN_IGNORED)) {
                // Directory moves invalidate descendant path mappings. Callers fall
                // back to full checks instead of trusting stale mappings.
                reload = true;
                failed = true;
            }
            if (relative.empty() || excluded(relative, git_excludes)) continue;
            const bool own = *relative.begin() == ".shgrep";
            if (own && relative != ".shgrep" && relative != fs::path(".shgrep/cookies")) continue;
            if ((event.mask & IN_ISDIR) && (event.mask & (IN_CREATE | IN_MOVED_TO))) {
                reload = true;  // Files can appear before their watches are installed.
                add_tree(relative);
            }
            if (own) continue;
            pending.insert(relative);
            if (pending.size() > max_pending) { pending.clear(); reload = true; }
        }
        if (offset != bytes) reload = true;
    }

    void loop() noexcept {
        try {
            alignas(inotify_event) char buffer[65536];
            for (;;) {
                pollfd events[2]{{notifications.value, POLLIN, 0}, {stop.value, POLLIN, 0}};
                const int count = poll(events, 2, -1);
                if (count < 0 && errno == EINTR) continue;
                if (count < 0) break;
                if (events[1].revents) return;
                if (events[0].revents & (POLLERR | POLLHUP | POLLNVAL)) break;
                if (!(events[0].revents & POLLIN)) continue;
                const ssize_t bytes = read(notifications.value, buffer, sizeof(buffer));
                if (bytes < 0 && (errno == EINTR || errno == EAGAIN)) continue;
                if (bytes <= 0) break;
                std::lock_guard lock(mutex);
                parse(buffer, static_cast<size_t>(bytes));
                cv.notify_all();
                if (failed) return;
            }
        } catch (...) {
            // Thread failures are exposed through failed()/take(), never hidden.
        }
        std::lock_guard lock(mutex);
        failed = true;
        reload = true;
        cv.notify_all();
    }
};

DirectoryWatch::DirectoryWatch(const fs::path& root) : DirectoryWatch(root, false, -1) {}

DirectoryWatch::DirectoryWatch(const fs::path& root, bool git_excludes, int root_descriptor)
    : state_(std::make_unique<State>()) {
    State& state = *state_;
    state.root = fs::absolute(root).lexically_normal();
    state.git_excludes = git_excludes;
    try {
        state.root_directory = root_descriptor >= 0 ? repl_ipc::duplicate(root_descriptor) : posix_fs::open_directory(state.root);
        if (!posix_fs::metadata(state.root_directory.value).directory()) {
            state.failed = true; state.reload = true; return;
        }
    } catch (const std::runtime_error&) { state.failed = true; state.reload = true; return; }
    cookies_directory(state.root_directory.value);
    state.notifications.reset(inotify_init1(IN_CLOEXEC | IN_NONBLOCK));
    state.stop.reset(eventfd(0, EFD_CLOEXEC | EFD_NONBLOCK));
    if (state.notifications.value < 0 || state.stop.value < 0) { state.failed = true; return; }
    try { state.add_tree({}); }
    catch (...) { state.failed = true; state.reload = true; }
    if (!state.failed) state.thread = std::thread([value = state_.get()] { value->loop(); });
}

DirectoryWatch::~DirectoryWatch() {
    if (state_->stop.value >= 0) {
        const uint64_t value = 1;
        ssize_t written;
        do { written = write(state_->stop.value, &value, sizeof(value)); } while (written < 0 && errno == EINTR);
    }
    if (state_->thread.joinable()) state_->thread.join();
}

bool DirectoryWatch::failed() const {
    std::lock_guard lock(state_->mutex);
    return state_->failed;
}

DirectoryWatch::Sync DirectoryWatch::sync(std::chrono::milliseconds timeout) {
    static std::atomic<uint64_t> serial{0};
    const std::string name = "cookie-" + std::to_string(getpid()) + "-" + std::to_string(++serial);
    State& state = *state_;
    {
        std::lock_guard lock(state.mutex);
        if (state.failed) return Sync::confirmed;  // take() guarantees reload.
        state.cookies.emplace(name, false);
    }
    bool touched = false;
    const auto directory = cookies_directory(state.root_directory.value);
    if (directory.value >= 0) {
        Descriptor file(openat(directory.value, name.c_str(),
            O_WRONLY | O_CREAT | O_EXCL | O_CLOEXEC | O_NOFOLLOW, 0600));
        if (file.value >= 0) {
            file.reset();
            touched = unlinkat(directory.value, name.c_str(), 0) == 0;
        }
    }
    std::unique_lock lock(state.mutex);
    const bool seen = touched && state.cv.wait_for(lock, timeout, [&] {
        return state.cookies.at(name) || state.reload || state.failed;
    });
    state.cookies.erase(name);
    return seen ? Sync::confirmed : touched ? Sync::timed_out : Sync::no_cookie;
}

void DirectoryWatch::take(std::vector<fs::path>& changed, bool& reload) {
    std::lock_guard lock(state_->mutex);
    reload = state_->reload || state_->failed;
    state_->reload = false;
    for (const auto& path : state_->pending) changed.push_back(state_->root / path);
    state_->pending.clear();
}
}
#endif
