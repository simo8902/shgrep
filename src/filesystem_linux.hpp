#pragma once
#if defined(__linux__)
#include "filesystem_posix.hpp"
#include "native_unicode.hpp"
#include <algorithm>
#include <atomic>
#include <cerrno>
#include <cstdint>
#include <filesystem>
#include <initializer_list>
#include <string>
#include <string_view>
#include <utility>
#include <vector>
#include <fcntl.h>
#include <unistd.h>

namespace shgrep {
using OpenStatus = int;
inline constexpr uint32_t directory_attribute = 0x10;
inline constexpr uint32_t link_attribute = 0x400;
inline constexpr uint32_t hidden_attribute = 0x2;
inline std::wstring path_text(const std::filesystem::path& path) { return unicode::wide(path.native()); }
// Native descriptor ownership, kept separate from child-process pipe ownership.
struct Handle {
    int h = -1;
    explicit Handle(int value = -1) : h(value) {}
    ~Handle() { close(); }
    Handle(const Handle&) = delete;
    Handle& operator=(const Handle&) = delete;
    Handle(Handle&& other) noexcept : h(std::exchange(other.h, -1)) {}
    Handle& operator=(Handle&& other) noexcept {
        if (this != &other) { close(); h = std::exchange(other.h, -1); }
        return *this;
    }
    explicit operator bool() const { return h >= 0; }
    void close() { if (h >= 0) ::close(std::exchange(h, -1)); }
};
inline std::string utf8(const std::wstring& value) { return unicode::utf8(value); }
inline std::filesystem::path native_path(const std::string& value) {
    if (value.empty() || value.find('\0') != std::string::npos)
        throw std::runtime_error("empty path or NUL in path");
    (void)unicode::decode(value);
    return std::filesystem::path(value);
}
inline bool try_utf8(std::wstring_view value, std::string& out) {
    try { out = unicode::utf8(value); return true; }
    catch (const std::runtime_error&) { out.clear(); return false; }
}
inline std::wstring long_path(const std::wstring& path) { return path; }
inline std::wstring absolute_long_path(const std::filesystem::path& path) {
    return unicode::wide(std::filesystem::absolute(path).lexically_normal().native());
}
inline std::wstring final_path(int file) {
    std::string out(256, '\0');
    const std::string link = "/proc/self/fd/" + std::to_string(file);
    for (;;) {
        const ssize_t size = readlink(link.c_str(), out.data(), out.size());
        if (size < 0) throw std::runtime_error("cannot resolve open filesystem descriptor");
        if (static_cast<size_t>(size) < out.size()) {
            out.resize(static_cast<size_t>(size));
            return unicode::wide(out);
        }
        if (out.size() >= 1048576) throw std::runtime_error("resolved filesystem path is too long");
        out.resize(out.size() * 2);
    }
}
inline bool same_file_object(int a, int b) {
    struct stat x{}, y{};
    return fstat(a, &x) == 0 && fstat(b, &y) == 0 &&
        x.st_dev == y.st_dev && x.st_ino == y.st_ino;
}
inline bool inside(const std::wstring& path, const std::wstring& root) {
    if (root.empty() || !path.starts_with(root)) return false;
    return path.size() == root.size() || root.back() == L'/' || path[root.size()] == L'/';
}
inline std::wstring join_path(const std::wstring& directory, std::wstring_view name) {
    auto result = directory;
    if (!result.empty() && result.back() != L'/') result.push_back(L'/');
    result.append(name);
    return result;
}
inline bool same_name(std::wstring_view a, const wchar_t* b) { return a == b; }
inline constexpr wchar_t native_separator = L'/';
inline Handle open_metadata_directory(const std::wstring& root,
    std::initializer_list<std::wstring_view> parts, bool create) {
    try {
        auto directory = posix_fs::open_directory(native_path(utf8(root)));
        for (const auto part : parts)
            directory = posix_fs::child_directory(directory.value, unicode::utf8(part), create);
        return Handle(directory.release());
    } catch (const std::runtime_error&) { return Handle{}; }
}

// These shared listing flags match ignore.hpp's directory/link bits.
// Unix device nodes, sockets and FIFOs are excluded before scanning.
struct DirEntry {
    std::wstring name;
    uint32_t attributes = 0;
    uint64_t size = 0;
    uint64_t write_time = 0;
};
inline bool list_directory(int directory, std::vector<uint64_t>&, std::vector<DirEntry>& out) {
    out.clear();
    try {
        bool complete = true;
        for (const auto& entry : posix_fs::entries(directory)) {
            const auto& info = entry.metadata;
            if (!info.regular() && !info.directory() && !info.link()) continue;
            std::wstring name;
            try { name = unicode::wide(entry.name); }
            catch (const std::runtime_error&) { complete = false; continue; }
            out.push_back({std::move(name),
                static_cast<uint32_t>((info.directory() ? 0x10 : 0) | (info.link() ? 0x400 : 0)),
                info.size, static_cast<uint64_t>(info.modified.tv_sec) * 1000000000 +
                    static_cast<uint64_t>(info.modified.tv_nsec)});
        }
        return complete;
    } catch (const std::runtime_error&) { return false; }
}
// The name is exactly one component; all traversal remains relative to parent.
inline int open_relative(int parent, std::wstring_view name, bool directory, bool& denied, int* result = nullptr) {
    denied = false;
    try {
        auto entry = unicode::utf8(name);
        if (entry.empty() || entry == "." || entry == ".." ||
            entry.find('/') != std::string::npos || entry.find('\0') != std::string::npos) {
            if (result) *result = EINVAL;
            return -1;
        }
        int file;
        do { file = openat(parent, entry.c_str(), O_RDONLY | O_CLOEXEC | O_NOFOLLOW |
            (directory ? O_DIRECTORY : O_NONBLOCK)); }
        while (file < 0 && errno == EINTR);
        int status = file < 0 ? errno : 0;
        Handle opened(file);
        if (opened) {
            struct stat info{};
            if (fstat(opened.h, &info) != 0) status = errno;
            else if (directory ? !S_ISDIR(info.st_mode) : !S_ISREG(info.st_mode)) status = EINVAL;
        }
        denied = status == EACCES || status == EPERM;
        if (result) *result = status;
        if (status) return -1;
        return std::exchange(opened.h, -1);
    } catch (const std::runtime_error&) {
        if (result) *result = EILSEQ;
        return -1;
    }
}
}
#endif
