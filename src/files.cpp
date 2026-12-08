#include "files.hpp"
#include "banner.hpp"
#include "tool_contracts.generated.hpp"
#include "lsp.hpp"
#include "latency_trace.hpp"
#include "edit.hpp"
#include "rank.hpp"
#include "observed.hpp"
#include "meaning.hpp"
#include "ignore.hpp"
#include "winfs.hpp"
#include "native_io.hpp"
#if defined(__linux__)
#include "filesystem_posix.hpp"
#include "crypto_posix.hpp"
#include "native_unicode.hpp"
#include <cerrno>
#include <fcntl.h>
#include <unistd.h>
#endif

#if defined(_WIN32)
#include <aclapi.h>
#include <bcrypt.h>
#endif

#include <algorithm>
#include <cctype>
#include <chrono>
#include <cstddef>
#include <cstdio>
#include <cstdlib>
#include <cstring>
#include <cwchar>
#include <cwctype>
#include <ctime>
#include <thread>
#include <functional>
#include <map>
#include <limits>
#include <mutex>
#include <optional>
#include <set>
#include <stdexcept>
#include <string>
#include <string_view>
#include <unordered_map>
#include <utility>
#include <vector>

namespace shgrep {
namespace {
namespace fs = std::filesystem;
using Clock = std::chrono::steady_clock;

[[noreturn]] void fail(const std::string& message) { throw std::runtime_error(message); }
using CancelFlag = std::shared_ptr<std::atomic_bool>;
void check_cancelled(const CancelFlag& cancelled) {
    if (!cancelled) return;  // Recovery reads deliberately run without request interruption.
    if (cancelled->load()) fail("request cancelled; nothing was written");
    if (Clock::now() >= request_deadline(Clock::time_point::max()))
        fail("request timed out before commit; nothing was written");
}

// CONTRACT: read_file, file_info and edit_file decode whole files; larger files are refused, never cut.
constexpr uint64_t max_text_bytes = 64ull << 20;
constexpr size_t max_paths = 32;
#if defined(__linux__)
constexpr uint32_t share_all = 0, stable_read_share = 0;
#else
constexpr ULONG share_all = FILE_SHARE_READ | FILE_SHARE_WRITE | FILE_SHARE_DELETE;
constexpr ULONG stable_read_share = FILE_SHARE_READ | FILE_SHARE_DELETE;
constexpr ACCESS_MASK directory_access = FILE_LIST_DIRECTORY | FILE_READ_ATTRIBUTES;

// NtCreateFile values from ntifs.h, named here so they cannot collide with winternl.h macros.
constexpr ULONG disposition_open = 0x1, disposition_create = 0x2, disposition_open_if = 0x3;
constexpr ULONG option_directory = 0x1, option_sequential = 0x4, option_synchronous = 0x20,
                option_non_directory = 0x40, option_open_reparse_point = 0x200000;
constexpr ULONG_PTR information_created = 2;  // FILE_CREATED
constexpr NTSTATUS status_collision = static_cast<NTSTATUS>(0xC0000035L);
constexpr NTSTATUS status_is_directory = static_cast<NTSTATUS>(0xC00000BAL);
constexpr NTSTATUS status_not_directory = static_cast<NTSTATUS>(0xC0000103L);
#endif

std::string win32_text(uint32_t code) {
#if defined(__linux__)
    return std::strerror(static_cast<int>(code));
#else
    wchar_t* buffer = nullptr;
    const DWORD length = FormatMessageW(FORMAT_MESSAGE_ALLOCATE_BUFFER | FORMAT_MESSAGE_FROM_SYSTEM |
                                        FORMAT_MESSAGE_IGNORE_INSERTS, nullptr, code, 0,
                                        reinterpret_cast<wchar_t*>(&buffer), 0, nullptr);
    std::wstring message = length && buffer ? std::wstring(buffer, length) : std::wstring();
    if (buffer) LocalFree(buffer);
    while (!message.empty() && (std::iswspace(message.back()) || message.back() == L'.')) message.pop_back();
    std::string out;
    if (message.empty() || !try_utf8(message, out)) return "Windows error " + std::to_string(code);
    return out;
#endif
}

#if defined(_WIN32)
std::string status_text(NTSTATUS status) {
    switch (static_cast<uint32_t>(status)) {
    case 0xC0000034: case 0xC000003A: return "not found";
    case 0xC0000035: return "already exists";
    case 0xC0000022: return "access denied";
    case 0xC0000043: return "in use by another process (sharing violation)";
    case 0xC0000103: return "a path component is not a directory";
    case 0xC00000BA: return "is a directory";
    case 0xC0000056: return "is being deleted";
    case 0xC0000033: return "invalid name";
    default: return win32_text(RtlNtStatusToDosError(status));
    }
}

// Opens name relative to the open directory parent. Never resolves more than the one component it is given.
NTSTATUS nt_open(HANDLE parent, std::wstring_view name, ACCESS_MASK access, ULONG share, ULONG disposition,
                 ULONG options, ULONG attributes, Handle& out, ULONG_PTR* information = nullptr) {
    UNICODE_STRING object_name;
    object_name.Buffer = const_cast<PWSTR>(name.data());
    object_name.Length = object_name.MaximumLength = static_cast<USHORT>(name.size() * sizeof(wchar_t));
    OBJECT_ATTRIBUTES object{};
    object.Length = sizeof(object);
    object.RootDirectory = parent;
    object.ObjectName = &object_name;
    object.Attributes = OBJ_CASE_INSENSITIVE;
    IO_STATUS_BLOCK io{};
    HANDLE handle = nullptr;
    const NTSTATUS status = NtCreateFile(&handle, access | SYNCHRONIZE, &object, &io, nullptr, attributes, share,
                                         disposition, options | option_synchronous, nullptr, 0);
    if (status < 0) return status;
    out = Handle(handle);
    if (information) *information = io.Information;
    return status;
}
#endif

#if defined(__linux__)
using FileInfo = posix_fs::Metadata;
using FileTime = timespec;
#else
using FileInfo = FILE_BASIC_INFO;
using FileTime = int64_t;
#endif
constexpr uint32_t read_only_attribute = 0x1;
uint32_t file_attributes(const FileInfo& info) {
#if defined(__linux__)
    return (info.directory() ? directory_attribute : 0) |
        (info.link() ? link_attribute : 0) | (!(info.mode & 0222) ? read_only_attribute : 0);
#else
    return info.FileAttributes;
#endif
}
FileTime file_modified(const FileInfo& info) {
#if defined(__linux__)
    return info.modified;
#else
    return info.LastWriteTime.QuadPart;
#endif
}
uint32_t attributes_of(native_io::File handle, const std::string& path) {
#if defined(__linux__)
    try { return file_attributes(posix_fs::metadata(handle)); }
    catch (const std::runtime_error& error) { fail(path + ": cannot read attributes (" + error.what() + ")"); }
#else
    FILE_ATTRIBUTE_TAG_INFO info{};
    if (!GetFileInformationByHandleEx(handle, FileAttributeTagInfo, &info, sizeof(info))) {
        const DWORD code = GetLastError();
        fail(path + ": cannot read attributes (" + win32_text(code) + ")");
    }
    return info.FileAttributes;
#endif
}

void refuse_link(native_io::File handle, const std::string& path) {
    if (attributes_of(handle, path) & link_attribute)
        fail(path + " is a symbolic link, junction or other reparse point; shgrep never follows links");
}

FileInfo basic_info(native_io::File handle, const std::string& path) {
#if defined(__linux__)
    try { return posix_fs::metadata(handle); }
    catch (const std::runtime_error& error) { fail(path + ": cannot read file times (" + error.what() + ")"); }
#else
    FileInfo info{};
    if (!GetFileInformationByHandleEx(handle, FileBasicInfo, &info, sizeof(info))) {
        const DWORD code = GetLastError();
        fail(path + ": cannot read file times (" + win32_text(code) + ")");
    }
    return info;
#endif
}

std::string format_mtime(FileTime filetime) {
#if defined(__linux__)
    std::tm time{};
    if (filetime.tv_nsec < 0 || filetime.tv_nsec >= 1000000000 || !gmtime_r(&filetime.tv_sec, &time))
        return "unknown";
    char buffer[64];
    std::snprintf(buffer, sizeof(buffer), "%04d-%02d-%02dT%02d:%02d:%02d.%09ldZ",
        time.tm_year + 1900, time.tm_mon + 1, time.tm_mday, time.tm_hour, time.tm_min, time.tm_sec,
        static_cast<long>(filetime.tv_nsec));
    return buffer;
#else

    const auto ticks = static_cast<uint64_t>(filetime);
    FILETIME ft{static_cast<DWORD>(ticks), static_cast<DWORD>(ticks >> 32)};
    SYSTEMTIME st{};
    if (!FileTimeToSystemTime(&ft, &st)) return "unknown";
    char buffer[48];
    std::snprintf(buffer, sizeof(buffer), "%04u-%02u-%02uT%02u:%02u:%02u.%07lluZ", static_cast<unsigned>(st.wYear),
                  static_cast<unsigned>(st.wMonth), static_cast<unsigned>(st.wDay), static_cast<unsigned>(st.wHour),
                  static_cast<unsigned>(st.wMinute), static_cast<unsigned>(st.wSecond),
                  static_cast<unsigned long long>(ticks % 10000000));
    return buffer;
#endif
}

#if defined(__linux__)
using Sha256 = crypto::Sha256;
#else
// Incremental SHA-256, so a file read in pieces hashes like one read whole.
class Sha256 {
public:
    Sha256() {
        static const BCRYPT_ALG_HANDLE algorithm = [] {
            BCRYPT_ALG_HANDLE handle = nullptr;
            return BCRYPT_SUCCESS(BCryptOpenAlgorithmProvider(&handle, BCRYPT_SHA256_ALGORITHM, nullptr, 0)) ? handle
                                                                                                             : nullptr;
        }();
        if (!algorithm || !BCRYPT_SUCCESS(BCryptCreateHash(algorithm, &hash_, nullptr, 0, nullptr, 0, 0)))
            fail("SHA-256 is unavailable");
    }
    ~Sha256() { if (hash_) BCryptDestroyHash(hash_); }
    Sha256(const Sha256&) = delete;
    Sha256& operator=(const Sha256&) = delete;
    void add(std::string_view data) {
        for (size_t offset = 0; offset < data.size();) {
            const auto chunk = static_cast<ULONG>(std::min<size_t>(data.size() - offset, size_t{1} << 30));
            if (!BCRYPT_SUCCESS(BCryptHashData(hash_, reinterpret_cast<PUCHAR>(const_cast<char*>(data.data() + offset)),
                                               chunk, 0))) fail("SHA-256 failed");
            offset += chunk;
        }
    }
    std::string hex() {
        unsigned char digest[32];
        if (!BCRYPT_SUCCESS(BCryptFinishHash(hash_, digest, sizeof(digest), 0))) fail("SHA-256 failed");
        constexpr char digits[] = "0123456789abcdef";
        std::string out;
        for (unsigned char c : digest) {
            out.push_back(digits[c >> 4]);
            out.push_back(digits[c & 15]);
        }
        return out;
    }

private:
    BCRYPT_HASH_HANDLE hash_ = nullptr;
};
#endif

std::string sha256_hex(std::string_view data) {
    Sha256 hash;
    hash.add(data);
    return hash.hex();
}

// ---- Arguments ----

std::string string_arg(const Json& args, const char* key) {
    const Json* value = args.get(key);
    if (!value) fail(std::string(key) + " is required");
    const auto* text = std::get_if<std::string>(&value->value);
    if (!text) fail(std::string(key) + " must be a string");
    return *text;
}

bool bool_arg(const Json& args, const char* key, bool fallback) {
    const Json* value = args.get(key);
    if (!value) return fallback;
    const auto* flag = std::get_if<bool>(&value->value);
    if (!flag) fail(std::string(key) + " must be true or false");
    return *flag;
}

int64_t int_arg(const Json& args, const char* key, int64_t fallback, int64_t min, int64_t max) {
    const Json* value = args.get(key);
    if (!value) return fallback;
    const auto* number = std::get_if<int64_t>(&value->value);
    if (!number || *number < min || *number > max)
        fail(std::string(key) + " must be an integer from " + std::to_string(min) + " to " + std::to_string(max));
    return *number;
}

std::vector<std::string> path_args(const Json& args) {
    const Json* one = args.get("path");
    const Json* many = args.get("paths");
    if (one && many) fail("give path or paths, not both");
    if (one) return {string_arg(args, "path")};
    if (!many) fail("path is required");
    const auto* list = std::get_if<Json::Array>(&many->value);
    if (!list || list->empty() || list->size() > max_paths) fail("paths must be a list of 1 to 32 path strings");
    std::vector<std::string> out;
    for (const auto& item : *list) {
        const auto* text = std::get_if<std::string>(&item.value);
        if (!text) fail("paths must be a list of 1 to 32 path strings");
        out.push_back(*text);
    }
    return out;
}

// CONTRACT: like the search tools, argument names outside a tool's schema are errors, so a misspelled option
// cannot silently do something else.
void reject_unknown(const std::string& tool, const Json& args) {
    static const auto accepted = [] {
        std::map<std::string, std::set<std::string>> names;
        const Json definitions = file_tool_definitions(false);  // SAFETY: named; ranging over a temporary dangles
        for (const auto& definition : definitions.array()) {
            const auto& object = definition.object();
            auto& known = names[object.at("name").string()];
            for (const auto& entry : object.at("inputSchema").object().at("properties").object()) known.insert(entry.first);
        }
        return names;
    }();
    const auto& known = accepted.at(tool);
    for (const auto& entry : args.object()) {
        if (known.contains(entry.first)) continue;
        std::string valid;
        for (const auto& name : known) valid += (valid.empty() ? "" : ", ") + name;
        const std::string name = entry.first.size() > 64 ? entry.first.substr(0, 64) + "..." : entry.first;
        fail("unknown argument \"" + name + "\" for " + tool + "; valid arguments: " + valid);
    }
}

// ---- Paths ----

std::wstring without_verbatim(std::wstring path) {
#if defined(__linux__)
    return path;
#else

    if (path.starts_with(L"\\\\?\\UNC\\")) return L"\\\\" + path.substr(8);
    if (path.starts_with(L"\\\\?\\")) return path.substr(4);
    return path;
#endif
}

std::wstring trim_separator(std::wstring path) {
#if defined(__linux__)
    while (path.size() > 1 && path.back() == L'/') path.pop_back();
    return path;
#else

    while (path.size() > 3 && (path.back() == L'\\' || path.back() == L'/')) path.pop_back();
    return path;
#endif
}

struct Root {
    std::wstring lexical;    // absolute and lexically normal: the form paths are displayed in
    std::wstring canonical;  // the opened root's final path, so absolute paths in that form are accepted too
};

std::vector<Root> configured_roots(const SearchContext& context) {
    std::vector<Root> roots;
    for (const auto& allowed : context.allowed_roots) {
        std::error_code ec;
        const fs::path absolute = fs::absolute(allowed, ec);
        if (ec) continue;
        Root root;
        root.lexical = trim_separator(path_text(absolute.lexically_normal()));
#if defined(__linux__)
        Handle handle;
        try { auto directory = posix_fs::open_directory(native_path(utf8(root.lexical)));
            handle = Handle(directory.release()); }
        catch (const std::runtime_error&) {}
#else
        Handle handle(CreateFileW(long_path(root.lexical).c_str(), FILE_READ_ATTRIBUTES, share_all, nullptr,
                                  OPEN_EXISTING, FILE_FLAG_BACKUP_SEMANTICS, nullptr));
#endif
        if (handle) {
            try { root.canonical = trim_separator(without_verbatim(final_path(handle.h))); }
            catch (const std::exception&) {}
        }
        roots.push_back(std::move(root));
    }
    if (roots.empty()) fail("no roots configured");
    return roots;
}

std::string configured_root_list(const std::vector<Root>& roots) {
    std::string out;
    for (const auto& root : roots) {
        std::string text;
        if (!try_utf8(root.lexical, text)) text = "<path not representable as UTF-8>";
        if (!out.empty()) out += ", ";
        out += text;
    }
    return out;
}

// A path below a configured root, held as its components; nothing is resolved until it is opened.
struct Target {
    std::wstring root;
    std::vector<std::wstring> parts;
    bool first_root = false;  // root is the first configured root (SourceText::first_root)

    std::wstring full(size_t count) const {
        std::wstring out = root;
        for (size_t i = 0; i < count && i < parts.size(); ++i) out = join_path(out, parts[i]);
        return out;
    }
    std::string display(size_t count) const {
        std::string out;
        return try_utf8(full(count), out) ? out : std::string("<path not representable as UTF-8>");
    }
    std::string display() const { return display(parts.size()); }
    std::string relative(size_t count) const {
        std::string out, piece;
        for (size_t i = 0; i < count && i < parts.size(); ++i) {
            if (!out.empty()) out.push_back('/');
            if (try_utf8(parts[i], piece)) out += piece;
        }
        return out.empty() ? "." : out;
    }
    std::string relative() const { return relative(parts.size()); }
    const std::wstring& name() const { return parts.back(); }
};

void check_name(const std::wstring& name, const std::string& path) {
#if defined(__linux__)
    if (name.empty() || name == L"." || name == L".." ||
        name.find(L'/') != std::wstring::npos || name.find(L'\0') != std::wstring::npos)
        fail("invalid filename in path: " + path);
    if (utf8(name).size() > 255) fail("path \"" + path + "\" has a filename longer than 255 bytes");
#else

    if (name.size() > 255) fail("path \"" + path + "\" has a name longer than 255 characters");
    for (wchar_t c : name)
        if (c < 32 || std::wcschr(L"<>:\"|?*", c))
            fail("path \"" + path + "\" contains a character Windows does not allow in names (< > : \" | ? * or a "
                 "control character); alternate data streams are not supported");
    if (name.back() == L'.' || name.back() == L' ')
        fail("path \"" + path + "\" has a name ending in '.' or ' ', which Windows does not allow");
    std::wstring stem = name.substr(0, name.find(L'.'));
    while (!stem.empty() && stem.back() == L' ') stem.pop_back();
    static constexpr const wchar_t* reserved[] = {
        L"CON", L"PRN", L"AUX", L"NUL", L"COM1", L"COM2", L"COM3", L"COM4", L"COM5", L"COM6", L"COM7", L"COM8",
        L"COM9", L"LPT1", L"LPT2", L"LPT3", L"LPT4", L"LPT5", L"LPT6", L"LPT7", L"LPT8", L"LPT9"};
    for (const wchar_t* device : reserved)
        if (same_name(stem, device)) fail("path \"" + path + "\" uses a reserved Windows device name");
#endif
}

// CONTRACT: a relative path resolves against the first configured root; an absolute one must lie inside a
// configured root after lexical normalization. '..' that would leave the root is an error. No filesystem access.
Target resolve(const SearchContext& context, const std::string& text) {
#if defined(__linux__)
    if (text.empty()) fail("path is empty");
    if (text.size() > 32767) fail("path is too long");
    if (text.find('\0') != std::string::npos) fail("path contains a NUL character");
    const fs::path path = native_path(text);
    const std::vector<Root> roots = configured_roots(context);
    Target target;
    std::wstring rest;
    if (path.is_absolute()) {
        const auto normal = trim_separator(path_text(path.lexically_normal()));
        size_t best = 0;
        for (const auto& root : roots) {
            for (const auto* form : {&root.lexical, &root.canonical}) {
                if (form->empty() || form->size() <= best || !inside(normal, *form)) continue;
                best = form->size();
                target.root = root.lexical;
                rest = normal.substr(form->size());
            }
        }
        if (target.root.empty()) fail("path \"" + text + "\" is outside the configured roots (" + configured_root_list(roots) + ")");
    } else {
        target.root = roots.front().lexical;
        rest = path_text(path);
    }
    for (size_t start = 0; start <= rest.size();) {
        size_t end = rest.find(L'/', start);
        if (end == std::wstring::npos) end = rest.size();
        auto part = rest.substr(start, end - start);
        start = end + 1;
        if (part.empty() || part == L".") continue;
        if (part == L"..") {
            if (target.parts.empty()) fail("path \"" + text + "\" uses '..' to leave the root");
            target.parts.pop_back();
        } else {
            check_name(part, text);
            target.parts.push_back(std::move(part));
        }
    }
    target.first_root = target.root == roots.front().lexical;
    return target;
#else

    if (text.empty()) fail("path is empty");
    if (text.size() > 32767) fail("path is too long");
    if (text.find('\0') != std::string::npos) fail("path contains a NUL character");
    std::wstring raw = without_verbatim(native_path(text).wstring());
    std::replace(raw.begin(), raw.end(), L'/', L'\\');
    const fs::path path(raw);
    const std::vector<Root> roots = configured_roots(context);
    Target target;
    std::wstring rest;
    if (path.has_root_name() || path.has_root_directory()) {
        if (!path.is_absolute())
            fail("path \"" + text + "\" is relative to a drive or to the current drive's root; give it relative "
                 "to the root (\"src/main.cpp\") or as a full absolute path");
        const std::wstring normal = trim_separator(path.lexically_normal().wstring());
        size_t best = 0;
        for (const auto& root : roots) {
            for (const std::wstring* form : {&root.lexical, &root.canonical}) {
                if (form->empty() || form->size() <= best || !inside(normal, *form)) continue;
                best = form->size();
                target.root = root.lexical;
                rest = normal.substr(form->size());
            }
        }
        if (target.root.empty()) fail("path \"" + text + "\" is outside the configured roots (" + configured_root_list(roots) + ")");
    } else {
        target.root = roots.front().lexical;
        rest = raw;
    }
    size_t start = 0;
    while (start <= rest.size()) {
        size_t end = rest.find(L'\\', start);
        if (end == std::wstring::npos) end = rest.size();
        const std::wstring part = rest.substr(start, end - start);
        start = end + 1;
        if (part.empty() || part == L".") continue;
        if (part == L"..") {
            if (target.parts.empty()) fail("path \"" + text + "\" uses '..' to leave the root");
            target.parts.pop_back();
        } else target.parts.push_back(part);
    }
    for (const auto& part : target.parts) check_name(part, text);
    target.first_root = target.root == roots.front().lexical;
    return target;
#endif
}

// Opens the configured root itself. Links in the root's own path are the owner's choice and are followed.
Handle open_root(const Target& target) {
#if defined(__linux__)
    try {
        auto root = posix_fs::open_directory(native_path(utf8(target.root)));
        return Handle(root.release());
    } catch (const std::runtime_error& error) {
        fail("configured root unavailable: " + target.display(0) + " (" + error.what() + ")");
    }
#else

    Handle root(CreateFileW(long_path(target.root).c_str(), directory_access | SYNCHRONIZE, share_all, nullptr,
                            OPEN_EXISTING, FILE_FLAG_BACKUP_SEMANTICS, nullptr));
    if (!root) {
        const DWORD code = GetLastError();
        fail("configured root unavailable: " + target.display(0) + " (" + win32_text(code) + ")");
    }
    return root;
#endif
}

// Opens the directory that holds target's last component.
// SAFETY: walks down from the configured root one component at a time, each opened relative to its parent's
// handle with FILE_OPEN_REPARSE_POINT and refused if it is a reparse point. No symbolic link or junction below
// the root is ever followed, and no path string is resolved again between the check and the use.
Handle open_parent(const Target& target, bool create_missing, std::vector<std::string>* created = nullptr,
                   const CancelFlag& cancelled = {}) {
#if defined(__linux__)
    check_cancelled(cancelled);
    Handle directory = open_root(target);
    for (size_t i = 0; i + 1 < target.parts.size(); ++i) {
        check_cancelled(cancelled);
        const auto name = utf8(target.parts[i]);
        bool made = false;
        if (create_missing) {
            if (mkdirat(directory.h, name.c_str(), 0777) == 0) made = true;
            else if (errno != EEXIST)
                fail(target.display(i + 1) + ": cannot create directory (" + std::strerror(errno) + ")");
        }
        auto child = posix_fs::child_directory(directory.h, name);
        if (created && made) created->push_back(target.relative(i + 1) + "/");
        directory = Handle(child.release());
    }
    return directory;
#else

    check_cancelled(cancelled);
    Handle directory = open_root(target);
    for (size_t i = 0; i + 1 < target.parts.size(); ++i) {
        check_cancelled(cancelled);
        Handle child;
        ULONG_PTR information = 0;
        const NTSTATUS status = nt_open(directory.h, target.parts[i], directory_access, share_all,
                                        create_missing ? disposition_open_if : disposition_open,
                                        option_directory | option_open_reparse_point, 0, child, &information);
        if (status < 0) fail(target.display(i + 1) + ": " + status_text(status));
        refuse_link(child.h, target.display(i + 1));
        if (created && information == information_created) created->push_back(target.relative(i + 1) + "/");
        directory = std::move(child);
    }
    return directory;
#endif
}

// Opens target as a regular file for reading. share decides whether other writers may keep working meanwhile.
Handle open_file(native_io::File directory, const Target& target, uint32_t share) {
#if defined(__linux__)
    (void)share;
    try {
        auto file = posix_fs::child_file(directory, utf8(target.name()), O_RDONLY);
        return Handle(file.release());
    } catch (const std::runtime_error& error) { fail(target.display() + ": " + error.what()); }
#else

    Handle file;
    const NTSTATUS status = nt_open(directory, target.name(), FILE_GENERIC_READ, share, disposition_open,
                                    option_non_directory | option_open_reparse_point | option_sequential, 0, file);
    if (status == status_is_directory) fail(target.display() + " is a directory; use list_dir");
    if (status < 0) fail(target.display() + ": " + status_text(status));
    refuse_link(file.h, target.display());
    return file;
#endif
}

// Reads the whole file into data. Returns false, with data unspecified, when it is larger than limit.
bool read_all(native_io::File file, const std::string& path, uint64_t limit, std::string& data,
              const CancelFlag& cancelled = {}) {
#if defined(__linux__)
    check_cancelled(cancelled);
    try {
        const auto info = posix_fs::metadata(file);
        if (info.size > limit) return false;
        data = posix_fs::read_all(file, limit, [&] { check_cancelled(cancelled); });
        return true;
    } catch (const std::runtime_error& error) { fail(path + ": " + error.what()); }
#else

    check_cancelled(cancelled);
    LARGE_INTEGER size{};
    if (!GetFileSizeEx(file, &size)) {
        const DWORD code = GetLastError();
        fail(path + ": cannot read its size (" + win32_text(code) + ")");
    }
    if (static_cast<uint64_t>(size.QuadPart) > limit) return false;
    data.clear();
    data.reserve(static_cast<size_t>(size.QuadPart));
    constexpr DWORD chunk = 1 << 20;
    for (;;) {
        check_cancelled(cancelled);
        const size_t used = data.size();
        const uint64_t remaining = limit - used;
        const DWORD request = remaining < chunk ? static_cast<DWORD>(remaining) + 1 : chunk;
        data.resize(used + request);
        DWORD got = 0;
        if (!ReadFile(file, data.data() + used, request, &got, nullptr)) {
            const DWORD code = GetLastError();
            fail(path + ": read failed (" + win32_text(code) + ")");
        }
        data.resize(used + got);
        if (got == 0) return true;
        if (data.size() > limit) return false;
    }
#endif
}

// ---- Text decoding ----

enum class Encoding { utf8, utf8_bom, utf16le, utf16be };

const char* encoding_name(Encoding encoding) {
    switch (encoding) {
    case Encoding::utf8_bom: return "utf-8-bom";
    case Encoding::utf16le: return "utf-16le";
    case Encoding::utf16be: return "utf-16be";
    default: return "utf-8";
    }
}

Encoding parse_encoding(const std::string& name) {
    if (name == "utf-8") return Encoding::utf8;
    if (name == "utf-8-bom") return Encoding::utf8_bom;
    if (name == "utf-16le") return Encoding::utf16le;
    if (name == "utf-16be") return Encoding::utf16be;
    fail("encoding must be utf-8, utf-8-bom, utf-16le or utf-16be");
}

struct TextFile {
    Encoding encoding = Encoding::utf8;
    std::string text;  // UTF-8 without the BOM
    bool binary = false;
    uint64_t nul_offset = 0;
    uint64_t invalid = 0;  // byte sequences shown as U+FFFD; nonzero means text does not round-trip to the file
    uint64_t crlf = 0, lf = 0, cr = 0, lines = 0;
    bool final_newline = false;
};

// Length of the strict UTF-8 sequence at p (RFC 3629, as MultiByteToWideChar accepts), or 0 if it is invalid.
size_t utf8_length(const unsigned char* p, size_t n) {
    const unsigned char c = p[0];
    if (c < 0x80) return 1;
    size_t length = 0;
    unsigned char low = 0x80, high = 0xbf;
    if (c >= 0xc2 && c <= 0xdf) length = 2;
    else if (c >= 0xe0 && c <= 0xef) {
        length = 3;
        if (c == 0xe0) low = 0xa0;
        else if (c == 0xed) high = 0x9f;
    } else if (c >= 0xf0 && c <= 0xf4) {
        length = 4;
        if (c == 0xf0) low = 0x90;
        else if (c == 0xf4) high = 0x8f;
    } else return 0;
    if (n < length || p[1] < low || p[1] > high) return 0;
    for (size_t k = 2; k < length; ++k)
        if ((p[k] & 0xc0) != 0x80) return 0;
    return length;
}

void count_lines(TextFile& f) {
    const std::string& t = f.text;
    for (size_t i = 0; i < t.size(); ++i) {
        if (t[i] == '\n') ++f.lf;
        else if (t[i] == '\r') {
            if (i + 1 < t.size() && t[i + 1] == '\n') { ++f.crlf; ++i; }
            else ++f.cr;
        }
    }
    // CONTRACT: lines are counted at '\n' like search's line numbers, so both tools number lines alike.
    f.lines = t.empty() ? 0 : f.lf + f.crlf + (t.back() == '\n' ? 0 : 1);
    f.final_newline = !t.empty() && (t.back() == '\n' || t.back() == '\r');
}

// CONTRACT: matches search's selection: a BOM-marked UTF-16 file is text; otherwise any NUL byte makes it binary.
TextFile decode(const std::string& raw) {
    TextFile f;
    std::string_view body(raw);
    auto starts = [&](std::string_view bom) { return body.starts_with(bom); };
    if (starts("\xEF\xBB\xBF")) { f.encoding = Encoding::utf8_bom; body.remove_prefix(3); }
    else if (starts("\xFF\xFE")) { f.encoding = Encoding::utf16le; body.remove_prefix(2); }
    else if (starts("\xFE\xFF")) { f.encoding = Encoding::utf16be; body.remove_prefix(2); }
    if (f.encoding == Encoding::utf16le || f.encoding == Encoding::utf16be) {
        const bool little = f.encoding == Encoding::utf16le;
#if defined(__linux__)
        const auto unit = [&](size_t index) -> uint32_t {
            const auto first = static_cast<unsigned char>(body[2 * index]);
            const auto second = static_cast<unsigned char>(body[2 * index + 1]);
            return little ? (first | (second << 8)) : (second | (first << 8));
        };
        if (body.size() % 2) ++f.invalid;
        std::u32string points;
        bool damaged = false;
        for (size_t index = 0; index < body.size() / 2; ++index) {
            uint32_t value = unit(index);
            if (value == 0) {
                f.binary = true;
                f.nul_offset = 2 + 2 * static_cast<uint64_t>(index);
                return f;
            }
            if (value >= 0xd800 && value <= 0xdbff) {
                if (index + 1 < body.size() / 2 && unit(index + 1) >= 0xdc00 && unit(index + 1) <= 0xdfff)
                    value = 0x10000 + ((value - 0xd800) << 10) + (unit(++index) - 0xdc00);
                else { value = 0xfffd; damaged = true; }
            } else if (value >= 0xdc00 && value <= 0xdfff) {
                value = 0xfffd;
                damaged = true;
            }
            points.push_back(static_cast<char32_t>(value));
        }
        if (damaged) ++f.invalid;
        f.text = unicode::encode(points);
#else
        std::wstring wide(body.size() / 2, L'\0');
        for (size_t i = 0; i < wide.size(); ++i) {
            const auto first = static_cast<unsigned char>(body[2 * i]), second = static_cast<unsigned char>(body[2 * i + 1]);
            wide[i] = static_cast<wchar_t>(little ? (first | (second << 8)) : (second | (first << 8)));
        }
        if (body.size() % 2) ++f.invalid;
        const size_t nul = wide.find(L'\0');
        if (nul != std::wstring::npos) {
            f.binary = true;
            f.nul_offset = 2 + 2 * static_cast<uint64_t>(nul);
            return f;
        }
        if (!try_utf8(wide, f.text)) {
            // Unpaired surrogates: convert with U+FFFD in their place.
            ++f.invalid;
            const int size = WideCharToMultiByte(CP_UTF8, 0, wide.data(), static_cast<int>(wide.size()), nullptr, 0,
                                                 nullptr, nullptr);
            f.text.assign(static_cast<size_t>(size), '\0');
            WideCharToMultiByte(CP_UTF8, 0, wide.data(), static_cast<int>(wide.size()), f.text.data(), size, nullptr,
                                nullptr);
        }
#endif
    } else {
        if (const void* nul = std::memchr(body.data(), 0, body.size())) {
            f.binary = true;
            f.nul_offset = (raw.size() - body.size()) + static_cast<uint64_t>(static_cast<const char*>(nul) - body.data());
            return f;
        }
        f.text.reserve(body.size());
        const auto* p = reinterpret_cast<const unsigned char*>(body.data());
        size_t i = 0, run = 0;
        while (i < body.size()) {
            if (p[i] < 0x80) { ++i; continue; }
            if (const size_t length = utf8_length(p + i, body.size() - i)) { i += length; continue; }
            f.text.append(body.data() + run, i - run);
            f.text += "\xEF\xBF\xBD";
            ++f.invalid;
            run = ++i;
        }
        f.text.append(body.data() + run, body.size() - run);
    }
    count_lines(f);
    return f;
}

std::string encode(std::string_view text, Encoding encoding) {
    if (encoding == Encoding::utf8) return std::string(text);
    if (encoding == Encoding::utf8_bom) return "\xEF\xBB\xBF" + std::string(text);
#if defined(__linux__)
    std::string repaired;
    for (size_t index = 0; index < text.size();) {
        const auto* bytes = reinterpret_cast<const unsigned char*>(text.data() + index);
        const size_t length = utf8_length(bytes, text.size() - index);
        if (length) { repaired.append(text.substr(index, length)); index += length; }
        else { repaired += "\xEF\xBF\xBD"; ++index; }
    }
    const bool little = encoding == Encoding::utf16le;
    std::string out = little ? "\xFF\xFE" : "\xFE\xFF";
    const auto put = [&](uint32_t unit) {
        const auto low = static_cast<char>(unit & 0xff);
        const auto high = static_cast<char>((unit >> 8) & 0xff);
        out.push_back(little ? low : high);
        out.push_back(little ? high : low);
    };
    for (uint32_t value : unicode::decode(repaired)) {
        if (value <= 0xffff) put(value);
        else { value -= 0x10000; put(0xd800 | (value >> 10)); put(0xdc00 | (value & 0x3ff)); }
    }
    return out;
#else
    std::wstring wide;
    if (!text.empty()) {
        const int size = MultiByteToWideChar(CP_UTF8, 0, text.data(), static_cast<int>(text.size()), nullptr, 0);
        wide.assign(static_cast<size_t>(size), L'\0');
        MultiByteToWideChar(CP_UTF8, 0, text.data(), static_cast<int>(text.size()), wide.data(), size);
    }
    const bool little = encoding == Encoding::utf16le;
    std::string out = little ? "\xFF\xFE" : "\xFE\xFF";
    out.reserve(2 + wide.size() * 2);
    for (wchar_t c : wide) {
        const auto low = static_cast<char>(c & 0xff), high = static_cast<char>((c >> 8) & 0xff);
        out.push_back(little ? low : high);
        out.push_back(little ? high : low);
    }
    return out;
#endif
}

enum class Eol { none, lf, crlf, cr, mixed };

Eol eol_style(const TextFile& f) {
    const int kinds = (f.crlf > 0) + (f.lf > 0) + (f.cr > 0);
    if (kinds == 0) return Eol::none;
    if (kinds > 1) return Eol::mixed;
    return f.crlf ? Eol::crlf : f.lf ? Eol::lf : Eol::cr;
}

std::string_view eol_text(Eol eol) { return eol == Eol::crlf ? "\r\n" : eol == Eol::cr ? "\r" : "\n"; }

std::string eol_name(const TextFile& f) {
    switch (eol_style(f)) {
    case Eol::none: return "no line breaks";
    case Eol::lf: return "lf";
    case Eol::crlf: return "crlf";
    case Eol::cr: return "cr";
    default: break;
    }
    std::string out;
    if (f.crlf) out += "crlf " + std::to_string(f.crlf);
    if (f.lf) out += std::string(out.empty() ? "" : ", ") + "lf " + std::to_string(f.lf);
    if (f.cr) out += std::string(out.empty() ? "" : ", ") + "cr " + std::to_string(f.cr);
    return "mixed (" + out + ")";
}

// ---- Output budget ----

// CONTRACT: counts the JSON-escaped size of the text, which is what max_output_bytes limits; the reserve below
// leaves room for the MCP envelope and one trailing status line.
struct Budget {
    size_t limit = 0, used = 0;
    size_t max_output = 0;
    explicit Budget(size_t max) : limit(max > 1024 ? max - 768 : max / 2), max_output(max) {}
    bool fits(std::string_view s) const { return used + Json::escaped_size(s) - 2 <= limit; }
    void take(std::string_view s) { used += Json::escaped_size(s) - 2; }
};

size_t max_output_arg(const Json& args) {
    if (!args.get("max_output_bytes")) return std::numeric_limits<size_t>::max();
    return static_cast<size_t>(int_arg(args, "max_output_bytes", 65536, 512, 1048576));
}

// CONTRACT: the read header names only what the reader acts on: path, line count, line endings, and the encoding
//   and final-newline state when they are unusual. Byte size, mtime and sha256 come only with metadata=true (and
//   from file_info): every read repeated about 250 bytes of them, and edits are guarded by the server's read
//   snapshot, not by the header. metadata=true keeps the earlier full header for clients that pin expected_sha256.
std::string file_header(const std::string& path, uint64_t bytes, const std::string& sha256, const TextFile& text,
                        const FileInfo& basic, bool metadata) {
    if (metadata) {
        std::string header = "[file " + path + " | " + std::to_string(text.lines) + " lines, " + std::to_string(bytes) +
                             " bytes | " + encoding_name(text.encoding) + ", " + eol_name(text) + ", " +
                             (text.final_newline ? "final newline" : "no final newline");
        if (text.invalid)
            header += ", " + std::to_string(text.invalid) + " invalid byte sequences shown as U+FFFD (edit_file refuses "
                      "this file)";
        return header + " | mtime " + format_mtime(file_modified(basic)) + " | sha256 " + sha256 + " | source: text]\n";
    }
    std::string header = "[file " + path + " | " + std::to_string(text.lines) + " lines | " + eol_name(text);
    if (const std::string encoding = encoding_name(text.encoding); encoding != "utf-8") header += ", " + encoding;
    if (!text.final_newline && text.lines) header += ", no final newline";
    if (text.invalid)
        header += ", " + std::to_string(text.invalid) + " invalid byte sequences shown as U+FFFD (edit_file refuses "
                  "this file)";
    return header + "]\n";
}

// ---- read_file ----

struct ReadOptions {
    uint64_t offset = 1, limit = UINT64_MAX;
    // Whole lines are added only while the output stays at or under this size; the first line always shows.
    size_t max_out = SIZE_MAX;
    bool numbers = true;
    bool metadata = false;  // full header: size, mtime, sha256 (file_header)
    bool suggest_more = true;
    bool symbol_window = false;
    bool whole_small_code = false;
    CancelFlag cancelled;
};

constexpr uint64_t code_window_lines = 100;
constexpr size_t whole_code_lines = 250, whole_code_bytes = 12000;
constexpr uint64_t max_streamed_text_bytes = 256ull << 20;

#if defined(_WIN32)
struct LargeFileSummary {
    FILE_ID_INFO id{};
    FileInfo info{};
    uint64_t bytes = 0;
    TextFile counts;
    std::string digest;
    std::vector<uint64_t> checkpoints;
};

constexpr uint64_t large_file_checkpoint_lines = 256;
std::mutex large_file_cache_mutex;
std::vector<std::shared_ptr<const LargeFileSummary>> large_file_cache;

bool same_large_file_revision(const FileInfo& a, const FileInfo& b) {
    return a.ChangeTime.QuadPart != 0 && a.ChangeTime.QuadPart == b.ChangeTime.QuadPart &&
        a.LastWriteTime.QuadPart == b.LastWriteTime.QuadPart;
}
#endif

// PERF: a UTF-8 file over max_text_bytes is read once in 1 MiB pieces. The header's counts and sha256 are computed
//   on the way and only the requested window of lines is kept, so memory stays flat whatever the offset.
// CONTRACT: the output equals render_file's for the same bytes; UTF-16 files this large are refused.
std::string render_large_file(std::string& out, const std::string& path, native_io::File file, const FileInfo& basic,
                       const ReadOptions& options, const std::string& header_path, bool saved_output) {
#if defined(__linux__)
    const auto before = posix_fs::metadata(file);
#else
    FILE_ID_INFO id{};
    uint64_t size = 0;
    const bool cacheable = basic.ChangeTime.QuadPart != 0 && file_object_id(file, id) && native_io::size(file, size);
    std::shared_ptr<const LargeFileSummary> cached;
    if (cacheable) {
        std::lock_guard lock(large_file_cache_mutex);
        for (const auto& entry : large_file_cache)
            if (same_file_id(entry->id, id) && entry->bytes == size && same_large_file_revision(entry->info, basic)) {
                cached = entry;
                break;
            }
    }
    std::vector<uint64_t> checkpoints{0};
    uint64_t raw_lines = 0;
#endif
    Sha256 hash;
    TextFile counts;  // everything but text
    uint64_t bytes = 0, decoded_size = 0, number = 1, shown = 0, line_bytes = 0;
    std::string window, line, carry;
    bool first = true, pending_cr = false, page_full = false;
#if defined(_WIN32)
    if (cached) {
        const uint64_t checkpoint = std::min<uint64_t>((options.offset - 1) / large_file_checkpoint_lines,
                                                       cached->checkpoints.size() - 1);
        const uint64_t position = cached->checkpoints[static_cast<size_t>(checkpoint)];
        if (!native_io::seek(file, position)) fail(path + ": cannot seek to the requested page");
        number = checkpoint * large_file_checkpoint_lines + 1;
        first = position == 0;
    }
#endif
    char last = 0;
    auto emit_line = [&](bool had_newline) {
        if (had_newline && !line.empty() && line.back() == '\r') line.pop_back();
        const std::string prefix = options.numbers ? std::to_string(number) + " | " : std::string{};
        if (shown && window.size() + prefix.size() + line.size() + 1 > options.max_out) {
            page_full = true;
            line.clear();
            return;
        }
        window += prefix;
        window += line;
        window.push_back('\n');
        line.clear();
        ++shown;
    };
    // Decoded text arrives here, in order; it mirrors count_lines and render_file's line walk.
    auto consume = [&](std::string_view text) {
        for (const char c : text) {
            if (pending_cr) {
                pending_cr = false;
                if (c == '\n') ++counts.crlf;
                else ++counts.cr;
            }
            if (c == '\r') pending_cr = true;
            if (c == '\n' && last != '\r') ++counts.lf;
            // CONTRACT: subtract only after the offset check; an unlimited read must not overflow an end line.
            const bool inside = !page_full && number >= options.offset && number - options.offset < options.limit;
            ++line_bytes;
            if (c == '\n') {
                if (inside) emit_line(true);
                ++number;
                line_bytes = 0;
            } else if (inside) {
                // Two bytes leave room for a possible CRLF before emit_line checks the exact size.
                if (shown && line.size() > 1 && window.size() + line.size() - 1 >= options.max_out) {
                    page_full = true;
                    line.clear();
                } else line.push_back(c);
            }
            last = c;
        }
        decoded_size += text.size();
    };
    std::string piece(1u << 20, '\0');
    for (;;) {
        check_cancelled(options.cancelled);
        uint32_t got = 0;
        if (!native_io::read(file, piece.data(), static_cast<uint32_t>(piece.size()), got)) {
            const uint32_t code = native_io::last_error();
            fail(path + ": read failed (" + win32_text(code) + ")");
        }
        const bool end = got == 0;
        std::string_view raw(piece.data(), got);
#if defined(_WIN32)
        if (!cached) {
            if (cacheable) {
                for (size_t at = raw.find('\n'); at != std::string_view::npos; at = raw.find('\n', at + 1))
                    if (++raw_lines % large_file_checkpoint_lines == 0) checkpoints.push_back(bytes + at + 1);
            }
#endif
            hash.add(raw);
            bytes += got;
            if (!saved_output && bytes > max_streamed_text_bytes) fail(path + " is larger than 256 MiB; use search");
#if defined(_WIN32)
        }
#endif
        if (first && !end) {
            first = false;
            if (raw.starts_with("\xFF\xFE") || raw.starts_with("\xFE\xFF"))
                fail(path + " is UTF-16 and larger than 64 MiB; read it with search");
            if (raw.starts_with("\xEF\xBB\xBF")) { counts.encoding = Encoding::utf8_bom; raw.remove_prefix(3); }
        }
        if (std::memchr(raw.data(), 0, raw.size())) fail(path + " is binary; use search_bytes");
        // Repairs invalid UTF-8 like decode(); a sequence split between pieces waits in carry for the next one.
        std::string buffer = carry + std::string(raw);
        carry.clear();
        const auto* p = reinterpret_cast<const unsigned char*>(buffer.data());
        size_t i = 0, run = 0;
        while (i < buffer.size()) {
            if (p[i] < 0x80) { ++i; continue; }
            if (const size_t length = utf8_length(p + i, buffer.size() - i)) { i += length; continue; }
            if (!end && buffer.size() - i < 4) break;
            consume(std::string_view(buffer).substr(run, i - run));
            consume("\xEF\xBF\xBD");
            ++counts.invalid;
            run = ++i;
        }
        consume(std::string_view(buffer).substr(run, i - run));
        carry.assign(buffer, i, std::string::npos);
        if (end) break;
#if defined(_WIN32)
        if (cached && (page_full || shown >= options.limit)) break;
#endif
    }
    if (pending_cr) ++counts.cr;
    if (!page_full && line_bytes && number >= options.offset && number - options.offset < options.limit && shown < options.limit)
        emit_line(false);
    counts.lines = decoded_size == 0 ? 0 : counts.lf + counts.crlf + (last == '\n' ? 0 : 1);
    counts.final_newline = decoded_size != 0 && (last == '\n' || last == '\r');
    std::string digest;
#if defined(__linux__)
    if (!before.same_snapshot(posix_fs::metadata(file))) fail(path + ": file changed during the read");
    digest = hash.hex();
#else
    if (cacheable) {
        uint64_t after_size = 0;
        if (!native_io::size(file, after_size) || size != after_size ||
            !same_large_file_revision(basic, basic_info(file, path)))
            fail(path + ": file changed during the read");
    }
    if (cached) {
        digest = cached->digest;
        counts = cached->counts;
        bytes = cached->bytes;
    } else {
        digest = hash.hex();
        if (cacheable) {
            auto entry = std::make_shared<LargeFileSummary>(
                LargeFileSummary{id, basic, bytes, counts, digest, std::move(checkpoints)});
            std::lock_guard lock(large_file_cache_mutex);
            std::erase_if(large_file_cache, [&](const auto& existing) { return same_file_id(existing->id, id); });
            large_file_cache.push_back(std::move(entry));
            if (large_file_cache.size() > 8) large_file_cache.erase(large_file_cache.begin());
        }
    }
#endif
    out += file_header(header_path, bytes, digest, counts, basic, options.metadata);
    if (options.offset > counts.lines && !(counts.lines == 0 && options.offset == 1)) {
        out += "[offset " + std::to_string(options.offset) + " is past the end: the file has " + std::to_string(counts.lines) + " lines]\n";
        return digest;
    }
    out += window;
    if (shown && options.offset <= counts.lines && shown <= counts.lines - options.offset &&
        (page_full || options.suggest_more))
        out += std::string(page_full ? "[status output_limit: showed lines " : "[status limit: showed lines ") +
               std::to_string(options.offset) + "-" + std::to_string(options.offset + shown - 1) +
               " of " + std::to_string(counts.lines) + "; continue with offset=" + std::to_string(options.offset + shown) + "]\n";
    return digest;
}

void widen_symbol_window(std::string& out, ReadOptions& options, const std::vector<SymbolSpan>& spans) {
    const uint64_t first = options.offset, last = first + options.limit - 1;
    const SymbolSpan* inner = nullptr;
    for (const auto& span : spans) {
        const auto start = static_cast<uint64_t>(span.start_line), end = static_cast<uint64_t>(span.end_line);
        if (start <= first && last <= end &&
            (!inner || end - start < static_cast<uint64_t>(inner->end_line - inner->start_line))) inner = &span;
    }
    const auto range_text = [](uint64_t a, uint64_t b) { return std::to_string(a) + "-" + std::to_string(b); };
    if (inner && static_cast<uint64_t>(inner->end_line - inner->start_line + 1) <= code_window_lines &&
        (static_cast<uint64_t>(inner->start_line) != first || static_cast<uint64_t>(inner->end_line) != last)) {
        const auto start = static_cast<uint64_t>(inner->start_line), end = static_cast<uint64_t>(inner->end_line);
        out += "[policy: lines " + range_text(first, last) + " are inside " + inner->name_path + " (lines " +
               range_text(start, end) + "); the whole symbol is shown]\n";
        options.offset = start;
        options.limit = end - start + 1;
    } else if (first > 1) {
        const SymbolSpan* wide_first = nullptr;
        const SymbolSpan* wide_last = nullptr;
        for (const auto& span : spans) {
            const auto start = static_cast<uint64_t>(span.start_line), end = static_cast<uint64_t>(span.end_line);
            if (end < first || start > last) continue;
            if (!wide_first || start < static_cast<uint64_t>(wide_first->start_line)) wide_first = &span;
            if (!wide_last || end > static_cast<uint64_t>(wide_last->end_line)) wide_last = &span;
        }
        if (wide_first && wide_last) {
            const auto start = static_cast<uint64_t>(wide_first->start_line);
            const auto end = static_cast<uint64_t>(wide_last->end_line);
            if (end - start + 1 <= code_window_lines) {
                out += "[policy: lines " + range_text(first, last) + " cut through symbols; lines " +
                       range_text(start, end) + " (the whole symbols) are shown instead. Ask for one "
                       "symbol with name_path, or pass intent for the lines that matter]\n";
                options.offset = start;
                options.limit = end - start + 1;
            } else {
                std::string cut;
                size_t named = 0;
                for (const auto& span : spans) {
                    const auto span_start = static_cast<uint64_t>(span.start_line);
                    const auto span_end = static_cast<uint64_t>(span.end_line);
                    if (span_end < first || span_start > last || (span_start <= first && span_end >= last)) continue;
                    if (++named > 6) { cut += ", ..."; break; }
                    cut += (cut.empty() ? "" : ", ") + span.name_path + " " + range_text(span_start, span_end);
                }
                if (!cut.empty()) out += "[policy: symbols in lines " + range_text(first, last) + ": " + cut + "]\n";
            }
        }
    }
}

struct ReadSnapshot {
    FileInfo basic{};
    TextFile text;
    size_t bytes = 0;
    std::string digest;
};

using ReadBatch = std::map<std::wstring, ReadSnapshot>;

void render_file(std::string& out, const Target& target, ReadOptions options, const std::string& header_path,
                 const SearchContext& context, ReadBatch* batch) {
    const std::string path = target.display();
    if (target.parts.empty()) fail(path + " is a configured root directory; use list_dir");
    const size_t out_start = out.size();
    const std::wstring full = target.full(target.parts.size());
    const auto cached = batch ? batch->find(full) : ReadBatch::iterator{};
    ReadSnapshot fresh;
    const ReadSnapshot* snapshot = &fresh;
    if (batch && cached != batch->end()) {
        snapshot = &cached->second;
    } else {
        std::string raw;
        {
            Handle directory = open_parent(target, false);
            Handle file = open_file(directory.h, target, share_all);
            fresh.basic = basic_info(file.h, path);
            uint64_t size = 0;
            if (native_io::size(file.h, size) && size > max_text_bytes) {
                const bool saved_output = target.parts.size() == 2 && target.parts.front() == L".shgrep-output";
                if (!saved_output && size > max_streamed_text_bytes) fail(path + " is larger than 256 MiB; use search");
                const std::string digest = render_large_file(out, path, file.h, fresh.basic, options, header_path, saved_output);
                if (context.record_user_reads)
                    remember_read_snapshot(context, native_path(utf8(full)), digest);
                return;
            }
            if (!read_all(file.h, path, max_text_bytes, raw, options.cancelled))
                fail(path + " is larger than 64 MiB; use search");
        }
        fresh.text = decode(raw);
        if (fresh.text.binary) fail(path + " is binary; use search_bytes");
        fresh.bytes = raw.size();
        if (options.metadata || options.symbol_window || context.record_user_reads)
            fresh.digest = sha256_hex(raw);
        if (batch) snapshot = &batch->emplace(full, std::move(fresh)).first->second;
    }
    const TextFile& text = snapshot->text;
    if (options.whole_small_code && !text.invalid && snapshot->bytes <= 2 * whole_code_bytes + 2 &&
        text.text.size() <= whole_code_bytes && text.lines <= whole_code_lines &&
        text.text.size() + whole_code_lines * 8 + out.size() + 256 <= options.max_out) {
        options.limit = whole_code_lines;
        out += "[policy: whole file shown (" + std::to_string(text.lines) +
               " lines); lsp method=lsp.get_symbols_overview returns its outline]\n";
    }
    const std::string& digest = snapshot->digest;
    if (context.record_user_reads)
        remember_read_snapshot(context, native_path(utf8(target.full(target.parts.size()))), digest);
    if (options.symbol_window && !text.invalid) {
        const SourceText source{native_path(utf8(target.full(target.parts.size()))), native_path(utf8(target.root)),
                              {}, digest, {}, target.first_root};
        if (const auto spans = cached_symbol_spans(source, context, options.cancelled))
            widen_symbol_window(out, options, *spans);
    }
    // CONTRACT (repeat reads): a read_file tool window whose lines were all delivered by earlier read_file replies of
    //   this process, at the file's current revision (observed::read_seen_revision), returns one note instead of its
    //   header and lines; the same request sent again returns them (observed::note_repeat_once). Only the direct tool
    //   is affected (read_evidence is set for it alone), so repl cells, investigate views and the CLI still get text,
    //   and the read still counts as this session's read for edits (remember_read_snapshot above).
    //   Why: agents re-read lines they already hold in 64-92% of tasks, 5-11% of task cost (arXiv 2609.30725), and every
    //   repeat rides in all later requests; Harbor multi-step-1 (shgrep, task 003) re-read ViewportWindow.cpp 775-784.
    //   A compacted context has lost the earlier reply; the repeated request is its way back, for one more call.
    //   Plain and numbered lines are separate views (observed::read_view), and a metadata read always shows its header.
    const std::string read_view = observed::read_view(target.first_root ? target.relative(target.parts.size()) : path,
                                                      options.numbers);
    if (context.direct_file_tools && context.read_evidence && !digest.empty() && !options.metadata &&
        options.offset <= text.lines) {
        const uint64_t first = std::max<uint64_t>(options.offset, 1);
        const uint64_t last = options.limit > text.lines - first ? text.lines : first + options.limit - 1;
        const std::string range = std::to_string(first) + "-" + std::to_string(last);
        if (observed::read_seen_revision(read_view, static_cast<int64_t>(first), static_cast<int64_t>(last)) == digest &&
            observed::note_repeat_once(read_view + "\n" + digest + "\n" + range)) {
            out.resize(out_start);
            out += "[" + header_path + " lines " + range + " are unchanged since an earlier read_file reply in this "
                   "session showed them; use that reply. If it is no longer in your context, send this same read again "
                   "for the lines]\n";
            return;
        }
    }
    out += file_header(header_path, snapshot->bytes, digest, text, snapshot->basic, options.metadata);
    if (options.offset > text.lines && !(text.lines == 0 && options.offset == 1)) {
        out += "[offset " + std::to_string(options.offset) + " is past the end: the file has " + std::to_string(text.lines) + " lines]\n";
        return;
    }
    const std::string& t = text.text;
    size_t pos = 0;
    uint64_t number = 1, shown = 0;
    while (number < options.offset && pos < t.size()) {
        const size_t newline = t.find('\n', pos);
        pos = newline == std::string::npos ? t.size() : newline + 1;
        ++number;
    }
    const uint64_t first = number;
    ReadEvidence evidence;
    const bool track_delivery = context.direct_file_tools && context.read_evidence && !digest.empty();
    if (track_delivery) {
        evidence.path = target.first_root ? target.relative(target.parts.size()) : path;
        evidence.view = read_view;
        evidence.revision = digest;
        evidence.first_line = static_cast<int64_t>(first);
        evidence.begin = out.size();
    }
    bool page_full = false;
    while (pos < t.size() && shown < options.limit) {
        const size_t newline = t.find('\n', pos);
        size_t end = newline == std::string::npos ? t.size() : newline;
        if (newline != std::string::npos && end > pos && t[end - 1] == '\r') --end;
        const std::string prefix = options.numbers ? std::to_string(number) + " | " : std::string();
        // Pages end between lines: a line is never split, and the next page starts with it.
        if (shown && out.size() + prefix.size() + (end - pos) + 1 > options.max_out) { page_full = true; break; }
        out += prefix;
        out.append(t, pos, end - pos);
        out.push_back('\n');
        if (track_delivery) evidence.line_ends.push_back(out.size());
        ++shown; ++number;
        pos = newline == std::string::npos ? t.size() : newline + 1;
    }
    // A read the agent asked for (direct tool, repl fs.read_file, investigate view) marks its lines seen at this
    //   revision, so a later search shows only the matched lines of a block it covers. The direct tool records what
    //   reached the client (read_evidence); other reads record the rendered range.
    if (shown && track_delivery) {
        context.read_evidence->push_back(std::move(evidence));
    } else if (shown && (context.direct_file_tools || context.record_user_reads)) {
        const std::string observed_path = target.first_root ? target.relative(target.parts.size()) : path;
        observed::note_range(observed_path, digest, static_cast<int64_t>(first), static_cast<int64_t>(first + shown - 1));
    }
    if (pos < t.size() && (page_full || options.suggest_more)) {
        const std::string shown_lines = "showed lines " + std::to_string(first) + "-" + std::to_string(first + shown - 1) +
                                        " of " + std::to_string(text.lines);
        if (page_full)
            out += "[status page: " + shown_lines + "; the next line would pass this response's " +
                   std::to_string(options.max_out) + "-byte page; continue with offset=" +
                   std::to_string(first + shown) + "]\n";
        else
            out += "[status limit: " + shown_lines + " (limit=" + std::to_string(options.limit) +
                   "); continue with offset=" + std::to_string(first + shown) + "]\n";
    }
}

// CONTRACT (task-conditioned reads): read_file with intent returns only the lines of one file that best match the
//   task, verbatim with line numbers, at most intent_read_lines (72) in total from at most intent_max_windows (3)
//   windows, and marks the skipped stretches. File
//   reads are most of a coding agent's tokens; returning the task's lines instead of whole windows keeps recall at a
//   fraction of the size (SWE-Pruner, arXiv 2601.16746; Squeez, arXiv 2604.04979). Windows of intent_window_lines
//   lines every intent_window_step lines are ranked by the search Ranker: BM25 over the window text and, in the GPU
//   build, the meaning score of the closest indexed chunk (meaning_weight()), as ranked text search does.
//   Gaps of up to two lines between picked lines are shown rather than marked.
void render_intent_lines(std::string& out, const Target& target, const std::string& intent, const std::string& header_path,
                         bool metadata, const SearchContext& context, const std::shared_ptr<std::atomic_bool>& cancelled) {
    // Three windows: a measured read of a 187-line file with six took 96 lines although one window held the answer.
    constexpr uint64_t intent_read_lines = 72, intent_window_lines = 24, intent_window_step = 12;
    constexpr size_t intent_max_windows = 3;
    const std::string path = target.display();
    if (target.parts.empty()) fail(path + " is a configured root directory; use list_dir");
    std::string raw;
    FileInfo basic{};
    {
        Handle directory = open_parent(target, false);
        Handle file = open_file(directory.h, target, share_all);
        basic = basic_info(file.h, path);
        if (!read_all(file.h, path, max_text_bytes, raw, cancelled))
            fail(path + " is larger than 64 MiB; read it with offset/limit or search it");
    }
    const TextFile text = decode(raw);
    if (text.binary) fail(path + " is binary; use search_bytes");
    check_cancelled(cancelled);
    const std::string digest = metadata || context.record_user_reads ? sha256_hex(raw) : std::string{};
    if (context.record_user_reads)
        remember_read_snapshot(context, native_path(utf8(target.full(target.parts.size()))), digest);
    out += file_header(header_path, raw.size(), digest, text, basic, metadata);
    const std::string_view body = text.text;
    std::vector<size_t> lines;
    for (size_t pos = 0; pos < body.size();) {
        if ((lines.size() & 1023) == 0) check_cancelled(cancelled);
        lines.push_back(pos);
        const size_t newline = body.find('\n', pos);
        pos = newline == std::string_view::npos ? body.size() : newline + 1;
    }
    if (lines.empty()) { out += "[empty file]\n"; return; }
    const size_t line_count = lines.size();
    lines.push_back(body.size());
    const std::string absolute = utf8(target.full(target.parts.size()));
    std::vector<RankCandidate> candidates;
    candidates.reserve((line_count - 1) / intent_window_step + 1);
    for (size_t first = 0; first < line_count; first += intent_window_step) {
        if ((candidates.size() & 1023) == 0) check_cancelled(cancelled);
        const size_t last = std::min<size_t>(line_count, first + intent_window_lines);
        candidates.push_back({absolute, first + 1, last, body.substr(lines[first], lines[last] - lines[first])});
        if (last == line_count) break;
    }
    Ranker ranker(intent);
    ranker.set_per_file(0);  // every window is the same file; the line budget below bounds the output
    // The meaning index holds LSP code files only; other files rank by BM25 alone. A Loom failure fails this read
    // (require_loom stops the tool call first); while the index is still building, BM25 answers and the note says so.
    bool dense = embed_built() && lsp_read_required(native_path(utf8(target.full(target.parts.size()))), {});
    if (dense)
        ranker.set_dense(meaning_hunk_scorer(intent, context, request_deadline(Clock::time_point::max())),
                         meaning_weight_for(intent));
    const std::vector<Ranked> ranked = [&] {
        try {
            return ranker.rank(candidates, cancelled);
        } catch (const MeaningUnavailable& unavailable) {
            if (!unavailable.warming) throw;
            if (cancelled && cancelled->load()) fail("read_file cancelled");
            dense = false;
            ranker.set_dense({}, 0.0);
            out += "[index_status: warming; meaning index building; keyword ranking used until ready]\n";
            return ranker.rank(candidates, cancelled);
        }
    }();
    const Json rank_report = ranker.report();
    const int64_t rerank_scored = rank_report.get("rerank_scored") ? rank_report.get("rerank_scored")->integer() : 0;
    const int64_t rerank_dropped = rank_report.get("rerank_dropped") ? rank_report.get("rerank_dropped")->integer() : 0;
    const auto score_text = [&](const char* key) {
        const Json* value = rank_report.get(key);
        if (!value) return std::string("the rerank threshold");
        if (const auto* real = std::get_if<double>(&value->value)) return "score " + std::to_string(*real);
        if (const auto* whole = std::get_if<int64_t>(&value->value)) return "score " + std::to_string(*whole);
        return std::string("the rerank threshold");
    };
    if (ranked.empty() || (!dense && std::none_of(ranked.begin(), ranked.end(), [](const Ranked& pick) { return pick.score > 0; }))) {
        if (rerank_dropped > 0)
            out += "[intent: Loom dropped all " + std::to_string(rerank_dropped) + " candidate windows below " +
                   score_text("rerank_min") + "; lower SHGREP_RERANK_MIN or read without intent]\n";
        else
        out += "[intent: no line of this file contains the intent's words; read without intent for source text, or "
               "pass offset/limit for a raw window]\n";
        return;
    }
    std::vector<char> picked(line_count, 0);
    uint64_t used = 0;
    size_t windows_used = 0;
    for (const Ranked& pick : ranked) {
        if (used >= intent_read_lines || windows_used == intent_max_windows) break;
        if (!dense && !pick.reranked && pick.score <= 0) continue;
        const RankCandidate& window = candidates[pick.index];
        uint64_t added = 0;
        for (uint64_t i = window.first_line - 1; i < window.last_line && used < intent_read_lines; ++i)
            if (!picked[i]) { picked[i] = 1; ++used; ++added; }
        if (added) ++windows_used;
    }
    // Short gaps cost less shown than marked.
    for (uint64_t i = 0; i < line_count;) {
        check_cancelled(cancelled);
        if (picked[i]) { ++i; continue; }
        uint64_t end = i;
        while (end < line_count && !picked[end]) ++end;
        if (i > 0 && end < line_count && end - i <= 2 && end - i <= intent_read_lines - used)
            for (uint64_t g = i; g < end; ++g) { picked[g] = 1; ++used; }
        i = end;
    }
    uint64_t shown = 0;
    for (uint64_t i = 0; i < line_count;) {
        if (cancelled && cancelled->load()) fail("read_file cancelled");
        uint64_t end = i;
        while (end < line_count && picked[end] == picked[i]) ++end;
        if (picked[i]) {
            for (uint64_t k = i; k < end; ++k) {
                out += std::to_string(k + 1) + " | ";
                std::string_view line = body.substr(lines[k], lines[k + 1] - lines[k]);
                if (line.ends_with('\n')) {
                    line.remove_suffix(1);
                    if (line.ends_with('\r')) line.remove_suffix(1);
                }
                out.append(line);
                out.push_back('\n');
            }
            shown += end - i;
        } else {
            out += end - i == 1 ? "... line " + std::to_string(i + 1) + " skipped\n"
                                : "... lines " + std::to_string(i + 1) + "-" + std::to_string(end) + " skipped\n";
        }
        i = end;
    }
    const RankCandidate& best = candidates[ranked.front().index];
    std::string note = "[intent: showed " + std::to_string(shown) + " of " + std::to_string(line_count) + " lines in " +
                       std::to_string(windows_used) + (windows_used == 1 ? " window" : " windows") + ", ranked by " +
                       (dense ? "meaning + BM25" : "BM25");
    if (rerank_scored > 0) note += ", reranked by Loom";
    if (rerank_dropped > 0) note += ", dropped " + std::to_string(rerank_dropped) + " below " + score_text("rerank_min");
    note += "; best match lines " + std::to_string(best.first_line) + "-" + std::to_string(best.last_line) +
            ". For more, pass offset/limit for a raw window or read a symbol with lsp method=lsp.read_symbol]\n";
    out += note;
}

// "json" (default) or "compact"/"outline": how a symbol overview is shown.
std::string outline_format(const Json& args) {
    const std::string format = args.get("format") ? string_arg(args, "format") : "json";
    if (format != "compact" && format != "outline" && format != "json") fail("format must be compact, outline, or json");
    return format;
}

// PERF: an overview as one line per symbol, "LINE kind name_path", about a fifth of the json with its ranges. The
//   name_path is exactly what read_file name_path, search and edit_file take next.
Json semantic_file_result(const Json& result, const Json& file) {
    Json::Object value = file.object();
    Json::Array selected;
    const auto& items = result.get("results")->array();
    const size_t first = std::min(static_cast<size_t>(file.get("result_offset")->integer()), items.size());
    const size_t count = std::min(static_cast<size_t>(file.get("result_count")->integer()), items.size() - first);
    for (size_t i = 0; i < count; ++i) selected.push_back(items[first + i]);
    value.erase("result_offset"); value.erase("result_count");
    value["results"] = std::move(selected);
    return value;
}

// Status before content: partial results, index progress, skipped and unanswered files and per-file errors lead the
// response, so an agent sees an incomplete answer is incomplete before it acts on the results (arXiv 2606.14476).
std::string semantic_read_notes(const Json& result) {
    std::string out;
    if (const Json* partial = result.get("partial"); partial && partial->boolean()) {
        // A folder walk cut short names how far it got; otherwise partial means a server still indexing.
        const Json* note = result.get("coverage_note");
        out += partial_results_note(note && std::holds_alternative<std::string>(note->value) ? note->string() : "");
    }
    // A project-scope answer that could not reach other translation units says so once, in the same shape as the other
    // notes: the rows describe this file completely and the workspace incompletely. When the index is still building,
    // the index_warming note below already says it.
    if (const Json* coverage = result.get("coverage");
        coverage && std::holds_alternative<std::string>(coverage->value) && coverage->string() == "file" &&
        !result.get("index_warming")) {
        const Json* reason = result.get("coverage_reason");
        out += "[coverage: this translation unit only";
        if (reason && std::holds_alternative<std::string>(reason->value)) out += ": " + reason->string();
        out += "]\n";
    }
    if (const Json* warming = result.get("index_warming")) {
        const auto show = [&](const Json& details) {
            if (!std::holds_alternative<Json::Object>(details.value)) return;
            const auto text = [&](const char* key) {
                const Json* item = details.get(key);
                return item && std::holds_alternative<std::string>(item->value) ? item->string() : std::string{};
            };
            std::string line = text("server");
            if (line.empty()) line = "language server";
            const std::string busy = text("indexing");
            line += busy.empty() ? ": indexing progress unavailable" : ": " + busy;
            if (const Json* count = details.get("file_count"); count && std::holds_alternative<int64_t>(count->value))
                line += " (" + std::to_string(count->integer()) + " files affected)";
            out += "[index progress: " + line + "]\n";
        };
        if (std::holds_alternative<Json::Array>(warming->value))
            for (const auto& details : warming->array()) show(details);
        else show(*warming);
    }
    if (const Json* skipped = result.get("skipped_note"); skipped && std::holds_alternative<std::string>(skipped->value))
        out += "[skipped: " + skipped->string() + "]\n";
    if (const Json* unanswered = result.get("unanswered_note"); unanswered && std::holds_alternative<std::string>(unanswered->value))
        out += "[unanswered: " + unanswered->string() + "]\n";
    if (const Json* errors = result.get("errors"))
        for (const auto& error : errors->array())
            out += "[error " + error.get("path")->string() + ": " + error.get("error")->string() + "]\n";
    return out;
}

// Labeled text matches after an LSP failure: content, so it follows the semantic results.
std::string semantic_fallback_text(const Json& result) {
    const Json* fallback = result.get("fallback_text");
    return fallback ? fallback->string() : std::string();
}

std::string_view semantic_source(const Json& result) {
    if (const Json* backend = result.get("backend"))
        if (const auto* value = std::get_if<std::string>(&backend->value); value && !value->empty()) return *value;
    return "lsp";
}

std::string compact_outline(const Json& result, bool symbol_text = false) {
    if (const Json* files = result.get("files")) {
        std::string out;
        for (const auto& file : files->array()) {
            if (!file.get("path") && file.get("requested_path"))
                out += "[scope " + file.get("requested_path")->string() + "]\n";
            out += compact_outline(semantic_file_result(result, file), symbol_text);
        }
        return semantic_read_notes(result) + out + semantic_fallback_text(result);
    }
    static constexpr const char* kinds[] = {"unknown", "file", "module", "namespace", "package", "class", "method", "property",
        "field", "constructor", "enum", "interface", "function", "variable", "constant", "string", "number", "boolean",
        "array", "object", "key", "null", "enumMember", "struct", "event", "operator", "typeParameter"};
    const Json* items = result.get("results");
    const size_t count = items ? items->array().size() : 0;
    std::string out;
    const Json* file = result.get("path");
    if (file) {
        // No sha256/mtime in the text outline: format=json keeps them (see the symbol body header).
        out = "[outline " + file->string() + " | " + std::to_string(count) + " symbols";
    } else {
        std::set<std::string> files;
        if (items) for (const auto& item : items->array()) if (const Json* p = item.get("path")) files.insert(p->string());
        out = "[outline | " + std::to_string(count) + " symbols in " + std::to_string(files.size()) + " files";
    }
    out += " | source: ";
    out += semantic_source(result);
    out += "]\n";
    std::string current, current_parent;
    bool parent_shown = false;
    if (items) for (const auto& item : items->array()) {
        const Json* path = item.get("path");
        if (!file && path && path->string() != current) {
            current = path->string();
            parent_shown = false;
            out += current + "\n";
        }
        const Json* kind = item.get("kind");
        const int64_t k = kind && std::holds_alternative<int64_t>(kind->value) ? kind->integer() : 0;
        const Json* range = item.get("range");
        const int64_t first = range && range->get("start_line") ? range->get("start_line")->integer()
            : (item.get("line") ? item.get("line")->integer() : 0);
        int64_t last = range && range->get("end_line") ? range->get("end_line")->integer() : first;
        if (range && range->get("end_column") && range->get("end_column")->integer() == 1 && last > first) --last;
        const Json* kind_name = item.get("kind_name");
        const std::string shown_kind = kind_name && std::holds_alternative<std::string>(kind_name->value)
            ? kind_name->string() : kinds[k >= 1 && k <= 26 ? k : 0];
        const std::string name_path = item.get("name_path") ? item.get("name_path")->string() : "";
        const size_t slash = name_path.rfind('/');
        const std::string parent = slash == std::string::npos ? "" : name_path.substr(0, slash);
        const std::string name = slash == std::string::npos ? name_path : name_path.substr(slash + 1);
        if (!parent_shown || parent != current_parent) {
            if (!parent.empty()) out += (file ? "" : "  ") + std::string("[inside ") + parent + "]\n";
            else if (parent_shown && !current_parent.empty()) out += (file ? "" : "  ") + std::string("[top level]\n");
            current_parent = parent;
            parent_shown = true;
        }
        out += (file ? "" : "  ") + shown_kind + " " + name + " L" + std::to_string(first) + "-" + std::to_string(last);
        if (const Json* line_text = symbol_text ? item.get("line_text") : nullptr;
            line_text && std::holds_alternative<std::string>(line_text->value)) {
            const std::string& shown = line_text->string();
            const size_t start = shown.find_first_not_of(" \t");
            if (start != std::string::npos) out += " | " + shown.substr(start, 200);
        }
        out += "\n";
    }
    if (!count) out += "(no symbols)\n";
    return semantic_read_notes(result) + out + semantic_fallback_text(result);
}

void slice_symbol_bodies(Json& result, uint64_t requested_first, uint64_t limit,
                         const std::shared_ptr<std::atomic_bool>& cancelled) {
    auto& object = std::get<Json::Object>(result.value);
    auto found = object.find("results");
    if (found == object.end()) return;
    for (auto& item : std::get<Json::Array>(found->second.value)) {
        if (cancelled && cancelled->load()) fail("symbol read cancelled");
        if (Clock::now() >= request_deadline(Clock::time_point::max())) fail("symbol read timed out");
        const Json* body_value = item.get("body");
        if (!body_value) continue;
        const std::string original = body_value->string();
        const auto next_line = [&](size_t at) {
            const size_t end = original.find_first_of("\r\n", at);
            if (end == std::string::npos) return original.size();
            return end + ((original[end] == '\r' && end + 1 < original.size() && original[end + 1] == '\n') ? 2 : 1);
        };
        uint64_t lines = 0;
        for (size_t at = 0; at < original.size(); at = next_line(at)) {
            if ((lines & 1023) == 0) {
                if (cancelled && cancelled->load()) fail("symbol read cancelled");
                if (Clock::now() >= request_deadline(Clock::time_point::max())) fail("symbol read timed out");
            }
            ++lines;
        }
        // Agents pass the file line they saw (in an outline or a search hit) as offset: a value inside the symbol's
        // absolute line range is read as that line. An offset past the body in both readings shows the body from its
        // first line instead of failing: 8 refused reads in the 2026-11 agent runs. offset_note says which applied.
        uint64_t first = requested_first;
        if (first > lines + 1) {
            const Json* symbol_range = item.get("range");
            const int64_t symbol_start = symbol_range && symbol_range->get("start_line")
                ? symbol_range->get("start_line")->integer() : (item.get("line") ? item.get("line")->integer() : 1);
            const auto absolute = static_cast<int64_t>(first);
            auto& noted = std::get<Json::Object>(item.value);
            if (absolute >= symbol_start && absolute < symbol_start + static_cast<int64_t>(lines)) {
                first = static_cast<uint64_t>(absolute - symbol_start + 1);
                noted["offset_note"] = "offset " + std::to_string(absolute) + " was read as a file line: line " +
                                       std::to_string(first) + " of the symbol";
            } else {
                noted["offset_note"] = "offset " + std::to_string(absolute) + " is past this symbol's " +
                                       std::to_string(lines) + " lines; the body is shown from its first line";
                first = 1;
            }
        }
        size_t begin = 0;
        for (uint64_t line = 1; line < first && begin < original.size(); ++line) {
            if ((line & 1023) == 0) {
                if (cancelled && cancelled->load()) fail("symbol read cancelled");
                if (Clock::now() >= request_deadline(Clock::time_point::max())) fail("symbol read timed out");
            }
            begin = next_line(begin);
        }
        size_t end = begin;
        uint64_t shown = 0;
        while (end < original.size() && shown < limit) {
            if (cancelled && cancelled->load()) fail("symbol read cancelled");
            if (Clock::now() >= request_deadline(Clock::time_point::max())) fail("symbol read timed out");
            ++shown;
            end = next_line(end);
        }
        const Json* range = item.get("range");
        const int64_t start = range && range->get("start_line")
            ? range->get("start_line")->integer() : (item.get("line") ? item.get("line")->integer() : 1);
        auto& fields = std::get<Json::Object>(item.value);
        fields["body"] = original.substr(begin, end - begin);
        fields["body_start_line"] = start + static_cast<int64_t>(first - 1);
        fields["body_end_line"] = start + static_cast<int64_t>(first - 1 + shown) - 1;
        fields["body_complete"] = begin == 0 && end == original.size();
        if (end < original.size()) fields["next_offset"] = first + shown;
        if (auto actual = fields.find("body_range"); actual != fields.end()) {
            auto& coordinates = std::get<Json::Object>(actual->second.value);
            const int64_t slice_line = start + static_cast<int64_t>(first - 1);
            if (begin == end && begin == original.size()) {
                coordinates["start_line"] = coordinates.at("end_line");
                coordinates["start_column"] = coordinates.at("end_column");
                fields["body_start_line"] = coordinates.at("end_line");
                fields["body_end_line"] = coordinates.at("end_line").integer() - 1;
                continue;
            }
            coordinates["start_line"] = slice_line;
            coordinates["start_column"] = 1;
            int64_t end_line = slice_line;
            size_t last_start = begin;
            for (size_t pos = begin; pos < end;) {
                if (original[pos] == '\r' || original[pos] == '\n') {
                    if (original[pos] == '\r' && pos + 1 < end && original[pos + 1] == '\n') ++pos;
                    ++end_line;
                    last_start = ++pos;
                } else ++pos;
            }
            const size_t length = end - last_start;
#if defined(__linux__)
            size_t columns = 0;
            const auto* tail = reinterpret_cast<const unsigned char*>(original.data() + last_start);
            for (size_t at = 0; at < length;) {
                const size_t bytes = utf8_length(tail + at, length - at);
                if (!bytes) fail("symbol body contains invalid UTF-8");
                // LSP columns count UTF-16 units, including surrogate pairs.
                columns += bytes == 4 ? 2 : 1;
                at += bytes;
            }
#else
            const int columns = length ? MultiByteToWideChar(CP_UTF8, MB_ERR_INVALID_CHARS,
                original.data() + last_start, static_cast<int>(length), nullptr, 0) : 0;
            if (length && columns == 0) fail("symbol body contains invalid UTF-8");
#endif
            coordinates["end_line"] = end_line;
            coordinates["end_column"] = static_cast<int64_t>(columns) + 1;
        }
    }
}

Json read_file(const Json& args, const SearchContext& context, const std::shared_ptr<std::atomic_bool>& cancelled,
               ReadBatch* batch = nullptr) {
    if (const Json* windows = args.get("windows")) {
        if (!context.direct_file_tools) fail("windows is available through the direct read_file tool");
        // A top-level path that every window repeats is redundant, not a conflict: agents send it (2026-11 runs) and
        // the refusal cost a turn. A path no window repeats stays refused. UsageError, since the next call fixes it.
        std::string window_path;
        if (const Json* top = args.get("path")) {
            if (!std::holds_alternative<std::string>(top->value))
                throw UsageError("read_file windows path must be a string; each window carries its own path");
            window_path = top->string();
        }
        for (const auto& [key, value] : args.object()) {
            (void)value;
            if (key == "path") continue;
            if (key != "windows" && key != "operation" && key != "line_numbers" &&
                key != "metadata" && key != "timeout_ms")
                fail("read_file windows cannot be combined with " + key);
        }
        if (args.get("operation") && string_arg(args, "operation") != "text")
            fail("read_file windows requires operation=text");
        // Sixteen ranges: the ranges an answer needs fit one call. With four, 18 of 30 window reads in the 2026-11-23
        // Harbor runs hit the cap and the agent paid another round trip (whole prompt resent) for the rest; with eight,
        // serious-3 nebula-001 sent 9 ranges of one file and lost a turn to the refusal. The windows share
        // windows_total_bytes (below the read_file offload limit of 65536 bytes, with room for headers), so the reply
        // stays inline: a window past its share is paged and names the offset to continue from instead of the whole
        // reply being saved to a file. Sixteen windows still get about 3.9 KB each.
        constexpr size_t max_read_windows = 16;
        constexpr size_t windows_total_bytes = 62 * 1024;
        const auto& list = windows->array();
        if (list.empty() || list.size() > max_read_windows)
            throw UsageError("read_file windows takes 1-" + std::to_string(max_read_windows) + " ranges; got " +
                             std::to_string(list.size()) + ". Split the rest into a second call");
        std::vector<Json::Object> requests;
        for (const auto& window : list) {
            auto request = window.object();
            // A window without its own path reads the top-level path; a window that names one wins. Naming the file once
            // and the ranges after it is the same request, not a conflict (2026-11 runs lost a turn to both spellings).
            if (!request.contains("path")) {
                if (window_path.empty())
                    throw UsageError("each window needs a path, or one top-level path that every window reads");
                request["path"] = window_path;
            }
            if (!request.contains("offset") || !request.contains("limit"))
                throw UsageError("each window needs offset and limit");
            for (const auto& [key, value] : request) {
                (void)value;
                if (key != "path" && key != "offset" && key != "limit")
                    throw UsageError("a window takes path, offset and limit only; " + key + " belongs on the call");
            }
            request["operation"] = "text";
            for (const char* key : {"line_numbers", "metadata"})
                if (const Json* value = args.get(key)) request[key] = *value;
            requests.push_back(std::move(request));
        }
        SearchContext bounded = context;
        std::string output;
        ReadBatch snapshots;
        for (size_t index = 0; index < requests.size(); ++index) {
            const auto& request = requests[index];
            check_cancelled(cancelled);
            // Each window gets an equal part of what is left, at most direct_window_bytes: a short window leaves its
            // unused part to the windows after it. Up to three windows keep the full direct_window_bytes each.
            const size_t left = windows_total_bytes > output.size() ? windows_total_bytes - output.size() : 0;
            bounded.text_page_bytes = std::max<size_t>(1024, std::min(direct_window_bytes, left / (requests.size() - index)));
            auto* evidence = context.read_evidence;
            const size_t first_span = evidence ? evidence->size() : 0;
            try {
                const Json page = read_file(request, bounded, cancelled, &snapshots);
                if (evidence) {
                    for (size_t i = first_span; i < evidence->size(); ++i) {
                        auto& span = (*evidence)[i];
                        span.begin += output.size();
                        for (auto& end : span.line_ends) end += output.size();
                    }
                }
                output += page.get("text")->string();
            } catch (const std::exception& e) {
                if (evidence) evidence->resize(first_span);
                check_cancelled(cancelled);
                output += "[error " + request.at("path").dump() + ": " + e.what() + "]\n";
            }
        }
        return Json::Object{{"text", std::move(output)}};
    }
    // Default page of a text file when no limit is supplied.
    constexpr uint64_t text_page_lines = 100;
    const std::vector<std::string> paths = path_args(args);
    ReadOptions options;
    options.cancelled = cancelled;
    options.offset = static_cast<uint64_t>(int_arg(args, "offset", 1, 1, INT64_MAX));
    options.limit = args.get("limit") ? static_cast<uint64_t>(int_arg(args, "limit", 1, 1, INT64_MAX)) : UINT64_MAX;
    options.numbers = bool_arg(args, "line_numbers", false);
    options.metadata = bool_arg(args, "metadata", false);
    options.suggest_more = !context.direct_file_tools || !args.get("limit");
    const std::string operation = args.get("operation") ? string_arg(args, "operation") : "auto";
    if (operation != "auto" && operation != "text" && operation != "overview" && operation != "symbol")
        fail("read_file operation must be auto, text, overview, or symbol");
    if (operation == "text" && args.get("name_path")) fail("operation=text does not accept name_path");
    const bool requested_json = outline_format(args) == "json";
    const bool symbol_read = operation == "symbol" || args.get("name_path");
    if (args.get("full_lines") && bool_arg(args, "full_lines", false) && !symbol_read)
        fail("full_lines requires a symbol read");
    if (args.get("format") && (operation == "text" || (!symbol_read && (args.get("offset") || args.get("limit")))))
        fail("format is only for symbol reads and overviews");
    const bool text_mode = !symbol_read && (operation == "text" || args.get("offset") || args.get("limit"));
    const bool outline_first = bool_arg(args, "outline_first", false);
    const bool json_format = requested_json && !text_mode;
    if (text_mode && (args.get("depth") || args.get("include_kinds") || args.get("exclude_kinds")))
        fail("depth/include_kinds/exclude_kinds require a symbol read");
    if ((args.get("offset") || args.get("limit")) && operation == "overview")
        fail("offset/limit require text or symbol reads");
    // intent: a task-conditioned read (render_intent_lines) that picks the file's lines itself.
    std::string intent = args.get("intent") ? string_arg(args, "intent") : std::string();
    if (intent.find_first_not_of(" \t\r\n") == std::string::npos) intent.clear();
    if (!intent.empty()) {
        if (symbol_read) fail("intent reads the lines of a whole file; drop name_path, or drop intent to read the symbol");
        if (args.get("offset") || args.get("limit"))
            fail("intent picks the lines itself (at most 72); drop offset/limit, or drop intent for a raw window");
        if (operation == "overview") fail("operation=overview takes no intent");
        if (args.get("format")) fail("format is only for symbol reads and overviews");
    }
    std::string out, access_note, common_folder;
    if (paths.size() > 1) {
        try {
            std::wstring folder;
            bool shared = true;
            for (const auto& path : paths) {
                const Target target = resolve(context, path);
                if (target.parts.empty()) { shared = false; break; }
                const std::wstring parent = target.full(target.parts.size() - 1);
                if (folder.empty()) folder = parent;
                else if (!same_name(folder, parent.c_str())) { shared = false; break; }
            }
            if (shared) try_utf8(folder, common_folder);
        } catch (const std::exception&) {
            common_folder.clear();  // Per-path errors are still handled by the normal read loop.
        }
    }
    bool folder_shown = false;
    bool semantic_attempted = false;
    Json::Array semantic_results, semantic_files, errors;
    auto add_note = [&](const std::string& note) { out += note; access_note += note; };
    for (const auto& path : paths) {
        if (cancelled && cancelled->load()) fail("read_file cancelled");
        bool path_semantic = false;
        auto read = [&] {
            const bool allow_fallback = bool_arg(args, "allow_text_fallback", false);
            bool directory = false;
            const SourceText descriptor = source_descriptor(context, path, &directory);
            if (!intent.empty()) {
                if (directory) fail(path + " is a folder; intent reads one file");
                const Target target = resolve(context, path);
                // First-root files show relative, as search output does (SourceText::first_root); other roots stay absolute.
                std::string header_path = target.first_root ? target.relative(target.parts.size()) : target.display();
                std::string basename;
                if (!common_folder.empty() && !target.parts.empty() && try_utf8(target.name(), basename)) {
                    if (!folder_shown) { out += "[folder " + common_folder + "]\n"; folder_shown = true; }
                    header_path = std::move(basename);
                }
                render_intent_lines(out, target, intent, header_path, options.metadata, context, cancelled);
                return;
            }
            // Explicit ranges read source text. An outline remains available on request.
            const bool code = !symbol_read && !directory && lsp_read_required(descriptor.path, descriptor.root);
            const bool window = code && (args.get("offset") || args.get("limit"));
            const bool redirected = text_mode && code && !window;
            // Research 02 (text-first read) and 11: a small code file read without a range comes back whole, as text.
            //   Agents read the outline and then the file anyway (40 outline-then-window pairs in 30 cases; the Nebula
            //   run still paid it on a 187-line C++ file), and the text needs no language server, so a cold one costs
            //   nothing here. Cap at 250 lines and 12 KB keeps one call cheaper than outline plus window. The outline is
            //   still one explicit call away with lsp.get_symbols_overview.
            const bool semantic = symbol_read || directory || operation == "overview" || (outline_first && !window);
            if (semantic) {
                path_semantic = true;
                semantic_attempted = true;
                if (operation == "symbol" && !args.get("name_path")) fail("symbol read requires name_path");
                if (args.get("line_numbers") && !redirected && !symbol_read)
                    fail("line_numbers is only for text or symbol reads");
                Json::Object query = args.object();
                query.erase("paths"); query.erase("format"); query.erase("allow_text_fallback"); query["path"] = path;
                query.erase("offset"); query.erase("limit"); query.erase("outline_first");
                query.erase("intent"); query.erase("metadata");  // read_file presentation options, not LSP query fields
                if (redirected || symbol_read) query.erase("line_numbers");
                query["include_body"] = symbol_read;
                if (symbol_read && !directory) query["require_match"] = true;
                try {
                    Json result = lsp_query(symbol_read ? "symbols" : "overview", query, context, cancelled);
                    if (symbol_read) slice_symbol_bodies(result, options.offset, options.limit, cancelled);
                    if (symbol_read || json_format) {
                        Json::Object metadata = result.object();
                        if (paths.size() > 1) metadata["requested_path"] = path;
                        metadata["result_offset"] = static_cast<uint64_t>(semantic_results.size());
                        const Json* items = result.get("results");
                        metadata["result_count"] = static_cast<uint64_t>(items ? items->array().size() : 0);
                        if (items) for (const auto& item : items->array()) semantic_results.push_back(item);
                        metadata.erase("results");
                        semantic_files.emplace_back(std::move(metadata));
                    } else {
                        out += compact_outline(result);
                    }
                    return;
                } catch (const IndexWarmingFailure&) {
                    // The server is still indexing. This read needs no symbol, so serve the file's text now: a partial
                    // outline made agents repeat the same read (#105), and the text answers the question anyway. A
                    // symbol read or an explicit overview still fails, because an outline is the only right answer.
                    // A directory needs the server's listing, so it keeps failing too.
                    if (directory || symbol_read || operation == "overview" || operation == "symbol") throw;
                    add_note("[language server still indexing: this read returns the file text; ask for "
                             "operation=overview once indexing finishes]\n");
                } catch (const LspFailure& e) {
                    // Symbol-relative offsets have no meaning without a
                    // successfully resolved symbol; never apply them to the file.
                    if (directory || !allow_fallback || (symbol_read && (args.get("offset") || args.get("limit")))) throw;
                    if ((cancelled && cancelled->load()) || Clock::now() >= request_deadline(Clock::time_point::max())) throw;
                    add_note(lsp_failure_banner(e.what(), "Explicit text fallback for " + path));
                }
            }
            ReadOptions text_options = options;
            if (!args.get("limit")) text_options.limit = window ? code_window_lines : text_page_lines;
            text_options.whole_small_code = code && !window && !outline_first &&
                (operation == "auto" || operation == "text") && !json_format && search_lsp_policy_upgrade();
            // Room for the status line, so a paged response stays under the offload threshold and is not copied.
            constexpr size_t status_reserve = 256;
            // A ranged direct read reaches here with a page size only from read_file windows, which set each window's
            // share of their total; the share is used as given (it was raised to direct_window_bytes before 8 windows).
            if (context.text_page_bytes) {
                const size_t page_bytes = context.text_page_bytes;
                text_options.max_out = page_bytes > status_reserve ? page_bytes - status_reserve : 0;
            }
            const Target target = resolve(context, path);
            // First-root files show relative, as search output does (SourceText::first_root); other roots stay absolute.
            std::string header_path = target.first_root ? target.relative(target.parts.size()) : target.display();
            std::string basename;
            if (!common_folder.empty() && !target.parts.empty() && try_utf8(target.name(), basename)) {
                if (!folder_shown) { out += "[folder " + common_folder + "]\n"; folder_shown = true; }
                header_path = std::move(basename);
            }
            render_file(out, target, text_options, header_path, context, batch);
        };
        if (!args.get("paths")) read();
        else {
            try { read(); }
            catch (const IndexWarmingFailure& e) {
                Json details = e.details;
                if (std::holds_alternative<Json::Object>(details.value)) std::get<Json::Object>(details.value)["path"] = path;
                throw IndexWarmingFailure(path + ": " + e.what(), std::move(details));
            }
            catch (const SymbolLookupFailure& e) {
                Json details = e.details;
                if (std::holds_alternative<Json::Object>(details.value)) std::get<Json::Object>(details.value)["path"] = path;
                throw SymbolLookupFailure(path + ": " + e.what(), std::move(details));
            }
            catch (const LspFailure& e) {
                errors.emplace_back(Json::Object{{"path", path}, {"error", e.what()}});
                if (!symbol_read && (!json_format || !path_semantic)) add_note(lsp_failure_banner(path + ": " + e.what(),
                    "No automatic text fallback; use allow_text_fallback=true for files (folders have no text form)"));
            }
            catch (const std::exception& e) {
                errors.emplace_back(Json::Object{{"path", path}, {"error", e.what()}});
                if (!symbol_read && (!json_format || !path_semantic)) add_note("[error " + std::string(e.what()) + "]\n");
            }
        }
    }
    if (!semantic_files.empty() || ((symbol_read || (json_format && semantic_attempted)) && !errors.empty())) {
        Json::Object combined;
        if (paths.size() == 1 && semantic_files.size() == 1 && errors.empty() && out.empty()) {
            combined = semantic_files.front().object();
            combined.erase("result_offset"); combined.erase("result_count");
        } else {
            bool partial = false;
            for (const auto& file : semantic_files)
                if (const Json* value = file.get("partial"); value && value->boolean()) partial = true;
            combined = Json::Object{{"backend", "lsp"}, {"files", std::move(semantic_files)},
                                    {"errors", std::move(errors)}, {"partial", partial}};
            if (!out.empty()) combined["fallback_text"] = std::move(out);
        }
        combined["results"] = std::move(semantic_results);
        return Json::Object{{"structured_result", std::move(combined)}};
    }
    return Json::Object{{"text", std::move(out)}, {"access_note", std::move(access_note)}};
}

// ---- file_info ----

void info_one(std::string& out, const SearchContext& context, const std::string& requested) {
    const Target target = resolve(context, requested);
    const std::string path = target.display();
    Handle directory = target.parts.empty() ? Handle() : open_parent(target, false);
    Handle item;
    if (target.parts.empty()) item = open_root(target);
    else {
#if defined(__linux__)
        const auto name = utf8(target.name());
        int descriptor;
        do { descriptor = openat(directory.h, name.c_str(), O_PATH | O_CLOEXEC | O_NOFOLLOW); }
        while (descriptor < 0 && errno == EINTR);
        if (descriptor < 0) fail(path + ": " + std::strerror(errno));
        item = Handle(descriptor);
#else
        const NTSTATUS status = nt_open(directory.h, target.name(), FILE_READ_ATTRIBUTES, share_all, disposition_open,
                                        option_open_reparse_point, 0, item);
        if (status < 0) fail(path + ": " + status_text(status));
#endif
    }
    const uint32_t attributes = attributes_of(item.h, path);
    const FileInfo basic = basic_info(item.h, path);
    out += "[info " + path + "]\n";
    static constexpr std::pair<uint32_t, const char*> named_flags[] = {
        {read_only_attribute, "read-only"}, {hidden_attribute, "hidden"}, {0x4, "system"}};
    std::string flags;
    for (const auto& [bit, name] : named_flags)
        if (attributes & bit) flags += (flags.empty() ? "" : ", ") + std::string(name);
    const std::string mtime = "mtime: " + format_mtime(file_modified(basic)) + "\n";
    const std::string flag_line = flags.empty() ? "" : "attributes: " + flags + "\n";
    if (attributes & link_attribute) {
        out += "type: link (symbolic link, junction or other reparse point; not followed)\n" + mtime + flag_line;
        return;
    }
    if (attributes & directory_attribute) {
        out += "type: directory\n" + mtime + flag_line;
        return;
    }
#if defined(__linux__)
    if (!basic.regular()) { out += "type: other filesystem entry\n" + mtime + flag_line; return; }
#endif
    item.close();
    Handle file = open_file(directory.h, target, share_all);
    uint64_t size = 0;
    (void)native_io::size(file.h, size);
    out += "type: file\nsize: " + std::to_string(size) + " bytes\n" + mtime + flag_line;
    std::string raw;
    if (!read_all(file.h, path, max_text_bytes, raw)) {
        out += "content: not inspected (over 64 MiB)\n";
        return;
    }
    const TextFile text = decode(raw);
    if (context.record_user_reads)
        remember_read_snapshot(context, native_path(utf8(target.full(target.parts.size()))), sha256_hex(raw));
    if (text.binary) {
        out += "binary: yes (NUL byte at offset " + std::to_string(text.nul_offset) + ")\nsha256: " + sha256_hex(raw) + "\n";
        return;
    }
    out += "binary: no\nencoding: " + std::string(encoding_name(text.encoding)) +
           (text.invalid ? " (" + std::to_string(text.invalid) + " invalid byte sequences)" : "") +
           "\nlines: " + std::to_string(text.lines) + "\nline_endings: " + eol_name(text) +
           "\nfinal_newline: " + (text.final_newline ? "yes" : "no") + "\nsha256: " + sha256_hex(raw) + "\n";
}

Json file_info(const Json& args, const SearchContext& context) {
    const std::vector<std::string> paths = path_args(args);
    Budget budget(max_output_arg(args));
    std::string out;
    for (size_t i = 0; i < paths.size(); ++i) {
        std::string one;
        if (paths.size() == 1 && !args.get("paths")) info_one(one, context, paths[i]);
        else {
            try { info_one(one, context, paths[i]); }
            catch (const IndexWarmingFailure& e) {
                Json details = e.details;
                if (std::holds_alternative<Json::Object>(details.value)) std::get<Json::Object>(details.value)["path"] = paths[i];
                throw IndexWarmingFailure(paths[i] + ": " + e.what(), std::move(details));
            }
            catch (const SymbolLookupFailure& e) {
                Json details = e.details;
                if (std::holds_alternative<Json::Object>(details.value)) std::get<Json::Object>(details.value)["path"] = paths[i];
                throw SymbolLookupFailure(paths[i] + ": " + e.what(), std::move(details));
            }
            catch (const std::exception& e) { one = "[error " + std::string(e.what()) + "]\n"; }
        }
        if (!budget.fits(one)) {
            std::string unread;
            for (size_t j = i; j < paths.size(); ++j) unread += (unread.empty() ? "" : ", ") + paths[j];
            out += "[status output_limit: max_output_bytes=" + std::to_string(budget.max_output) +
                   " reached; not shown: " + unread + "]\n";
            break;
        }
        budget.take(one);
        out += one;
    }
    return Json::Object{{"text", std::move(out)}};
}

// ---- list_dir ----

struct Listing {
    bool hidden = false, no_ignore = false;
    uint64_t max_entries = 500;
    Budget budget{65536};
    Clock::time_point deadline;
    const std::shared_ptr<std::atomic_bool>* cancelled = nullptr;
    std::vector<uint64_t> buffer = std::vector<uint64_t>((64 * 1024) / sizeof(uint64_t));
    std::string out;
    uint64_t entries = 0, hidden_skipped = 0, ignored_skipped = 0, errors = 0;
    std::string status;  // empty while the listing is complete
};

// Lists directory, then descends into each subdirectory right after its own line, while depth allows.
// CONTRACT: same selection as search's walker: hidden items and .gitignore/.ignore matches are skipped unless
// asked for, reparse points are listed but never entered.
void list_tree(Listing& s, native_io::File directory, const std::wstring& path, const std::string& relative,
               const std::string& ignore_relative, std::shared_ptr<const IgnoreScope> scope, uint32_t depth) {
    std::vector<DirEntry> entries;
    if (!list_directory(directory, s.buffer, entries)) ++s.errors;
    if (!s.no_ignore) {
        bool gitignore = false, dotignore = false, git_dir = false;
        for (const auto& entry : entries) note_rule_file(entry.name, entry.attributes, gitignore, dotignore, git_dir);
        if (gitignore || dotignore || git_dir) {
            auto next = std::make_shared<IgnoreScope>();
            next->parent = scope;
            read_ignore_rules(path, ignore_relative, gitignore, dotignore, next->rules, directory, git_dir);
            if (!next->rules.empty()) scope = std::move(next);
        }
    }
    std::sort(entries.begin(), entries.end(), [](const DirEntry& a, const DirEntry& b) {
#if defined(__linux__)
        return a.name < b.name;
#else
        const int order = CompareStringOrdinal(a.name.data(), static_cast<int>(a.name.size()), b.name.data(),
                                               static_cast<int>(b.name.size()), TRUE);
        return order == CSTR_LESS_THAN || (order == CSTR_EQUAL && a.name < b.name);
#endif
    });
    std::string name, child, line;
    for (const auto& entry : entries) {
        if (!s.status.empty()) return;
        if (s.cancelled && *s.cancelled && (*s.cancelled)->load()) { s.status = "cancelled"; return; }
        if (Clock::now() > s.deadline) { s.status = "timeout"; return; }
        if (!try_utf8(entry.name, name) || name.empty()) { ++s.errors; continue; }
        const bool is_directory = (entry.attributes & directory_attribute) != 0;
        const bool link = (entry.attributes & link_attribute) != 0;
        child = relative == "." ? name : relative + "/" + name;
        if (!s.hidden && (name.front() == '.' || (entry.attributes & hidden_attribute))) { ++s.hidden_skipped; continue; }
        const std::string ignore_child = ignore_relative.empty() ? name : ignore_relative + "/" + name;
        if (!s.no_ignore && ignored_path(scope.get(), ignore_child, is_directory)) { ++s.ignored_skipped; continue; }
        if (link) line = "l " + child + (is_directory ? "/" : "") + "\n";
        else if (is_directory) line = "d " + child + "/\n";
        else line = "f " + child + " " + std::to_string(entry.size) + "\n";
        if (s.entries >= s.max_entries) { s.status = "limit"; return; }
        if (!s.budget.fits(line)) { s.status = "output_limit"; return; }
        s.budget.take(line);
        s.out += line;
        ++s.entries;
        // Shown to the model; a missing language server for this file type is named after the call (#101).
        if (!is_directory && !link) lsp_note_listed_file(name);
        if (!is_directory || link || depth <= 1) continue;
        bool denied = false;
        Handle sub(open_relative(directory, entry.name, true, denied));
        if (!sub) { ++s.errors; continue; }
        list_tree(s, sub.h, join_path(path, entry.name), child, ignore_child, scope, depth - 1);
    }
}

Json list_dir(const Json& args, const SearchContext& context, const std::shared_ptr<std::atomic_bool>& cancelled) {
    const Target target = resolve(context, args.get("path") ? string_arg(args, "path") : std::string("."));
    const auto depth = static_cast<uint32_t>(int_arg(args, "depth", 1, 1, 32));
    Listing s;
    // CONTRACT: list_dir applies search's filters by default; hidden true and no_ignore true opt out of them.
    s.hidden = bool_arg(args, "hidden", false);
    s.no_ignore = bool_arg(args, "no_ignore", false);
    s.max_entries = args.get("max_results") ? static_cast<uint64_t>(int_arg(args, "max_results", 500, 1, 10000)) : UINT64_MAX;
    s.budget = Budget(max_output_arg(args));
    const auto timeout = int_arg(args, "timeout_ms", 30000, 1, 300000);
    s.deadline = Clock::now() + std::chrono::milliseconds(timeout);
    s.cancelled = &cancelled;
    const std::string path = target.display();
    Handle directory = open_root(target);
    std::shared_ptr<const IgnoreScope> scope;
    std::string ignore_relative;
    // CONTRACT: ignore coordinates stay relative to the configured root; output stays relative to the listing.
    for (size_t i = 0; i < target.parts.size(); ++i) {
        if (cancelled && cancelled->load()) fail("request cancelled");
        if (Clock::now() > s.deadline) fail("listing timed out while opening its directory");
        if (!s.no_ignore) {
            auto ancestor = std::make_shared<IgnoreScope>();
            ancestor->parent = scope;
            read_ignore_rules(final_path(directory.h), ignore_relative, true, true, ancestor->rules, directory.h);
            if (!ancestor->rules.empty()) scope = std::move(ancestor);
        }
        Handle child;
#if defined(__linux__)
        try {
            auto opened = posix_fs::child_directory(directory.h, utf8(target.parts[i]));
            child = Handle(opened.release());
        } catch (const std::runtime_error& error) { fail(target.display(i + 1) + ": " + error.what()); }
#else
        const NTSTATUS status = nt_open(directory.h, target.parts[i], directory_access, share_all, disposition_open,
                                        option_directory | option_open_reparse_point, 0, child);
        if (status == status_not_directory) fail(path + " is a file; use read_file or file_info");
        if (status < 0) fail(path + ": " + status_text(status));
#endif
        refuse_link(child.h, target.display(i + 1));
        directory = std::move(child);
        ignore_relative = target.relative(i + 1);
    }
    const std::string header = "[dir " + path + " | depth " + std::to_string(depth) + "]\n";
    s.budget.take(header);
    list_tree(s, directory.h, final_path(directory.h), ".", ignore_relative, scope, depth);
    std::string out = header + s.out;
    if (s.entries == 0 && s.status.empty()) out += "(no entries shown)\n";
    if (s.hidden_skipped || s.ignored_skipped) {
        out += "[not shown:";
        if (s.hidden_skipped) out += " " + std::to_string(s.hidden_skipped) + " hidden (hidden: false hid them)";
        if (s.ignored_skipped)
            out += std::string(s.hidden_skipped ? "," : "") + " " + std::to_string(s.ignored_skipped) +
                   " ignored by .gitignore/.ignore/.shignore (no_ignore: false hid them)";
        out += "]\n";
    }
    if (s.errors) out += "[" + std::to_string(s.errors) + " entries or directories could not be read]\n";
    if (s.status == "limit")
        out += "[status limit: stopped at max_results=" + std::to_string(s.max_entries) +
               " entries; list a subdirectory, lower depth or raise max_results]\n";
    else if (s.status == "output_limit")
        out += "[status output_limit: stopped at max_output_bytes=" + std::to_string(s.budget.max_output) +
               "; list a subdirectory or lower depth]\n";
    else if (s.status == "timeout")
        out += "[status timeout: stopped after " + std::to_string(timeout) + " ms; the listing is partial]\n";
    else if (s.status == "cancelled") out += "[status cancelled: the listing is partial]\n";
    return Json::Object{{"text", std::move(out)}};
}

// ---- Atomic writes ----

// CONTRACT: serializes this process's writes, so concurrent requests cannot interleave read-modify-write cycles.
std::mutex& write_mutex() {
    static std::mutex mutex;
    return mutex;
}

// FILE_RENAME_INFORMATION (ntifs.h). Its first member is the BOOLEAN ReplaceIfExists for FileRenameInformation and
// the ULONG Flags of FileRenameInformationEx (Windows 10 1607).
#if defined(_WIN32)
struct RenameInfo {
    DWORD flags;
    HANDLE root;
    DWORD name_bytes;
    WCHAR name[1];
};
static_assert(offsetof(RenameInfo, root) == offsetof(FILE_RENAME_INFO, RootDirectory));
static_assert(offsetof(RenameInfo, name) == offsetof(FILE_RENAME_INFO, FileName));
constexpr DWORD rename_replace_if_exists = 0x1, rename_posix_semantics = 0x2;
constexpr ULONG file_rename_information = 10, file_rename_information_ex = 65;

// COMPAT: kernel32's SetFileInformationByHandle(FileRenameInfo) expands FileName against the process's current
// directory before renaming, so a bare name moved the file into the working directory and a RootDirectory handle
// was rejected as an invalid parameter. NtSetInformationFile takes the name as given, relative to RootDirectory.
using NtSetInformationFileFn = NTSTATUS(NTAPI*)(HANDLE, IO_STATUS_BLOCK*, void*, ULONG, ULONG);
NtSetInformationFileFn nt_set_information_file() {
    static const auto function = reinterpret_cast<NtSetInformationFileFn>(
        GetProcAddress(GetModuleHandleW(L"ntdll.dll"), "NtSetInformationFile"));
    return function;
}

// Renames the open item to name inside the open directory target_directory. Returns 0 or a Win32 error. original,
// when given, is an open handle to the file being replaced.
// CONTRACT: name is a single component; the target is reached through the directory handle, never a path string.
DWORD rename_handle(HANDLE item, HANDLE target_directory, const std::wstring& name, bool replace, Handle* original) {
    const NtSetInformationFileFn set_information = nt_set_information_file();
    if (!set_information) return ERROR_PROC_NOT_FOUND;
    std::vector<unsigned char> buffer(sizeof(RenameInfo) + name.size() * sizeof(wchar_t));
    auto* info = reinterpret_cast<RenameInfo*>(buffer.data());
    info->root = target_directory;
    info->name_bytes = static_cast<DWORD>(name.size() * sizeof(wchar_t));
    std::memcpy(info->name, name.data(), info->name_bytes);
    // POSIX semantics replace a target that is still open (with delete sharing), such as our own original handle.
    info->flags = rename_posix_semantics | (replace ? rename_replace_if_exists : 0);
    const auto size = static_cast<ULONG>(buffer.size());
    IO_STATUS_BLOCK io{};
    NTSTATUS status = set_information(item, &io, info, size, file_rename_information_ex);
    if (status >= 0) return 0;
    const auto code = static_cast<uint32_t>(status);
    // STATUS_INVALID_PARAMETER, STATUS_INVALID_INFO_CLASS, STATUS_NOT_SUPPORTED
    if (code != 0xC000000D && code != 0xC0000003 && code != 0xC00000BB) return RtlNtStatusToDosError(status);
    // COMPAT: FAT, exFAT and Windows before 10 1607 lack POSIX renames, and a plain rename cannot replace an open
    // file, so the original handle is released first.
    if (original) original->close();
    info->flags = replace ? 1 : 0;
    status = set_information(item, &io, info, size, file_rename_information);
    return status >= 0 ? 0 : RtlNtStatusToDosError(status);
}

std::string rename_error(DWORD code) {
    if (code == ERROR_ALREADY_EXISTS || code == ERROR_FILE_EXISTS) return "already exists; pass overwrite: true to replace it";
    if (code == ERROR_NOT_SAME_DEVICE) return "the destination is on another volume, which move_file does not support";
    if (code == ERROR_ACCESS_DENIED)
        return "access denied (the target may be read-only, a directory, or open in another program)";
    return win32_text(code);
}

// Deletes the temporary file on close unless disarmed.
struct DiscardOnFailure {
    HANDLE handle;
    bool armed = true;
    ~DiscardOnFailure() {
        if (!armed) return;
        FILE_DISPOSITION_INFO info{TRUE};
        SetFileInformationByHandle(handle, FileDispositionInfo, &info, sizeof(info));
    }
};

// Writes bytes to a new temporary file beside the target, flushes it, then renames it onto the target. With
// replace false the rename fails if the target exists, so creating never clobbers a file that appeared meanwhile.
// Readers therefore see the old contents or the new ones, never a partial file.
struct StagedWrite {
    Handle file;
    bool armed = true;
    ~StagedWrite() {
        if (armed && file) {
            FILE_DISPOSITION_INFO info{TRUE};
            SetFileInformationByHandle(file.h, FileDispositionInfo, &info, sizeof(info));
        }
    }
};
// SAFETY: a replacement takes the original's DACL, including whether it is protected from inheritance, so an edit
//   never widens access to the folder's inherited permissions. Volumes without ACLs (FAT, exFAT) have none to copy.
void copy_permissions(HANDLE from, HANDLE to, const std::string& path) {
    PACL dacl = nullptr;
    PSECURITY_DESCRIPTOR descriptor = nullptr;
    DWORD code = GetSecurityInfo(from, SE_FILE_OBJECT, DACL_SECURITY_INFORMATION, nullptr, nullptr, &dacl, nullptr, &descriptor);
    if (code == ERROR_NOT_SUPPORTED || code == ERROR_INVALID_FUNCTION) return;
    if (code != ERROR_SUCCESS) fail(path + ": cannot read its permissions (" + win32_text(code) + "); nothing was written");
    SECURITY_DESCRIPTOR_CONTROL control = 0;
    DWORD revision = 0;
    if (!GetSecurityDescriptorControl(descriptor, &control, &revision)) control = 0;
    const SECURITY_INFORMATION what = DACL_SECURITY_INFORMATION |
        ((control & SE_DACL_PROTECTED) ? PROTECTED_DACL_SECURITY_INFORMATION : UNPROTECTED_DACL_SECURITY_INFORMATION);
    code = SetSecurityInfo(to, SE_FILE_OBJECT, what, nullptr, nullptr, dacl, nullptr);
    LocalFree(descriptor);
    if (code != ERROR_SUCCESS) fail(path + ": cannot carry its permissions over (" + win32_text(code) + "); nothing was written");
}

std::unique_ptr<StagedWrite> stage_write(HANDLE directory, const Target& target, const std::string& bytes,
                                          DWORD attributes, HANDLE permissions_from = nullptr,
                                          const CancelFlag& cancelled = {}) {
    check_cancelled(cancelled);
    static std::atomic<uint32_t> counter{0};
    const std::string path = target.display();
    auto staged = std::make_unique<StagedWrite>();
    Handle& temp = staged->file;
    for (int attempt = 0;; ++attempt) {
        const std::wstring temp_name = L".shgrep-" + std::to_wstring(GetCurrentProcessId()) + L"-" +
                                       std::to_wstring(++counter) + L".tmp";
        const NTSTATUS status = nt_open(directory, temp_name, DELETE | WRITE_DAC | FILE_GENERIC_WRITE | FILE_READ_ATTRIBUTES, 0,
                                        disposition_create, option_non_directory,
                                        attributes ? attributes : FILE_ATTRIBUTE_NORMAL, temp);
        if (status >= 0) break;
        if (status != status_collision || attempt == 8)
            fail(path + ": cannot create a temporary file in its folder (" + status_text(status) +
                 "); nothing was written");
    }
    if (permissions_from) copy_permissions(permissions_from, temp.h, path);
    for (size_t offset = 0; offset < bytes.size();) {
        check_cancelled(cancelled);
        const auto chunk = static_cast<DWORD>(std::min<size_t>(bytes.size() - offset, size_t{1} << 24));
        DWORD written = 0;
        if (!WriteFile(temp.h, bytes.data() + offset, chunk, &written, nullptr) || written == 0) {
            const DWORD code = GetLastError();
            fail(path + ": write failed (" + win32_text(code) + "); nothing was written");
        }
        offset += written;
    }
    check_cancelled(cancelled);
    if (!FlushFileBuffers(temp.h)) {
        const DWORD code = GetLastError();
        fail(path + ": flush failed (" + win32_text(code) + "); nothing was written");
    }
    return staged;
}
bool same_file(HANDLE a, HANDLE b) { return same_file_object(a, b); }
// SAFETY: the original stays open with share-delete, so another program can rename a new file over its path, as an
//   editor's atomic save does. The commit goes ahead only while the path still names the file whose bytes were
//   checked; otherwise that save would be silently overwritten.
void require_unreplaced(HANDLE directory, const Target& target, HANDLE original) {
    Handle current;
    const NTSTATUS status = nt_open(directory, target.name(), FILE_READ_ATTRIBUTES, share_all, disposition_open,
                                    option_open_reparse_point, 0, current);
    if (status < 0 || !same_file(current.h, original))
        fail(target.display() + " was replaced by another program after it was read; read it again. Nothing was written");
}

// SAFETY: replaces target with the staged file only while target still names original, with no check/use gap.
//   1. The checked file is reopened by name with delete access while denying delete sharing, and must be the same
//      file as original. From then on no other program can rename, replace or delete it.
//   2. That locked handle moves the original aside, so only the checked file can move.
//   3. The staged file takes the free name without replace semantics. If another program created the name in that
//      instant, its version is kept; the original returns when the name is still free, else stays beside it.
//   Readers can see the name absent for that instant; they never see a partial file. Returns a cleanup warning, or
//   an empty string. Throws when nothing was changed or both versions were kept.
std::string commit_over(HANDLE directory, const Target& target, HANDLE staged, HANDLE original) {
    Handle locked;
    // Write sharing stays open: in-place writers were never excluded, and a replacing commit always needed every other
    // handle to share delete. Denying delete sharing is what stops a rename or replacement of the checked file.
    const NTSTATUS status = nt_open(directory, target.name(), DELETE | FILE_READ_ATTRIBUTES, FILE_SHARE_READ | FILE_SHARE_WRITE,
                                    disposition_open, option_non_directory | option_open_reparse_point, 0, locked);
    if (static_cast<uint32_t>(status) == 0xC0000043)
        fail(target.display() + " is open in another program that blocks replacing it; close it and retry. This file was not changed");
    if (status < 0 || !same_file(locked.h, original))
        fail(target.display() + " was replaced by another program after it was read; read it again. This file was not changed");
    static std::atomic<uint32_t> counter{0};
    std::wstring aside;
    for (int attempt = 0;; ++attempt) {
        aside = L".shgrep-" + std::to_wstring(GetCurrentProcessId()) + L"-" + std::to_wstring(++counter) + L".old";
        const DWORD code = rename_handle(locked.h, directory, aside, false, nullptr);
        if (!code) break;
        if ((code != ERROR_ALREADY_EXISTS && code != ERROR_FILE_EXISTS) || attempt == 8)
            fail(target.display() + ": " + rename_error(code) + "; this file was not changed");
    }
    if (const DWORD code = rename_handle(staged, directory, target.name(), false, nullptr)) {
        if (!rename_handle(locked.h, directory, target.name(), false, nullptr))
            fail(target.display() + ": " + rename_error(code) + "; this file was not changed");
        std::string kept;
        try_utf8(aside, kept);
        fail(target.display() + ": another program created this file during the commit; its version was kept and the "
             "previous contents remain beside it as " + kept + ". This file was not changed by shgrep");
    }
    // The moved-aside original goes when its last handle closes; callers keep their own recovery bytes.
    FILE_DISPOSITION_INFO remove{TRUE};
    if (SetFileInformationByHandle(locked.h, FileDispositionInfo, &remove, sizeof(remove))) return {};
    const DWORD error = GetLastError();
    std::string kept;
    try_utf8(aside, kept);
    return "[warning: " + target.display() + " was replaced; its previous contents could not be removed and remain as " +
           kept + " beside it: " + win32_text(error) + "]\n";
}

// commit_warning, when given, receives a cleanup warning from a replacement commit.
#endif
#if defined(__linux__)
bool same_file(native_io::File a, native_io::File b) { return same_file_object(a, b); }
void require_unreplaced(native_io::File directory, const Target& target, native_io::File original) {
    const auto current = posix_fs::metadata_at(directory, utf8(target.name()));
    const auto opened = posix_fs::metadata(original);
    if (current.link() || current.identity != opened.identity)
        fail(target.display() + " was replaced after reading; nothing was written");
}
#endif
#if defined(__linux__)
struct StagedWrite {
    std::unique_ptr<posix_fs::StagedFile> native;
    Handle file;
    bool armed = true;
    ~StagedWrite() { if (!armed && native) native->preserve(); }
};
std::unique_ptr<StagedWrite> stage_write(native_io::File directory, const Target& target,
    const std::string& bytes, uint32_t, native_io::File permissions_from = native_io::invalid,
    const CancelFlag& cancelled = {}) {
    (void)target;
    check_cancelled(cancelled);
    auto staged = std::make_unique<StagedWrite>();
    staged->native = std::make_unique<posix_fs::StagedFile>(directory);
    auto copy = repl_ipc::duplicate(staged->native->file());
    staged->file = Handle(copy.release());
    posix_fs::write_all(staged->file.h, bytes, [&] { check_cancelled(cancelled); });
    if (permissions_from >= 0) posix_fs::copy_permissions(permissions_from, staged->file.h);
    if (!native_io::flush(staged->file.h)) fail("cannot flush staged file: " + win32_text(native_io::last_error()));
    check_cancelled(cancelled);
    return staged;
}
#endif
std::string commit_staged(native_io::File directory, const Target& target, StagedWrite& staged,
    native_io::File original, const FileInfo* expected = nullptr) {
#if defined(__linux__)
    (void)directory;
    const auto current = posix_fs::metadata(original);
    if (expected && !expected->same_snapshot(current)) fail(target.display() + " changed before commit; nothing written");
    const auto result = staged.native->commit(utf8(target.name()), &current.identity, &current);
    std::string warning;
    if (!result.recovery.empty()) warning += "[warning: previous file retained as " + result.recovery + "]\n";
    if (!result.durability_error.empty()) warning += "[warning: directory flush failed: " + result.durability_error + "]\n";
    return warning;
#else
    (void)expected;
    return commit_over(directory, target, staged.file.h, original);
#endif
}
void restore_stage_metadata(StagedWrite& staged, const FileInfo& info) {
#if defined(__linux__)
    const timespec times[2]{info.accessed, info.modified};
    if (futimens(staged.file.h, times) != 0) fail("cannot prepare recovery metadata; nothing was written");
#else
    if (!SetFileInformationByHandle(staged.file.h, FileBasicInfo, const_cast<FileInfo*>(&info), sizeof(info)))
        fail("cannot prepare recovery metadata; nothing was written");
#endif
}
FileInfo atomic_write(native_io::File directory, const Target& target, const std::string& bytes, bool replace,
                             uint32_t attributes, Handle* original, const CancelFlag& cancelled = {},
                             std::string* commit_warning = nullptr, const FileInfo* expected = nullptr) {
#if defined(__linux__)
    (void)attributes;
    check_cancelled(cancelled);
    std::optional<FileInfo> before;
    if (replace) {
        if (!original || !*original) fail(target.display() + ": replacement has no verified original");
        before = posix_fs::metadata(original->h);
        if (!before->regular()) fail(target.display() + ": replacement target is not a regular file");
        if (expected && !expected->same_snapshot(*before))
            fail(target.display() + " changed before commit; nothing was written");
    }
    posix_fs::StagedFile staged(directory, replace ? 0600 : 0666);
    posix_fs::write_all(staged.file(), bytes, [&] { check_cancelled(cancelled); });
    if (before) posix_fs::copy_permissions(original->h, staged.file());
    check_cancelled(cancelled);
    if (before && !before->same_snapshot(posix_fs::metadata(original->h)))
        fail(target.display() + " changed during staging; nothing was written");
    const auto result = staged.commit(utf8(target.name()), before ? &before->identity : nullptr, before ? &*before : nullptr);
    const auto warn = [&](const std::string& message) {
        if (commit_warning) *commit_warning += "[warning: " + message + "]\n";
        else index_log(true, message);
    };
    if (!result.recovery.empty()) warn("previous file retained as " + result.recovery);
    if (!result.durability_error.empty()) warn("file committed but directory flush failed: " + result.durability_error);
    try { return posix_fs::metadata(staged.file()); }
    catch (const std::exception& error) { warn("file committed but metadata could not be read: " + std::string(error.what())); return {}; }
#else
    (void)expected;
    auto staged = stage_write(directory, target, bytes, attributes, original && *original ? original->h : nullptr, cancelled);
    // CONTRACT: cancellation wins until the atomic rename; after commit report the applied change.
    if (replace && original && *original) {
        check_cancelled(cancelled);
        std::string warning = commit_over(directory, target, staged->file.h, original->h);
        staged->armed = false;
        if (commit_warning) *commit_warning += warning;
    } else {
        if (original && *original) require_unreplaced(directory, target, original->h);
        check_cancelled(cancelled);
        if (const DWORD code = rename_handle(staged->file.h, directory, target.name(), replace, original))
            fail(target.display() + ": " + rename_error(code) + "; nothing was written");
        staged->armed = false;
    }
    try { return basic_info(staged->file.h, target.display()); }
    catch (const std::exception&) { return FileInfo{}; }
#endif
}

#if defined(__linux__)
constexpr uint32_t kept_attributes = 0;
#else
constexpr DWORD kept_attributes = FILE_ATTRIBUTE_HIDDEN | FILE_ATTRIBUTE_SYSTEM | FILE_ATTRIBUTE_ARCHIVE |
                                  FILE_ATTRIBUTE_NOT_CONTENT_INDEXED;
#endif

std::string hash_file_handle(native_io::File file, const std::string& path, const CancelFlag& cancelled,
                             TextFile* formatting = nullptr) {
    if (!native_io::seek(file, 0)) fail(path + ": cannot seek before hashing");
#if defined(__linux__)
    const auto before = posix_fs::metadata(file);
    if (!before.regular()) fail(path + ": entry is not a regular file");
#endif
    Sha256 hash;
    bool any_text = false, pending_cr = false;
    uint16_t last = 0;
    int half_unit = -1;
    const auto character = [&](uint16_t c) {
        any_text = true;
        if (!c) formatting->binary = true;
        if (pending_cr) {
            if (c == '\n') ++formatting->crlf;
            else ++formatting->cr;
            pending_cr = false;
        }
        if (c == '\n' && last != '\r') ++formatting->lf;
        if (c == '\r') pending_cr = true;
        last = c;
    };
    const auto consume = [&](std::string_view raw) {
        if (!formatting) return;
        const bool utf16 = formatting->encoding == Encoding::utf16le || formatting->encoding == Encoding::utf16be;
        for (unsigned char c : raw) {
            if (!utf16) character(c);
            else if (half_unit < 0) half_unit = c;
            else {
                character(static_cast<uint16_t>(formatting->encoding == Encoding::utf16le
                    ? half_unit | (c << 8) : (half_unit << 8) | c));
                half_unit = -1;
            }
        }
    };
    if (formatting) {
        *formatting = TextFile{};
        std::string prefix(3, '\0');
        size_t filled = 0;
        while (filled < prefix.size()) {
            check_cancelled(cancelled);
            uint32_t got = 0;
            if (!native_io::read(file, prefix.data() + filled, static_cast<uint32_t>(prefix.size() - filled), got))
                fail(path + ": cannot read snapshot header: " + win32_text(native_io::last_error()));
            if (!got) break;
            filled += got;
        }
        prefix.resize(filled);
        hash.add(prefix);
        std::string_view body(prefix);
        if (body.starts_with("\xEF\xBB\xBF")) { formatting->encoding = Encoding::utf8_bom; body.remove_prefix(3); }
        else if (body.starts_with("\xFF\xFE")) { formatting->encoding = Encoding::utf16le; body.remove_prefix(2); }
        else if (body.starts_with("\xFE\xFF")) { formatting->encoding = Encoding::utf16be; body.remove_prefix(2); }
        consume(body);
    }
    std::string buffer(1u << 20, '\0');
    for (;;) {
        check_cancelled(cancelled);
        uint32_t got = 0;
        if (!native_io::read(file, buffer.data(), static_cast<uint32_t>(buffer.size()), got))
            fail(path + ": cannot read snapshot hash: " + win32_text(native_io::last_error()));
        if (!got) break;
        const std::string_view raw(buffer.data(), got);
        hash.add(raw);
        consume(raw);
    }
    if (formatting) {
        if (pending_cr) ++formatting->cr;
        if (half_unit >= 0) ++formatting->invalid;
        formatting->lines = any_text ? formatting->lf + formatting->crlf + (last == '\n' ? 0 : 1) : 0;
        formatting->final_newline = any_text && (last == '\n' || last == '\r');
    }
#if defined(__linux__)
    if (!before.same_snapshot(posix_fs::metadata(file))) fail(path + ": file changed while hashing");
#endif
    return hash.hex();
}

void check_digest_guards(const Json& args, const std::string& path, const std::string& digest, const FileInfo& basic) {
    if (args.get("expected_sha256")) {
        std::string expected = string_arg(args, "expected_sha256");
        std::transform(expected.begin(), expected.end(), expected.begin(),
                       [](char c) { return static_cast<char>(std::tolower(static_cast<unsigned char>(c))); });
        const std::string& actual = digest;
        if (expected != actual)
            fail(path + " changed since it was read: its sha256 is now " + actual + ". Read it again; nothing was "
                 "written.");
    }
    if (args.get("expected_mtime")) {
        const std::string actual = format_mtime(file_modified(basic));
        if (string_arg(args, "expected_mtime") != actual)
            fail(path + " changed since it was read: its mtime is now " + actual + ". Read it again; nothing was "
                 "written.");
    }
}

// ---- Unified diff ----

std::vector<std::string_view> split_lines(std::string_view text, const CancelFlag& cancelled = {}) {
    std::vector<std::string_view> lines;
    for (size_t pos = 0; pos < text.size();) {
        check_cancelled(cancelled);
        const size_t newline = text.find('\n', pos);
        const size_t end = newline == std::string_view::npos ? text.size() : newline + 1;
        lines.push_back(text.substr(pos, end - pos));
        pos = end;
    }
    return lines;
}

// Myers' O(ND) shortest edit script over a and b; false when it needs more than max_d edits.
bool myers(const std::string_view* a, int n, const std::string_view* b, int m, int max_d, std::string& script,
           const CancelFlag& cancelled) {
    const int offset = max_d + 1;
    std::vector<int> v(static_cast<size_t>(2 * max_d + 3), 0);
    std::vector<std::vector<int>> trace;  // trace[d][k + d]: furthest x on diagonal k after d edits
    int found = -1;
    for (int d = 0; d <= max_d && found < 0; ++d) {
        check_cancelled(cancelled);
        for (int k = -d; k <= d; k += 2) {
            int x = (k == -d || (k != d && v[offset + k - 1] < v[offset + k + 1])) ? v[offset + k + 1]
                                                                                   : v[offset + k - 1] + 1;
            int y = x - k;
            while (x < n && y < m && a[x] == b[y]) { ++x; ++y; }
            v[offset + k] = x;
            if (x >= n && y >= m) { found = d; break; }
        }
        trace.emplace_back(v.begin() + (offset - d), v.begin() + (offset + d + 1));
    }
    if (found < 0) return false;
    std::string reversed;
    int x = n, y = m;
    for (int d = found; d > 0; --d) {
        const std::vector<int>& prior = trace[static_cast<size_t>(d - 1)];
        auto at = [&](int k) { return prior[static_cast<size_t>(k + d - 1)]; };
        const int k = x - y;
        const int prior_k = (k == -d || (k != d && at(k - 1) < at(k + 1))) ? k + 1 : k - 1;
        const int prior_x = at(prior_k), prior_y = prior_x - prior_k;
        while (x > prior_x && y > prior_y) { reversed.push_back(' '); --x; --y; }
        reversed.push_back(prior_k == k + 1 ? '+' : '-');
        x = prior_x;
        y = prior_y;
    }
    while (x > 0 && y > 0) { reversed.push_back(' '); --x; --y; }
    script.assign(reversed.rbegin(), reversed.rend());
    return true;
}

// Lines that occur exactly once on each side, as (old index, new index) pairs in the longest order both sides share
// (patience diff's anchors: the longest increasing run of new indexes, by patience sorting).
std::vector<std::pair<size_t, size_t>> unique_anchors(const std::string_view* a, size_t n, const std::string_view* b,
                                                      size_t m, const CancelFlag& cancelled) {
    struct Seen { size_t in_a = 0, in_b = 0, b_at = 0; };
    std::unordered_map<std::string_view, Seen> seen;
    seen.reserve(n + m);
    for (size_t i = 0; i < n; ++i) {
        if ((i & 1023) == 0) check_cancelled(cancelled);
        ++seen[a[i]].in_a;
    }
    for (size_t j = 0; j < m; ++j) {
        if ((j & 1023) == 0) check_cancelled(cancelled);
        auto& entry = seen[b[j]];
        ++entry.in_b;
        entry.b_at = j;
    }
    std::vector<std::pair<size_t, size_t>> pairs;
    for (size_t i = 0; i < n; ++i) {
        const Seen& entry = seen.find(a[i])->second;
        if (entry.in_a == 1 && entry.in_b == 1) pairs.emplace_back(i, entry.b_at);
    }
    constexpr size_t none = std::numeric_limits<size_t>::max();
    std::vector<size_t> tails, previous(pairs.size(), none);  // tails: indexes into pairs
    for (size_t k = 0; k < pairs.size(); ++k) {
        if ((k & 1023) == 0) check_cancelled(cancelled);
        const auto at = std::lower_bound(tails.begin(), tails.end(), pairs[k].second,
                                         [&](size_t tail, size_t value) { return pairs[tail].second < value; });
        if (at != tails.begin()) previous[k] = *(at - 1);
        if (at == tails.end()) tails.push_back(k);
        else *at = k;
    }
    std::vector<std::pair<size_t, size_t>> anchors(tails.size());
    size_t slot = tails.size();
    for (size_t k = tails.empty() ? none : tails.back(); k != none; k = previous[k]) anchors[--slot] = pairs[k];
    return anchors;
}

// The edit script of a changed middle. Myers answers a middle it can afford; a larger one is split at lines unique to
// both sides (unique_anchors), so edits far apart stay separate small hunks instead of one whole-file replacement (#62).
// A part that still cannot be aligned is shown removed and re-added, and coarse counts the lines shown that way.
void diff_script(const std::string_view* a, size_t n, const std::string_view* b, size_t m, std::string& script,
                 size_t& coarse, const CancelFlag& cancelled, int depth = 0) {
    size_t prefix = 0;
    while (prefix < n && prefix < m && a[prefix] == b[prefix]) {
        if ((prefix & 1023) == 0) check_cancelled(cancelled);
        ++prefix;
    }
    size_t suffix = 0;
    while (suffix < n - prefix && suffix < m - prefix && a[n - 1 - suffix] == b[m - 1 - suffix]) {
        if ((suffix & 1023) == 0) check_cancelled(cancelled);
        ++suffix;
    }
    script.append(prefix, ' ');
    a += prefix;
    b += prefix;
    n -= prefix + suffix;
    m -= prefix + suffix;
    std::string piece;
    if (!n || !m) {
        script.append(n, '-');
        script.append(m, '+');
    } else if (n + m <= 20000 && myers(a, static_cast<int>(n), b, static_cast<int>(m),
                                       static_cast<int>(std::min<size_t>(n + m, 2000)), piece, cancelled)) {
        script += piece;
    } else {
        const auto anchors = depth < 16 ? unique_anchors(a, n, b, m, cancelled) : std::vector<std::pair<size_t, size_t>>{};
        if (anchors.empty()) {
            script.append(n, '-');
            script.append(m, '+');
            coarse += n + m;
        } else {
            size_t x = 0, y = 0;
            for (const auto& [i, j] : anchors) {
                diff_script(a + x, i - x, b + y, j - y, script, coarse, cancelled, depth + 1);
                script.push_back(' ');
                x = i + 1;
                y = j + 1;
            }
            diff_script(a + x, n - x, b + y, m - y, script, coarse, cancelled, depth + 1);
        }
    }
    script.append(suffix, ' ');
}

struct DiffOp {
    char kind;  // ' ' unchanged, '-' removed, '+' added
    size_t a, b;  // line indexes in the old and new text where the op stands
};

struct Diff {
    std::string text;
    uint64_t added = 0, removed = 0;
};

// PERF: the common prefix and suffix are trimmed first, so an edit costs O(changed lines) for the script. A large
// middle is split at unique lines (diff_script); only a part with nothing to align is replaced as a block, and the diff
// then says so.
Diff unified_diff(std::string_view old_text, std::string_view new_text, const std::string& label,
                  const CancelFlag& cancelled = {}) {
    check_cancelled(cancelled);
    constexpr size_t context = 3;
    const auto a = split_lines(old_text, cancelled), b = split_lines(new_text, cancelled);
    size_t prefix = 0;
    while (prefix < a.size() && prefix < b.size() && a[prefix] == b[prefix]) {
        check_cancelled(cancelled); ++prefix;
    }
    size_t suffix = 0;
    while (suffix < a.size() - prefix && suffix < b.size() - prefix &&
           a[a.size() - 1 - suffix] == b[b.size() - 1 - suffix]) {
        check_cancelled(cancelled); ++suffix;
    }
    const size_t n = a.size() - prefix - suffix, m = b.size() - prefix - suffix;
    std::vector<DiffOp> ops;
    for (size_t i = prefix - std::min(prefix, context); i < prefix; ++i) ops.push_back({' ', i, i});
    std::string script;
    size_t coarse = 0;
    diff_script(a.data() + prefix, n, b.data() + prefix, m, script, coarse, cancelled);
    size_t x = prefix, y = prefix;
    for (char kind : script) {
        check_cancelled(cancelled);
        ops.push_back({kind, x, y});
        if (kind != '+') ++x;
        if (kind != '-') ++y;
    }
    for (size_t i = 0; i < std::min(suffix, context); ++i) ops.push_back({' ', x + i, y + i});

    Diff diff;
    if (n == 0 && m == 0) return diff;
    diff.text = coarse ? "[coarse diff: " + std::to_string(coarse) + " lines could not be aligned and are shown removed "
                         "and re-added; the +/- counts include them, so the real change can be smaller]\n" : std::string();
    diff.text += "--- a/" + label + "\n+++ b/" + label + "\n";
    auto range = [](size_t start, size_t count) {
        if (count == 1) return std::to_string(start + 1);
        return std::to_string(count ? start + 1 : start) + "," + std::to_string(count);
    };
    size_t i = 0;
    while (i < ops.size()) {
        check_cancelled(cancelled);
        while (i < ops.size() && ops[i].kind == ' ') ++i;
        if (i == ops.size()) break;
        const size_t start = i >= context ? i - context : 0;
        size_t end = i;
        for (;;) {
            while (end < ops.size() && ops[end].kind != ' ') ++end;
            size_t next = end;
            while (next < ops.size() && ops[next].kind == ' ') ++next;
            if (next < ops.size() && next - end <= 2 * context) { end = next; continue; }
            break;
        }
        const size_t stop = std::min(ops.size(), end + context);
        size_t a_count = 0, b_count = 0;
        for (size_t k = start; k < stop; ++k) {
            if (ops[k].kind != '+') ++a_count;
            if (ops[k].kind != '-') ++b_count;
        }
        diff.text += "@@ -" + range(ops[start].a, a_count) + " +" + range(ops[start].b, b_count) + " @@\n";
        for (size_t k = start; k < stop; ++k) {
            check_cancelled(cancelled);
            const std::string_view line = ops[k].kind == '+' ? b[ops[k].b] : a[ops[k].a];
            std::string_view shown = line;
            if (shown.ends_with('\n')) shown.remove_suffix(1);
            if (shown.ends_with('\r')) shown.remove_suffix(1);
            diff.text.push_back(ops[k].kind);
            diff.text.append(shown);
            diff.text.push_back('\n');
            if (!line.ends_with('\n')) diff.text += "\\ No newline at end of file\n";
            if (ops[k].kind == '+') ++diff.added;
            if (ops[k].kind == '-') ++diff.removed;
        }
        i = stop;
    }
    return diff;
}

// Cuts text at a line boundary to fit budget, with a note saying so.
std::string fit(const std::string& text, Budget& budget, const std::string& note) {
    if (budget.fits(text)) {
        budget.take(text);
        return text;
    }
    std::string out;
    for (size_t pos = 0; pos < text.size();) {
        const size_t newline = text.find('\n', pos);
        const size_t end = newline == std::string::npos ? text.size() : newline + 1;
        const std::string_view line(text.data() + pos, end - pos);
        if (!budget.fits(line)) break;
        budget.take(line);
        out.append(line);
        pos = end;
    }
    return out + note;
}

// ---- edit_file ----

struct Edit {
    std::string old_text, new_text;
    bool replace_all = false;
};

std::vector<Edit> parse_edits(const Json& args) {
    const Json* value = args.get("edits");
    const auto* list = value ? std::get_if<Json::Array>(&value->value) : nullptr;
    if (!list || list->empty() || list->size() > 256)
        fail("edits must be a list of 1 to 256 {old_text, new_text, replace_all} objects");
    std::vector<Edit> edits;
    for (const auto& item : *list) {
        if (!std::holds_alternative<Json::Object>(item.value)) fail("each edit must be an object {old_text, new_text}");
        for (const auto& entry : item.object())
            if (entry.first != "old_text" && entry.first != "new_text" && entry.first != "replace_all")
                fail("unknown edit field \"" + entry.first.substr(0, 64) + "\"; valid: old_text, new_text, replace_all");
        Edit edit;
        edit.old_text = string_arg(item, "old_text");
        edit.new_text = string_arg(item, "new_text");
        edit.replace_all = bool_arg(item, "replace_all", false);
        edits.push_back(std::move(edit));
    }
    return edits;
}

size_t count_matches(std::string_view text, std::string_view needle, const CancelFlag& cancelled) {
    size_t count = 0;
    for (size_t pos = text.find(needle); pos != std::string_view::npos; pos = text.find(needle, pos + needle.size())) {
        check_cancelled(cancelled); ++count;
    }
    return count;
}

uint64_t line_at(std::string_view text, size_t pos) {
    return 1 + static_cast<uint64_t>(std::count(text.begin(), text.begin() + static_cast<ptrdiff_t>(pos), '\n'));
}

// Applies one edit to content. The old_text forms tried follow the file's line endings, so text written with
// LF matches a CRLF file and new_text is inserted with the same endings.
void apply_edit(std::string& content, const Edit& edit, Eol eol, size_t index, size_t total, uint64_t& replacements,
                const CancelFlag& cancelled, bool show_match_context, bool dry_run) {
    const std::string where = total > 1 ? "edit " + std::to_string(index + 1) + " of " + std::to_string(total) : "the edit";
    if (edit.old_text.empty())
        fail(where + ": old_text is empty; an empty old_text is only for a file's single edit on a missing or empty "
             "file, which it creates from new_text");
    if (edit.old_text == edit.new_text && !dry_run) fail(where + ": old_text and new_text are identical");
    const LogicalText logical(content);
    const std::string needle = LogicalText(edit.old_text).text;
    const size_t count = count_matches(logical.text, needle, cancelled);
    if (!count) {
        std::string message = where + ": old_text was not found";
        if (index > 0) message += " (in the text produced by the earlier edits)";
        std::string_view first = needle;
        first = first.substr(0, first.find('\n'));
        while (!first.empty() && std::isspace(static_cast<unsigned char>(first.front()))) first.remove_prefix(1);
        while (!first.empty() && std::isspace(static_cast<unsigned char>(first.back()))) first.remove_suffix(1);
        if (first.size() >= 4 && first.size() < needle.size()) {
            const size_t at = logical.text.find(first);
            if (at != std::string::npos)
                message += "; its first line occurs at line " + std::to_string(line_at(logical.text, at)) +
                           ", so compare the rest, including indentation and trailing spaces";
        }
        fail(message + ". Nothing was written.");
    }
    if (edit.old_text == edit.new_text) return;
    if (count > 1 && !edit.replace_all) {
        std::string lines;
        size_t shown = 0;
        for (size_t pos = logical.text.find(needle); pos != std::string::npos && shown < 5;
             pos = logical.text.find(needle, pos + needle.size()), ++shown)
            lines += (lines.empty() ? "" : ", ") + std::to_string(line_at(logical.text, pos));
        std::string excerpts;
        size_t excerpt_count = 0;
        for (size_t match = show_match_context ? logical.text.find(needle) : std::string::npos;
             match != std::string::npos && excerpt_count < 5;
             match = logical.text.find(needle, match + needle.size()), ++excerpt_count) {
            check_cancelled(cancelled);
            size_t start = match;
            for (int line = 0; line < 4 && start > 0; ++line) {
                const size_t newline = logical.text.rfind('\n', start - 1);
                start = newline == std::string::npos ? 0 : newline;
            }
            if (start < match && logical.text[start] == '\n') ++start;
            if (match - start > 512) continue;
            if (start < match)
                excerpts += "\n[before match on line " + std::to_string(line_at(logical.text, match)) + "]\n" +
                            logical.text.substr(start, match - start);
        }
        fail(where + ": old_text matches " + std::to_string(count) + " times (at lines " + lines +
             (count > 5 ? ", ..." : "") + "); include more surrounding text to make it unique, or set replace_all. "
             "Nothing was written." + excerpts);
    }
    std::string next;
    next.reserve(content.size());
    size_t cursor = 0;
    for (size_t at = logical.text.find(needle); at != std::string::npos;
         at = edit.replace_all ? logical.text.find(needle, at + needle.size()) : std::string::npos) {
        check_cancelled(cancelled);
        const size_t first = logical.raw(at), last = logical.raw(at + needle.size());
        const std::string replacement = edit.new_text.find_first_of("\r\n") == std::string::npos
            ? edit.new_text : preserve_line_endings(
            std::string_view(content).substr(first, last - first), edit.new_text,
            nearby_line_ending(content, first, eol == Eol::none ? std::string_view(logical.eol) : eol_text(eol)), cancelled);
        if (first - cursor > max_text_bytes || replacement.size() > max_text_bytes - (first - cursor) ||
            next.size() > max_text_bytes - (first - cursor) - replacement.size()) fail("edited text exceeds 64 MiB");
        next.append(content, cursor, first - cursor);
        next += replacement;
        cursor = last;
    }
    if (content.size() - cursor > max_text_bytes || next.size() > max_text_bytes - (content.size() - cursor))
        fail("edited text exceeds 64 MiB");
    next.append(content, cursor, std::string::npos);
    content = std::move(next);
    replacements += edit.replace_all ? count : 1;
}

Json edit_file(const Json& args, const SearchContext& context, const CancelFlag& cancelled,
               const SourceText* checked_source) {
    const Target target = resolve(context, string_arg(args, "path"));
    if (target.parts.empty()) fail("path names a configured root, not a file");
    const std::vector<Edit> edits = parse_edits(args);
    const bool dry_run = bool_arg(args, "dry_run", false);
    Budget budget(max_output_arg(args));
    const std::string path = target.display();
    std::unique_lock lock(write_mutex(), std::defer_lock);
    while (!lock.try_lock()) { check_cancelled(cancelled); std::this_thread::sleep_for(std::chrono::milliseconds(1)); }
    check_cancelled(cancelled);
    Handle directory = open_parent(target, false, nullptr, cancelled);
    // Windows denies writers until rename; Linux validates inode/size/mtime/ctime before commit.
    Handle file = open_file(directory.h, target, stable_read_share);
    const FileInfo basic = basic_info(file.h, path);
    std::string raw;
    if (!read_all(file.h, path, max_text_bytes, raw, cancelled)) fail(path + " is larger than 64 MiB; edit_file does not edit it");
    const fs::path snapshot_path = native_path(utf8(target.full(target.parts.size())));
    const std::string before_digest = sha256_hex(raw);
    check_digest_guards(args, path, before_digest, basic);
    if (checked_source && checked_source->sha256 != before_digest)
        fail(path + " changed after its symbol check; retry the edit. Nothing was written");
    // Every edit here is an exact old_text that must match the current bytes, which proves the caller knew the replaced
    // text; no earlier session read is required (the expected_sha256/mtime guards above still apply when given).
    const TextFile text = decode(raw);
    if (text.binary) fail(path + " is binary (NUL byte at offset " + std::to_string(text.nul_offset) + "); edit_file edits text only");
    if (text.invalid)
        fail(path + " is not valid " + encoding_name(text.encoding) + " (" + std::to_string(text.invalid) +
             " invalid byte sequences); editing it would change bytes outside the edit, so nothing was written");
    if (!dry_run && (file_attributes(basic) & read_only_attribute)) fail(path + " is read-only; nothing was written");
    std::string content = text.text;
    uint64_t replacements = 0;
    for (size_t i = 0; i < edits.size(); ++i) {
        check_cancelled(cancelled);
        apply_edit(content, edits[i], eol_style(text), i, edits.size(), replacements, cancelled,
                   context.direct_file_tools, dry_run);
    }
    check_cancelled(cancelled);
    const std::string bytes = encode(content, text.encoding);
    check_cancelled(cancelled);
    if (bytes.size() > max_text_bytes) fail("edited file exceeds 64 MiB");
    if (bytes == raw) {
        if (dry_run) remember_read_snapshot(context, snapshot_path, before_digest);
        return Json::Object{{"text", "No change: the edits leave " + path + " as it was; nothing was written.\n"}, {"changed", false}};
    }
    TextFile after;
    after.text = content;
    count_lines(after);
    const Diff diff = unified_diff(text.text, content, target.relative(), cancelled);
    FileInfo written = basic;
    std::string commit_warning;
    if (!dry_run)
        written = atomic_write(directory.h, target, bytes, true, file_attributes(basic) & kept_attributes, &file, cancelled, &commit_warning, &basic);
    const std::string digest = dry_run ? before_digest : sha256_hex(bytes);
    remember_read_snapshot(context, snapshot_path, digest);
    std::string summary = std::string(dry_run ? "Dry run, nothing written. Would edit " : "Edited ") + path + ": " +
                          std::to_string(edits.size()) + (edits.size() == 1 ? " edit, " : " edits, ") +
                          std::to_string(replacements) + (replacements == 1 ? " replacement" : " replacements") +
                          ", +" + std::to_string(diff.added) + " -" + std::to_string(diff.removed) + " lines. ";
    summary += "Now " + std::to_string(after.lines) + " lines, " + encoding_name(text.encoding) + ", " + eol_name(after);
    if (!dry_run) summary += " | mtime " + format_mtime(file_modified(written)) + " | sha256 " + digest;
    summary += "\n" + commit_warning;
    if (!args.get("max_output_bytes")) return Json::Object{{"text", summary + diff.text}};
    budget.take(summary);
    return Json::Object{{"text", summary + fit(diff.text, budget, dry_run
        ? "[diff cut at max_output_bytes]\n" : "[diff cut at max_output_bytes; the edit was applied in full]\n")}};
}


// Formatting configuration is read under the same root and no-link policy as file writes.
struct EolConfig { size_t depth; std::string text; };

std::string eol_trim(std::string_view value) {
    const size_t first = value.find_first_not_of(" \t\r\n");
    if (first == std::string_view::npos) return {};
    const size_t last = value.find_last_not_of(" \t\r\n");
    return std::string(value.substr(first, last - first + 1));
}

std::string eol_lower(std::string value) {
    for (char& c : value) if (c >= 'A' && c <= 'Z') c = static_cast<char>(c + ('a' - 'A'));
    return value;
}

std::vector<std::string> eol_lines(std::string_view text) {
    std::vector<std::string> lines;
    size_t pos = 0;
    while (pos < text.size()) {
        size_t end = text.find('\n', pos);
        if (end == std::string_view::npos) end = text.size();
        std::string line(text.substr(pos, end - pos));
        if (!line.empty() && line.back() == '\r') line.pop_back();
        lines.push_back(std::move(line));
        pos = end + 1;
    }
    return lines;
}

// Compare signed decimal integers without imposing a machine-integer limit.
bool eol_number(std::wstring_view text, bool& negative, std::wstring_view& digits) {
    if (text.empty()) return false;
    negative = text.front() == L'-';
    if (negative) text.remove_prefix(1);
    if (text.empty()) return false;
    for (wchar_t c : text) if (c < L'0' || c > L'9') return false;
    while (text.size() > 1 && text.front() == L'0') text.remove_prefix(1);
    if (text == L"0") negative = false;
    digits = text;
    return true;
}

int eol_compare_number(std::wstring_view a, std::wstring_view b) {
    bool an = false, bn = false;
    std::wstring_view ad, bd;
    if (!eol_number(a, an, ad) || !eol_number(b, bn, bd)) return 0;
    if (an != bn) return an ? -1 : 1;
    int cmp = ad.size() == bd.size() ? ad.compare(bd) : ad.size() < bd.size() ? -1 : 1;
    return an ? -cmp : cmp;
}

// Match a configuration glob against one root-relative pathname. EditorConfig
// braces and Git wildmatch differ, so they share only the basic wildcard engine.
bool eol_glob(std::wstring pattern, std::wstring_view path, bool editor,
              const CancelFlag& cancelled) {
    const auto fold = [&](wchar_t value) {
#if defined(_WIN32)
        if (!editor) return static_cast<wchar_t>(std::towlower(value));
#endif
        return value;
    };
    uint64_t steps = 0;
    std::function<bool(const std::wstring&, size_t, size_t)> match;
    match = [&](const std::wstring& p, size_t pi, size_t ti) -> bool {
        if ((++steps & 4095) == 0) check_cancelled(cancelled);
        if (steps > 2000000) fail("formatting configuration glob is too complex; nothing was written");
        if (pi == p.size()) return ti == path.size();
        wchar_t c = p[pi];
        if (c == L'\\' && pi + 1 < p.size()) {
            c = p[++pi];
        } else if (c == L'*') {
            size_t end = pi + 1;
            while (end < p.size() && p[end] == L'*') ++end;
            const bool recursive = end - pi >= 2 && (editor ||
                ((pi == 0 || p[pi - 1] == L'/') && (end == p.size() || p[end] == L'/')));
            if (recursive && end < p.size() && p[end] == L'/' &&
                (pi == 0 || p[pi - 1] == L'/')) {
                if (match(p, end + 1, ti)) return true;
                for (size_t i = ti; i < path.size(); ++i)
                    if (path[i] == L'/' && match(p, end + 1, i + 1)) return true;
                return false;
            }
            for (size_t i = ti;; ++i) {
                if (match(p, end, i)) return true;
                if (i == path.size() || (!recursive && path[i] == L'/')) break;
            }
            return false;
        } else if (c == L'?') {
            if (ti == path.size() || path[ti] == L'/') return false;
            size_t next = ti + 1;
            if (path[ti] >= 0xd800 && path[ti] <= 0xdbff && next < path.size() &&
                path[next] >= 0xdc00 && path[next] <= 0xdfff) ++next;
            return match(p, pi + 1, next);
        } else if (c == L'[') {
            size_t end = pi + 1;
            if (end < p.size() && (p[end] == L'!' || (!editor && p[end] == L'^'))) ++end;
            if (end < p.size() && p[end] == L']') ++end;
            while (end < p.size() && p[end] != L']') {
                if (!editor && p[end] == L'[' && end + 1 < p.size() && p[end + 1] == L':') {
                    const size_t close = p.find(L":]", end + 2);
                    if (close != std::wstring::npos) { end = close + 2; continue; }
                }
                if (p[end] == L'\\' && end + 1 < p.size()) ++end;
                ++end;
            }
            if (end < p.size()) {
                if (ti == path.size() || path[ti] == L'/') return false;
                size_t i = pi + 1;
                const bool negate = i < end && (p[i] == L'!' || (!editor && p[i] == L'^'));
                if (negate) ++i;
                bool found = false;
                const wchar_t value = fold(path[ti]);
                while (i < end) {
                    if (!editor && p[i] == L'[' && i + 1 < end && p[i + 1] == L':') {
                        const size_t close = p.find(L":]", i + 2);
                        if (close != std::wstring::npos && close < end) {
                            const std::wstring_view cls(p.data() + i + 2, close - i - 2);
                            const bool digit = value >= L'0' && value <= L'9';
                            const bool lower = value >= L'a' && value <= L'z';
                            const bool upper = value >= L'A' && value <= L'Z';
                            const bool alpha = lower || upper;
                            if (cls == L"alnum") found |= alpha || digit;
                            else if (cls == L"alpha") found |= alpha;
                            else if (cls == L"blank") found |= value == L' ' || value == L'\t';
                            else if (cls == L"cntrl") found |= value < 32 || value == 127;
                            else if (cls == L"digit") found |= digit;
                            else if (cls == L"graph") found |= value >= 33 && value <= 126;
#if defined(__linux__)
                            else if (cls == L"lower") found |= lower;
                            else if (cls == L"upper") found |= upper;
#else
                            else if (cls == L"lower" || cls == L"upper") found |= alpha;
#endif
                            else if (cls == L"print") found |= value >= 32 && value <= 126;
                            else if (cls == L"punct") found |= value >= 33 && value <= 126 && !alpha && !digit;
                            else if (cls == L"space") found |= value == L' ' || (value >= L'\t' && value <= L'\r');
                            else if (cls == L"xdigit") found |= digit || (value >= L'a' && value <= L'f') || (value >= L'A' && value <= L'F');
                            i = close + 2;
                            continue;
                        }
                    }
                    if (p[i] >= 0xd800 && p[i] <= 0xdbff && i + 1 < end &&
                        p[i + 1] >= 0xdc00 && p[i + 1] <= 0xdfff) {
                        if (ti + 1 < path.size() && path[ti] == p[i] && path[ti + 1] == p[i + 1]) found = true;
                        i += 2;
                        continue;
                    }
                    wchar_t first = p[i++];
                    if (first == L'\\' && i < end) first = p[i++];
                    wchar_t last = first;
                    if (!editor && i + 1 < end && p[i] == L'-') {
                        ++i; last = p[i++];
                        if (last == L'\\' && i < end) last = p[i++];
                    }
                    first = fold(first); last = fold(last);
                    if (value >= first && value <= last) found = true;
                }
                size_t next = ti + 1;
                if (path[ti] >= 0xd800 && path[ti] <= 0xdbff && next < path.size() &&
                    path[next] >= 0xdc00 && path[next] <= 0xdfff) ++next;
                return found != negate && match(p, end + 1, next);
            }
        } else if (editor && c == L'{') {
            size_t end = pi + 1, nesting = 0;
            std::vector<size_t> commas;
            for (; end < p.size(); ++end) {
                if (p[end] == L'\\' && end + 1 < p.size()) { ++end; continue; }
                if (p[end] == L'[') {
                    while (++end < p.size() && p[end] != L']') if (p[end] == L'\\' && end + 1 < p.size()) ++end;
                    if (end == p.size()) break;
                } else if (p[end] == L'{') ++nesting;
                else if (p[end] == L'}') { if (!nesting) break; --nesting; }
                else if (p[end] == L',' && !nesting) commas.push_back(end);
            }
            if (end < p.size() && !commas.empty()) {
                commas.push_back(end);
                size_t start = pi + 1;
                for (size_t stop : commas) {
                    const std::wstring expanded = p.substr(0, pi) + p.substr(start, stop - start) + p.substr(end + 1);
                    if (match(expanded, pi, ti)) return true;
                    start = stop + 1;
                }
                return false;
            }
            if (end < p.size()) {
                std::wstring_view body(p.data() + pi + 1, end - pi - 1);
                const size_t dots = body.find(L"..");
                bool na = false, nb = false;
                std::wstring_view da, db;
                if (dots != std::wstring_view::npos && eol_number(body.substr(0, dots), na, da) &&
                    eol_number(body.substr(dots + 2), nb, db) &&
                    eol_compare_number(body.substr(0, dots), body.substr(dots + 2)) < 0) {
                    size_t i = ti;
                    if (i < path.size() && path[i] == L'-') ++i;
                    const size_t digits = i;
                    while (i < path.size() && path[i] >= L'0' && path[i] <= L'9') {
                        ++i;
                        const auto number = path.substr(ti, i - ti);
                        if (i > digits && eol_compare_number(number, body.substr(0, dots)) >= 0 &&
                            eol_compare_number(number, body.substr(dots + 2)) <= 0 &&
                            match(p, end + 1, i)) return true;
                    }
                    return false;
                }
            }
        }
        if (ti == path.size()) return false;
        const wchar_t actual = path[ti];
        if (fold(c) != fold(actual)) return false;
        return match(p, pi + 1, ti + 1);
    };
    return match(pattern, 0, 0);
}

std::wstring eol_relative_path(const Target& target, size_t depth) {
    std::wstring result;
    for (size_t i = depth; i < target.parts.size(); ++i) {
        if (!result.empty()) result.push_back(L'/');
        result += target.parts[i];
    }
    return result;
}

bool eol_pattern_matches(std::string_view bytes, std::wstring_view path, bool editor,
                         const CancelFlag& cancelled) {
    if (bytes.empty() || bytes.back() == '/') return false;
    std::wstring pattern;
    try { pattern = path_text(native_path(std::string(bytes))); }
    catch (const std::exception&) { fail("formatting configuration contains invalid UTF-8"); }
    size_t characters = 0;
    for (size_t i = 0; i < pattern.size(); ++i, ++characters)
        if (pattern[i] >= 0xd800 && pattern[i] <= 0xdbff && i + 1 < pattern.size() &&
            pattern[i + 1] >= 0xdc00 && pattern[i + 1] <= 0xdfff) ++i;
    if (characters > 1024) fail("formatting configuration glob exceeds 1024 characters; nothing was written");
    const bool anchored = !pattern.empty() && pattern.front() == L'/';
    if (anchored) pattern.erase(pattern.begin());
    bool slash = false, escaped = false, in_class = false;
    for (wchar_t c : pattern) {
        if (escaped) { escaped = false; continue; }
        if (c == L'\\') { escaped = true; continue; }
        if (c == L'[') in_class = true;
        else if (c == L']') in_class = false;
        else if (c == L'/' && !in_class) slash = true;
    }
    if (!slash && !anchored) {
        const size_t last = path.find_last_of(L'/');
        if (last != std::wstring_view::npos) path.remove_prefix(last + 1);
    }
    return eol_glob(std::move(pattern), path, editor, cancelled);
}

std::vector<EolConfig> eol_configs(const Target& target, const wchar_t* name,
                                   const CancelFlag& cancelled) {
    std::vector<Handle> directories;
    directories.push_back(open_root(target));
    for (size_t depth = 0; depth + 1 < target.parts.size(); ++depth) {
        check_cancelled(cancelled);
        Handle child;
#if defined(__linux__)
        auto opened = posix_fs::child_directory(directories.back().h, utf8(target.parts[depth]));
        child = Handle(opened.release());
#else
        const NTSTATUS status = nt_open(directories.back().h, target.parts[depth], directory_access, share_all,
                                        disposition_open, option_directory | option_open_reparse_point, 0, child);
        if (status < 0) fail(target.display(depth + 1) + ": " + status_text(status));
#endif
        refuse_link(child.h, target.display(depth + 1));
        directories.push_back(std::move(child));
    }
    std::vector<EolConfig> configs;
    const bool editor = name[1] == L'e';
    for (size_t depth = directories.size(); depth-- > 0;) {
        check_cancelled(cancelled);
        Handle file;
#if defined(__linux__)
        const auto native_name = unicode::utf8(name);
        int descriptor;
        do { descriptor = openat(directories[depth].h, native_name.c_str(), O_RDONLY | O_CLOEXEC | O_NOFOLLOW | O_NONBLOCK); }
        while (descriptor < 0 && errno == EINTR);
        if (descriptor < 0) {
            const int code = errno;
            if (code != ENOENT) fail(target.display(depth) + ": cannot read formatting configuration: " + std::strerror(code));
            continue;
        }
        file = Handle(descriptor);
#else
        const NTSTATUS status = nt_open(directories[depth].h, name, FILE_GENERIC_READ, share_all, disposition_open,
                                        option_non_directory | option_open_reparse_point | option_sequential, 0, file);
        if (status < 0) {
            if (static_cast<uint32_t>(status) != 0xC0000034)
                fail(target.display(depth) + ": cannot read formatting configuration: " + status_text(status));
            continue;
        }
#endif
        const std::string label = target.display(depth) + "/" + (editor ? ".editorconfig" : ".gitattributes");
        refuse_link(file.h, label);
        std::string raw;
        if (!read_all(file.h, label, 1ull << 20, raw, cancelled))
            fail(label + " is larger than 1 MiB; nothing was written");
        const TextFile decoded = decode(raw);
        if (decoded.binary || decoded.invalid ||
            (decoded.encoding != Encoding::utf8 && decoded.encoding != Encoding::utf8_bom))
            fail(label + " is not valid UTF-8; nothing was written");
        bool root = false;
        if (editor) {
            for (const auto& raw_line : eol_lines(decoded.text)) {
                const std::string line = eol_trim(raw_line);
                if (line.empty() || line[0] == '#' || line[0] == ';') continue;
                if (line.front() == '[' && line.back() == ']') break;
                const size_t equals = line.find('=');
                if (equals != std::string::npos &&
                    eol_lower(eol_trim(std::string_view(line).substr(0, equals))) == "root")
                    root = eol_lower(eol_trim(std::string_view(line).substr(equals + 1))) == "true";
            }
        }
        configs.push_back({depth, decoded.text});
        if (root) break;
    }
    std::reverse(configs.begin(), configs.end());
    return configs;
}

std::string eol_editorconfig(const Target& target, const CancelFlag& cancelled) {
    std::string result;
    for (const auto& config : eol_configs(target, L".editorconfig", cancelled)) {
        bool preamble = true, selected = false;
        const std::wstring path = eol_relative_path(target, config.depth);
        for (const auto& original : eol_lines(config.text)) {
            check_cancelled(cancelled);
            const std::string line = eol_trim(original);
            if (line.empty() || line[0] == '#' || line[0] == ';') continue;
            if (line.front() == '[' && line.back() == ']') {
                preamble = false;
                selected = eol_pattern_matches(std::string_view(line).substr(1, line.size() - 2), path, true, cancelled);
                continue;
            }
            const size_t equals = line.find('=');
            if (equals == std::string::npos) continue;
            const std::string key = eol_lower(eol_trim(std::string_view(line).substr(0, equals)));
            const std::string value = eol_lower(eol_trim(std::string_view(line).substr(equals + 1)));
            if (!preamble && selected && key == "end_of_line") {
                if (value == "lf" || value == "crlf" || value == "cr") result = value;
                else result.clear();
            }
        }
    }
    return result;
}

std::optional<Encoding> editorconfig_encoding(const Target& target, const CancelFlag& cancelled) {
    std::string charset;
    for (const auto& config : eol_configs(target, L".editorconfig", cancelled)) {
        bool preamble = true, selected = false;
        const std::wstring path = eol_relative_path(target, config.depth);
        for (const auto& original : eol_lines(config.text)) {
            check_cancelled(cancelled);
            const std::string line = eol_trim(original);
            if (line.empty() || line[0] == '#' || line[0] == ';') continue;
            if (line.front() == '[' && line.back() == ']') {
                preamble = false;
                selected = eol_pattern_matches(std::string_view(line).substr(1, line.size() - 2), path, true, cancelled);
                continue;
            }
            const size_t equals = line.find('=');
            if (equals == std::string::npos || preamble || !selected) continue;
            if (eol_lower(eol_trim(std::string_view(line).substr(0, equals))) == "charset") {
                charset = eol_lower(eol_trim(std::string_view(line).substr(equals + 1)));
                if (charset == "unset") charset.clear();
            }
        }
    }
    if (charset.empty()) return std::nullopt;
    if (charset == "utf-8") return Encoding::utf8;
    if (charset == "utf-8-bom") return Encoding::utf8_bom;
    if (charset == "utf-16le") return Encoding::utf16le;
    if (charset == "utf-16be") return Encoding::utf16be;
    fail("unsupported EditorConfig charset '" + charset + "'; specify a supported encoding explicitly");
}

// Split attributes while decoding Git's C-quoted pattern syntax.
std::vector<std::string> eol_git_tokens(std::string_view line) {
    std::vector<std::string> tokens;
    size_t i = 0;
    while (i < line.size()) {
        while (i < line.size() && (line[i] == ' ' || line[i] == '\t')) ++i;
        if (i == line.size()) break;
        std::string token;
        if (line[i] == '"' && tokens.empty()) {
            ++i;
            bool closed = false;
            while (i < line.size()) {
                char c = line[i++];
                if (c == '"') { closed = true; break; }
                if (c == '\\' && i < line.size()) {
                    c = line[i++];
                    if (c >= '0' && c <= '7') {
                        unsigned value = static_cast<unsigned>(c - '0');
                        for (int n = 0; n < 2 && i < line.size() && line[i] >= '0' && line[i] <= '7'; ++n)
                            value = value * 8 + static_cast<unsigned>(line[i++] - '0');
                        c = static_cast<char>(value);
                    } else if (c == 'a') c = '\a';
                    else if (c == 'b') c = '\b';
                    else if (c == 't') c = '\t';
                    else if (c == 'n') c = '\n';
                    else if (c == 'v') c = '\v';
                    else if (c == 'f') c = '\f';
                    else if (c == 'r') c = '\r';
                    else if (c != '\\' && c != '"') fail("invalid quoted .gitattributes pattern");
                }
                token.push_back(c);
            }
            if (!closed || (i < line.size() && line[i] != ' ' && line[i] != '\t'))
                fail("invalid quoted .gitattributes pattern");
        } else {
            const size_t start = i;
            while (i < line.size() && line[i] != ' ' && line[i] != '\t') ++i;
            token.assign(line.substr(start, i - start));
        }
        tokens.push_back(std::move(token));
    }
    return tokens;
}

struct GitEol { std::string text, eol; };

void eol_git_attribute(const std::string& token, GitEol& state,
                       const std::map<std::string, std::vector<std::string>>& macros, size_t depth) {
    if (depth > 32) fail("recursive .gitattributes macro; nothing was written");
    if (token.empty()) return;
    std::string name = token, value = "true";
    if (name.front() == '-') { name.erase(0, 1); value = "false"; }
    else if (name.front() == '!') { name.erase(0, 1); value.clear(); }
    else if (const size_t equals = name.find('='); equals != std::string::npos) {
        value = name.substr(equals + 1); name.erase(equals);
    }
    if (name == "text") state.text = value;
    else if (name == "eol") state.eol = value;
    else if (name == "crlf") {
        if (value == "input") state.eol = "lf";
        else if (value == "true" || value == "false") state.text = value;
        else if (value.empty()) state.text.clear();
    } else if (value == "true") {
        const auto it = macros.find(name);
        if (it != macros.end())
            for (const auto& expanded : it->second) eol_git_attribute(expanded, state, macros, depth + 1);
    }
}

GitEol eol_gitattributes(const Target& target, const CancelFlag& cancelled) {
    const auto configs = eol_configs(target, L".gitattributes", cancelled);
    std::map<std::string, std::vector<std::string>> macros;
    macros["binary"] = {"-diff", "-merge", "-text"};
    for (const auto& config : configs) {
        if (config.depth != 0) continue;
        for (const auto& raw : eol_lines(config.text)) {
            const std::string line = eol_trim(raw);
            if (!line.starts_with("[attr]")) continue;
            auto tokens = eol_git_tokens(line);
            if (tokens.size() > 1 && tokens[0].size() > 6)
                macros[tokens[0].substr(6)] = std::vector<std::string>(tokens.begin() + 1, tokens.end());
        }
    }
    GitEol state;
    for (const auto& config : configs) {
        const std::wstring path = eol_relative_path(target, config.depth);
        for (const auto& raw : eol_lines(config.text)) {
            check_cancelled(cancelled);
            const std::string line = eol_trim(raw);
            if (line.empty() || line[0] == '#' || line.starts_with("[attr]")) continue;
            const auto tokens = eol_git_tokens(line);
            if (tokens.size() < 2 || tokens[0].empty() || tokens[0][0] == '!') continue;
            if (!eol_pattern_matches(tokens[0], path, false, cancelled)) continue;
            for (size_t i = 1; i < tokens.size(); ++i) eol_git_attribute(tokens[i], state, macros, 0);
        }
    }
    return state;
}

struct SiblingFormat {
    std::optional<Encoding> encoding;
    std::string eol;
};

SiblingFormat sibling_format(native_io::File directory, const Target& target, bool infer_encoding,
                             bool infer_eol, const CancelFlag& cancelled) {
    std::vector<uint64_t> buffer((64 * 1024) / sizeof(uint64_t));
    std::vector<DirEntry> entries;
    if (!list_directory(directory, buffer, entries))
        fail(target.display(target.parts.size() - 1) + ": cannot inspect sibling file formats");
    uint64_t lf = 0, crlf = 0, cr = 0;
    uint64_t counts[4] = {};
    const auto extension_of = [](const std::wstring& name) {
        return path_text(native_path(utf8(name)).extension());
    };
    const std::wstring extension = infer_encoding ? extension_of(target.name()) : std::wstring{};
    for (const auto& entry : entries) {
        check_cancelled(cancelled);
        if (entry.attributes & (directory_attribute | link_attribute)) continue;
        if (same_name(entry.name, target.name().c_str()) || entry.size > max_text_bytes) continue;
        const bool same_extension = infer_encoding && same_name(extension, extension_of(entry.name).c_str());
        if (!infer_eol && !same_extension) continue;
        Handle file;
#if defined(__linux__)
        bool denied = false;
        file = Handle(open_relative(directory, entry.name, false, denied));
        if (!file) continue;
#else
        const NTSTATUS status = nt_open(directory, entry.name, FILE_GENERIC_READ, share_all, disposition_open,
                                        option_non_directory | option_open_reparse_point | option_sequential, 0, file);
        if (status < 0) continue;
#endif
        try {
            if (attributes_of(file.h, target.display()) & link_attribute) continue;
            std::string raw;
            if (!read_all(file.h, target.display(), max_text_bytes, raw, cancelled)) continue;
            const TextFile text = decode(raw);
            if (text.binary || text.invalid) continue;
            if (same_extension && !raw.empty()) ++counts[static_cast<size_t>(text.encoding)];
            if (!infer_eol) continue;
            if (text.lf > text.crlf && text.lf > text.cr) ++lf;
            else if (text.crlf > text.lf && text.crlf > text.cr) ++crlf;
            else if (text.cr > text.lf && text.cr > text.crlf) ++cr;
        } catch (const std::exception&) {
            check_cancelled(cancelled);
        }
    }
    SiblingFormat format;
    if (lf > crlf && lf > cr) format.eol = "lf";
    else if (crlf > lf && crlf > cr) format.eol = "crlf";
    else if (cr > lf && cr > crlf) format.eol = "cr";
    const auto best = std::max_element(std::begin(counts), std::end(counts));
    if (*best && std::count(std::begin(counts), std::end(counts), *best) == 1)
        format.encoding = static_cast<Encoding>(best - std::begin(counts));
    return format;
}
std::optional<std::string> configured_new_file_eol(const Target& target, std::string_view content,
                             const CancelFlag& cancelled) {
    std::string result = eol_editorconfig(target, cancelled);
    if (!result.empty()) return result;
    const GitEol git = eol_gitattributes(target, cancelled);
    // An explicit -text prevents conversion, including sibling-based conversion.
    if (git.text == "false" || (git.text == "auto" && content.find('\0') != std::string_view::npos)) return std::string{};
    if (git.eol == "lf" || git.eol == "crlf") return git.eol;
    return std::nullopt;
}

// ---- write_file ----

Json write_file(const Json& args, const SearchContext& context, const CancelFlag& cancelled) {
    const Target target = resolve(context, string_arg(args, "path"));
    if (target.parts.empty()) fail("path names a configured root, not a file");
    const std::string content = string_arg(args, "content");
    const bool overwrite = bool_arg(args, "overwrite", false);
    const bool hash_guarded = overwrite && args.get("expected_sha256");
    bool checked_exists = false;
    const SourceText descriptor = source_descriptor(context, string_arg(args, "path"), nullptr, true, &checked_exists);
    // An empty file has no symbols for a language server to guard, so filling it needs no symbol edit (serious-3
    // edit-005: a header created empty was then refused, and the agent deleted and wrote it again). The session read
    // check below still applies.
    std::error_code size_error;
    const std::uintmax_t existing_size = checked_exists ? fs::file_size(descriptor.path, size_error) : std::uintmax_t{1};
    const bool empty_existing = checked_exists && !size_error && existing_size == 0;
    std::string notice;
    if (overwrite && checked_exists && !hash_guarded && !empty_existing) {
        try { notice = require_text_access(descriptor, args, context, cancelled); }
        catch (const UsageError& e) {
            // The refusal names symbol edits; a whole-file replacement has its own way through.
            throw UsageError(std::string(e.what()) + ". To replace the whole file instead, pass expected_sha256 "
                             "(read_file or files op=info gives it). Nothing was written.");
        }
    }
    std::string endings;
    if (args.get("line_endings")) endings = string_arg(args, "line_endings");
    if (args.get("eol")) {
        const std::string alias = string_arg(args, "eol");
        if (args.get("line_endings") && endings != alias) fail("eol and line_endings must agree");
        endings = alias;
    }
    if ((args.get("line_endings") || args.get("eol")) &&
        endings != "lf" && endings != "crlf" && endings != "cr")
        fail("line_endings and eol must be lf, crlf, or cr");
    bool encoding_given = args.get("encoding") != nullptr;
    Encoding encoding = encoding_given ? parse_encoding(string_arg(args, "encoding")) : Encoding::utf8;
    const std::string path = target.display();
    std::unique_lock lock(write_mutex(), std::defer_lock);
    while (!lock.try_lock()) { check_cancelled(cancelled); std::this_thread::sleep_for(std::chrono::milliseconds(1)); }
    check_cancelled(cancelled);
    std::vector<std::string> created;
    const bool guarded = args.get("expected_sha256") || args.get("expected_mtime");
    Handle directory = open_parent(target, !guarded, &created, cancelled);
    Handle existing;
#if defined(__linux__)
    const auto native_name = utf8(target.name());
    int opened_file;
    do { opened_file = openat(directory.h, native_name.c_str(), O_RDONLY | O_CLOEXEC | O_NOFOLLOW | O_NONBLOCK); }
    while (opened_file < 0 && errno == EINTR);
    const int open_error = opened_file < 0 ? errno : 0;
    existing = Handle(opened_file);
    const bool exists = static_cast<bool>(existing);
    if (!exists && open_error != ENOENT) fail(path + ": " + std::strerror(open_error));
    if (exists) {
        const auto kind = posix_fs::metadata(existing.h);
        if (kind.directory()) fail(path + " is a directory");
        if (!kind.regular()) fail(path + " is not a regular file");
    }
#else
    const NTSTATUS status = nt_open(directory.h, target.name(), FILE_GENERIC_READ, stable_read_share,
                                    disposition_open, option_non_directory | option_open_reparse_point, 0, existing);
    const bool exists = status >= 0;
#endif
    uint32_t attributes = 0;
    uint64_t old_lines = 0;
    std::optional<FileInfo> previous_info;
    // A replaced file with mixed endings keeps each matched line's own ending (F4); old_text is its decoded text.
    bool preserve_mixed = false;
    std::string old_text;
#if defined(_WIN32)
    if (status == status_is_directory) fail(path + " is a directory");
    if (!exists && static_cast<uint32_t>(status) != 0xC0000034)
        fail(path + ": " + status_text(status));
#endif
    if (exists) {
        refuse_link(existing.h, path);
        if (!overwrite) fail(path + " already exists; pass overwrite: true to replace it. Nothing was written.");
        if (!checked_exists && !hash_guarded && lsp_required(descriptor.path, descriptor.root))
            fail(path + " appeared during creation; retry through LSP. Nothing was written.");
        const FileInfo basic = basic_info(existing.h, path);
        previous_info = basic;
        if (file_attributes(basic) & read_only_attribute) fail(path + " is read-only; nothing was written");
        attributes = file_attributes(basic) & kept_attributes;
        std::string raw;
        TextFile old;
        std::string digest;
        if (read_all(existing.h, path, max_text_bytes, raw, cancelled)) {
            digest = sha256_hex(raw);
            old = decode(raw);
        } else {
            raw.clear();
            digest = hash_file_handle(existing.h, path, cancelled, &old);
        }
        check_digest_guards(args, path, digest, basic);
        require_read_snapshot(context, native_path(utf8(target.full(target.parts.size()))), digest,
                              args.get("expected_sha256") != nullptr);
        old_lines = old.binary ? 0 : old.lines;
        // CONTRACT: replacing also preserves large files' BOM and line-ending style without caching their bytes.
        if (!old.binary) {
            if (!encoding_given) encoding = old.encoding;
            if (endings.empty()) {
                const Eol style = eol_style(old);
                if (style == Eol::mixed) {
                    // SAFETY (F4): flattening every ending would rewrite lines the caller did not change. Only an
                    // explicit line_endings/eol normalizes; otherwise matched lines keep theirs, new ones follow the
                    // line before (as edit_file does).
                    if (raw.empty())
                        fail(path + " has mixed line endings and is too large to keep them line by line; pass "
                             "line_endings (lf, crlf or cr) to normalize the whole file. Nothing was written.");
                    preserve_mixed = true;
                    old_text = std::move(old.text);
                } else if (style == Eol::crlf) endings = "crlf";
                else if (style == Eol::lf) endings = "lf";
                else if (style == Eol::cr) endings = "cr";
            }
        }
    } else if (args.get("expected_sha256") || args.get("expected_mtime")) {
        fail(path + " does not exist, so expected_sha256/expected_mtime cannot match; nothing was written");
    }
    if (!exists) {
        const auto configured_encoding = encoding_given ? std::optional<Encoding>{}
                                                       : editorconfig_encoding(target, cancelled);
        const bool needs_eol = endings.empty() && content.find_first_of("\r\n") != std::string::npos;
        const auto configured_eol = needs_eol ? configured_new_file_eol(target, content, cancelled)
                                              : std::optional<std::string>{};
        const bool infer_encoding = !encoding_given && !configured_encoding;
        const bool infer_eol = needs_eol && !configured_eol;
        SiblingFormat siblings;
        if (infer_encoding || infer_eol)
            siblings = sibling_format(directory.h, target, infer_encoding, infer_eol, cancelled);
        if (configured_encoding) encoding = *configured_encoding;
        else if (siblings.encoding) encoding = *siblings.encoding;
        if (configured_eol) endings = *configured_eol;
        else if (infer_eol) endings = std::move(siblings.eol);
    }
    std::string text;
    if (preserve_mixed) {
        text = preserve_line_endings(old_text, content, "\n", cancelled);
    } else if (endings.empty()) {
        text = content;
    } else {
        const std::string_view eol = endings == "crlf" ? "\r\n" : endings == "cr" ? "\r" : "\n";
        text.reserve(content.size());
        for (size_t i = 0; i < content.size(); ++i) {
            if (content[i] == '\r') {
                if (i + 1 < content.size() && content[i + 1] == '\n') ++i;
                text += eol;
            } else if (content[i] == '\n') {
                text += eol;
            } else {
                text.push_back(content[i]);
            }
        }
    }
    const std::string bytes = encode(text, encoding);
    std::string commit_warning;
    const FileInfo written = atomic_write(directory.h, target, bytes, exists, attributes,
                                                 exists ? &existing : nullptr, cancelled, &commit_warning, previous_info ? &*previous_info : nullptr);
    const std::string digest = sha256_hex(bytes);
    remember_read_snapshot(context, native_path(utf8(target.full(target.parts.size()))), digest);
    TextFile result;
    result.text = text;
    count_lines(result);
    std::string out = notice + std::string(exists ? "Replaced " : "Created ") + path + " (" + std::to_string(result.lines) +
                      " lines, " + std::to_string(bytes.size()) + " bytes, " + encoding_name(encoding) + ", " +
                      eol_name(result) + (exists ? "; it had " + std::to_string(old_lines) + " lines" : "") + ")";
    out += " | mtime " + format_mtime(file_modified(written)) + " | sha256 " + digest + "\n" + commit_warning;
    if (!created.empty()) {
        out += "Created folders:";
        for (const auto& folder : created) out += " " + folder;
        out += "\n";
    }
    return Json::Object{{"text", std::move(out)}, {"access_note", notice}};
}

// ---- delete_file ----

Json delete_file(const Json& args, const SearchContext& context, const CancelFlag& cancelled) {
#if defined(__linux__)
    const Target target = resolve(context, string_arg(args, "path"));
    if (target.parts.empty()) fail("delete_file cannot delete a configured root");
    const auto path = target.display();
    const bool dry = bool_arg(args, "dry_run", false);
    std::unique_lock lock(write_mutex(), std::defer_lock);
    while (!lock.try_lock()) { check_cancelled(cancelled); std::this_thread::sleep_for(std::chrono::milliseconds(1)); }
    check_cancelled(cancelled);
    Handle parent = open_parent(target, false, nullptr, cancelled);
    Handle file = open_file(parent.h, target, stable_read_share);
    const auto basic = posix_fs::metadata(file.h);
    if (file_attributes(basic) & read_only_attribute) fail(path + " is read-only; nothing was deleted");
    const auto digest = hash_file_handle(file.h, path, cancelled);
    if (!basic.same_snapshot(posix_fs::metadata(file.h))) fail(path + " changed while hashing; nothing was deleted");
    if (args.get("expected_sha256")) {
        auto expected = string_arg(args, "expected_sha256");
        std::transform(expected.begin(), expected.end(), expected.begin(),
            [](unsigned char c) { return static_cast<char>(std::tolower(c)); });
        if (expected != digest) fail(path + " changed since it was read: its sha256 is now " +
            digest + ". Read it again; nothing was deleted");
    }
    check_cancelled(cancelled);
    require_unreplaced(parent.h, target, file.h);
    const auto snapshot_path = native_path(utf8(target.full(target.parts.size())));
    const auto details = path + " (" + std::to_string(basic.size) + " bytes, sha256 " + digest + ")";
    if (dry) {
        remember_read_snapshot(context, snapshot_path, digest);
        return Json::Object{{"text", "Dry run, nothing deleted. Would delete " + details + "\n"}};
    }
    require_read_snapshot(context, snapshot_path, digest, args.get("expected_sha256") != nullptr);
    check_cancelled(cancelled);
    posix_fs::CommitResult result;
    try { result = posix_fs::remove_file(parent.h, utf8(target.name()), basic); }
    catch (const std::runtime_error& error) { fail(path + ": " + error.what()); }
    forget_read_snapshot(context, snapshot_path);
    std::string out = "Deleted " + details + "\n";
    if (!result.recovery.empty()) out += "[warning: removed from its original path; cleanup file retained as " + result.recovery + "]\n";
    if (!result.durability_error.empty()) out += "[warning: deleted, but directory flush failed: " + result.durability_error + "]\n";
    return Json::Object{{"text", std::move(out)}};
#else

    const Target target = resolve(context, string_arg(args, "path"));
    if (target.parts.empty()) fail("delete_file cannot delete a configured root");
    const std::string path = target.display();
    const bool dry = bool_arg(args, "dry_run", false);
    std::unique_lock lock(write_mutex(), std::defer_lock);
    while (!lock.try_lock()) { check_cancelled(cancelled); Sleep(1); }
    check_cancelled(cancelled);
    Handle parent = open_parent(target, false, nullptr, cancelled);
    Handle file;
    // Deny concurrent writes and renames while hashing and deleting the verified handle.
    const NTSTATUS status = nt_open(parent.h, target.name(), FILE_GENERIC_READ | DELETE,
                                    FILE_SHARE_READ, disposition_open,
                                    option_non_directory | option_open_reparse_point, 0, file);
    if (status == status_is_directory) fail(path + " is a directory; delete_file only deletes files");
    if (status < 0) fail(path + ": " + status_text(status));
    refuse_link(file.h, path);
    const FileInfo basic = basic_info(file.h, path);
    if (file_attributes(basic) & read_only_attribute) fail(path + " is read-only; nothing was deleted");
    Sha256 hash;
    std::string buffer(1u << 20, '\0');
    uint64_t bytes = 0;
    for (;;) {
        check_cancelled(cancelled);
        DWORD got = 0;
        if (!ReadFile(file.h, buffer.data(), static_cast<DWORD>(buffer.size()), &got, nullptr))
            fail(path + ": read failed (" + win32_text(GetLastError()) + "); nothing was deleted");
        if (!got) break;
        hash.add(std::string_view(buffer.data(), got));
        bytes += got;
    }
    const std::string digest = hash.hex();
    if (args.get("expected_sha256")) {
        std::string expected = string_arg(args, "expected_sha256");
        std::transform(expected.begin(), expected.end(), expected.begin(),
                       [](unsigned char c) { return static_cast<char>(std::tolower(c)); });
        if (expected != digest) fail(path + " changed since it was read: its sha256 is now " +
                                     digest + ". Read it again; nothing was deleted");
    }
    check_cancelled(cancelled);
    require_unreplaced(parent.h, target, file.h);
    const std::string details = path + " (" + std::to_string(bytes) + " bytes, sha256 " + digest + ")";
    const fs::path snapshot_path(target.full(target.parts.size()));
    if (dry) {
        remember_read_snapshot(context, snapshot_path, digest);
        return Json::Object{{"text", "Dry run, nothing deleted. Would delete " + details + "\n"}};
    }
    require_read_snapshot(context, snapshot_path, digest, args.get("expected_sha256") != nullptr);
    check_cancelled(cancelled);
    const NtSetInformationFileFn set_information = nt_set_information_file();
    if (!set_information) fail("cannot delete " + path + ": NtSetInformationFile unavailable");
    struct DispositionEx { ULONG flags; } disposition{0x1 | 0x2};
    IO_STATUS_BLOCK io{};
    NTSTATUS deletion = set_information(file.h, &io, &disposition, sizeof(disposition), 64);
    bool pending = false;
    if (deletion < 0) {
        const uint32_t code = static_cast<uint32_t>(deletion);
        if (code != 0xC000000D && code != 0xC0000003 && code != 0xC00000BB)
            fail("cannot delete " + path + ": " + status_text(deletion) + "; nothing was deleted");
        FILE_DISPOSITION_INFO ordinary{TRUE};
        if (!SetFileInformationByHandle(file.h, FileDispositionInfo, &ordinary, sizeof(ordinary)))
            fail("cannot delete " + path + ": " + win32_text(GetLastError()) + "; nothing was deleted");
        pending = true;  // Other open handles can delay removal on filesystems without POSIX deletion.
    }
    file.close();
    forget_read_snapshot(context, snapshot_path);
    return Json::Object{{"text", std::string(pending ? "Marked for deletion " : "Deleted ") + details +
        (pending ? "; removal may wait for other handles to close.\n" : "\n")}};
#endif
}

// ---- move_file, create_directory ----

bool same_parts(const std::vector<std::wstring>& a, const std::vector<std::wstring>& b, size_t count) {
    if (count > a.size() || count > b.size()) return false;
    for (size_t i = 0; i < count; ++i)
        if (!same_name(a[i], b[i].c_str())) return false;
    return true;
}

Json move_file_unlocked(const Json& args, const SearchContext& context, const CancelFlag& cancelled = {},
                        const std::string* planned_source_sha = nullptr) {
    check_cancelled(cancelled);
    const Target source = resolve(context, string_arg(args, "source"));
    const Target destination = resolve(context, string_arg(args, "destination"));
    const bool overwrite = bool_arg(args, "overwrite", false);
    if (source.parts.empty() || destination.parts.empty()) fail("move_file cannot move a configured root or onto one");
    const bool same_root = same_name(source.root, destination.root.c_str());
    if (same_root && source.parts == destination.parts) fail("source and destination are the same path");
    if (same_root && destination.parts.size() > source.parts.size() &&
        same_parts(source.parts, destination.parts, source.parts.size()))
        fail("cannot move a directory into itself");
    Handle source_directory = open_parent(source, false, nullptr, cancelled);
    Handle item;
#if defined(__linux__)
    item = Handle(openat(source_directory.h, utf8(source.name()).c_str(), O_RDONLY | O_NONBLOCK | O_NOFOLLOW | O_CLOEXEC));
    if (!item) fail(source.display() + ": " + std::strerror(errno));
    const auto verified_source = posix_fs::metadata(item.h);
    if (!verified_source.regular() && !verified_source.directory())
        fail(source.display() + ": move requires a regular file or directory");
    const bool is_directory = verified_source.directory();
#else
    const NTSTATUS status = nt_open(source_directory.h, source.name(), DELETE | FILE_GENERIC_READ,
                                    FILE_SHARE_READ | FILE_SHARE_DELETE,
                                    disposition_open, option_open_reparse_point, 0, item);
    if (status < 0) fail(source.display() + ": " + status_text(status));
    refuse_link(item.h, source.display());
    const bool is_directory = (attributes_of(item.h, source.display()) & FILE_ATTRIBUTE_DIRECTORY) != 0;
#endif
    std::string source_sha;
    if (!is_directory) {
        source_sha = hash_file_handle(item.h, source.display(), cancelled);
        if (planned_source_sha) {
            if (source_sha != *planned_source_sha) fail("move source changed after planning; nothing moved");
        } else {
            check_digest_guards(args, source.display(), source_sha, basic_info(item.h, source.display()));
            require_read_snapshot(context, native_path(utf8(source.full(source.parts.size()))), source_sha, args.get("expected_sha256"));
        }
    } else if (args.get("expected_sha256") || args.get("expected_mtime")) {
        fail("move snapshot guards apply to files, not directories");
    }
    std::vector<std::string> created;
    Handle destination_directory = open_parent(destination, true, &created, cancelled);
    Handle previous;
#if defined(__linux__)
    std::optional<posix_fs::Metadata> verified_destination;
#else
    bool replace_existing = false;
#endif
    if (overwrite) {
#if defined(__linux__)
        previous = Handle(openat(destination_directory.h, utf8(destination.name()).c_str(),
            O_RDONLY | O_NONBLOCK | O_NOFOLLOW | O_CLOEXEC));
        const int opened = previous ? 0 : -errno;
        if (opened >= 0) {
            if (!posix_fs::metadata(previous.h).regular())
                fail(destination.display() + ": destination must be a regular file");
#else
        const NTSTATUS opened = nt_open(destination_directory.h, destination.name(), FILE_GENERIC_READ,
            FILE_SHARE_READ | FILE_SHARE_DELETE, disposition_open, option_non_directory | option_open_reparse_point, 0, previous);
        if (opened >= 0) {
#endif
            refuse_link(previous.h, destination.display());
#if defined(__linux__)
            verified_destination = posix_fs::metadata(previous.h);
#endif
            const std::string digest = hash_file_handle(previous.h, destination.display(), cancelled);
            const Json* expected = args.get("expected_destination_sha256");
            if (expected) check_digest_guards(Json::Object{{"expected_sha256", *expected}},
                destination.display(), digest, FileInfo{});
            require_read_snapshot(context, native_path(utf8(destination.full(destination.parts.size()))), digest, expected);
#if defined(_WIN32)
            replace_existing = true;
#endif
        } else if (
#if defined(__linux__)
            opened != -ENOENT
#else
            static_cast<uint32_t>(opened) != 0xC0000034
#endif
        ) {
#if defined(__linux__)
            fail(destination.display() + ": " + std::strerror(-opened));
#else
            fail(destination.display() + ": " + status_text(opened));
#endif
        } else if (args.get("expected_destination_sha256")) {
            fail("expected move destination does not exist; nothing moved");
        }
    } else if (args.get("expected_destination_sha256")) fail("expected_destination_sha256 requires overwrite=true");
    check_cancelled(cancelled);
    require_unreplaced(source_directory.h, source, item.h);
    std::string commit_warning;
#if defined(__linux__)
    const auto result = posix_fs::move_entry(source_directory.h, utf8(source.name()),
        destination_directory.h, utf8(destination.name()), verified_source,
        verified_destination ? &*verified_destination : nullptr);
    if (!result.recovery.empty())
        commit_warning += "[warning: previous destination retained as " + result.recovery + "]\n";
    if (!result.durability_error.empty())
        commit_warning += "[warning: directory flush failed: " + result.durability_error + "]\n";
#else
    // A case-only rename with overwrite opens the source itself as the destination; that is a plain rename.
    if (previous && same_file(previous.h, item.h)) previous.close();
    if (previous) {
        if (is_directory) fail("cannot move directory " + source.display() + " over the file " + destination.display());
        // The replaced destination must still be the file whose bytes were checked; see commit_over.
        try { commit_warning = commit_over(destination_directory.h, destination, item.h, previous.h); }
        catch (const std::exception& e) { fail("cannot move " + source.display() + " to " + destination.display() + ": " + e.what()); }
    } else if (const DWORD code = rename_handle(item.h, destination_directory.h, destination.name(), replace_existing, nullptr)) {
        fail("cannot move " + source.display() + " to " + destination.display() + ": " + rename_error(code));
    }
#endif
    forget_read_snapshots_under(context, native_path(utf8(source.full(source.parts.size()))));
    forget_read_snapshots_under(context, native_path(utf8(destination.full(destination.parts.size()))));
    std::string out = std::string("Moved ") + (is_directory ? "directory " : "") + source.display() + " -> " +
                      destination.display() + "\n" + commit_warning;
    Json::Array moved_files;
    if (!is_directory) {
        // The rename above is the commit point: a later metadata failure is reported, never thrown, so callers do
        // not roll back other edits around a move that already happened.
        std::string mtime;
        try { mtime = format_mtime(file_modified(basic_info(item.h, destination.display()))); }
        catch (const std::exception& e) {
            out += "[warning: moved, but its new metadata could not be read: " + std::string(e.what()) + "]\n";
        }
        remember_read_snapshot(context, native_path(utf8(destination.full(destination.parts.size()))), source_sha);
        moved_files.emplace_back(Json::Object{{"path", destination.display()}, {"sha256", source_sha}, {"mtime", mtime}});
        out += destination.display() + (mtime.empty() ? std::string() : " | mtime " + mtime) + " | sha256 " + source_sha + "\n";
    }
    if (!created.empty()) {
        out += "Created folders:";
        for (const auto& folder : created) out += " " + folder;
        out += "\n";
    }
    return Json::Object{{"text", std::move(out)}, {"files", std::move(moved_files)}};
}

Json create_directory(const Json& args, const SearchContext& context, const CancelFlag& cancelled = {}) {
    check_cancelled(cancelled);
    const Target target = resolve(context, string_arg(args, "path"));
    if (target.parts.empty()) fail("path names a configured root, which already exists");
    const std::string path = target.display();
    std::lock_guard lock(write_mutex());
    std::vector<std::string> created;
    Handle parent = open_parent(target, true, &created, cancelled);
    check_cancelled(cancelled);
    Handle directory;
#if defined(__linux__)
    const auto name = utf8(target.name());
    bool made = false;
    if (mkdirat(parent.h, name.c_str(), 0777) == 0) made = true;
    else if (errno != EEXIST) fail(path + ": cannot create directory (" + std::strerror(errno) + ")");
    auto opened = posix_fs::child_directory(parent.h, name);
    directory = Handle(opened.release());
    if (made) created.push_back(target.relative() + "/");
#else
    ULONG_PTR information = 0;
    const NTSTATUS status = nt_open(parent.h, target.name(), directory_access, share_all, disposition_open_if,
                                    option_directory | option_open_reparse_point, 0, directory, &information);
    if (status == status_not_directory) fail(path + " exists and is a file");
    if (status < 0) fail(path + ": " + status_text(status));
    refuse_link(directory.h, path);
    if (information == information_created) created.push_back(target.relative() + "/");
#endif
    if (created.empty()) return Json::Object{{"text", "Already exists: " + path + "\n"}};
    std::string out = "Created " + path + "\nCreated folders:";
    for (const auto& folder : created) out += " " + folder;
    return Json::Object{{"text", out + "\n"}};
}
}

SourceText source_descriptor(const SearchContext& context, const std::string& path, bool* directory, bool allow_missing, bool* exists) {
    const Target target = resolve(context, path);
    Handle item = open_root(target);
    bool present = true;
    for (size_t i = 0; i < target.parts.size(); ++i) {
        Handle child;
        const bool last = i + 1 == target.parts.size();
#if defined(__linux__)
        const auto name = utf8(target.parts[i]);
        int descriptor;
        do { descriptor = openat(item.h, name.c_str(), O_PATH | O_CLOEXEC | O_NOFOLLOW | (last ? 0 : O_DIRECTORY)); }
        while (descriptor < 0 && errno == EINTR);
        if (descriptor < 0) {
            const int code = errno;
            if (allow_missing && code == ENOENT) { present = false; item.close(); break; }
            fail(target.display(i + 1) + ": " + std::strerror(code));
        }
        child = Handle(descriptor);
#else
        const NTSTATUS status = nt_open(item.h, target.parts[i], last ? FILE_READ_ATTRIBUTES : directory_access, share_all,
            disposition_open, option_open_reparse_point | (last ? 0 : option_directory), 0, child);
        if (status < 0) {
            if (allow_missing && (static_cast<uint32_t>(status) == 0xC0000034 || static_cast<uint32_t>(status) == 0xC000003A)) {
                present = false; item.close(); break;
            }
            fail(target.display(i + 1) + ": " + status_text(status));
        }
#endif
        refuse_link(child.h, target.display(i + 1));
        item = std::move(child);
    }
    if (exists) *exists = present;
    if (directory) *directory = item && (attributes_of(item.h, target.display()) & directory_attribute);
    return {native_path(utf8(target.full(target.parts.size()))), native_path(utf8(target.root)), {}, {}, {}, target.first_root};
}

namespace {
thread_local bool request_deadline_set = false;
thread_local Clock::time_point current_request_deadline;
}
Clock::time_point request_deadline(Clock::time_point stage) {
    return request_deadline_set ? std::min(stage, current_request_deadline) : stage;
}
RequestDeadline::RequestDeadline(Clock::time_point deadline)
    : had_previous_(request_deadline_set), previous_(current_request_deadline) {
    current_request_deadline = had_previous_ ? std::min(deadline, previous_) : deadline;
    request_deadline_set = true;
}
RequestDeadline::~RequestDeadline() {
    request_deadline_set = had_previous_;
    current_request_deadline = previous_;
}

std::string partial_results_note(const std::string& cause) {
    return "[partial results, the answer is incomplete: " + (cause.empty()
        ? std::string("the language server is still indexing; repeat this call later (lsp method=lsp.status shows "
                      "its progress)")
        : cause) + "]\n";
}

std::string render_semantic_text(const Json& result, bool outline,
                                 const std::shared_ptr<std::atomic_bool>& cancelled, bool line_numbers,
                                 bool symbol_text) {
    // A result that exists is rendered even when producing it used the whole request deadline (a compiler check that
    // timed out still returns its captured output); rendering itself gets a bounded allowance past that deadline.
    const auto finish_by = std::max(request_deadline(Clock::time_point::max()), Clock::now() + std::chrono::seconds(2));
    const auto check = [&] {
        if (cancelled && cancelled->load()) fail("response rendering cancelled");
        if (Clock::now() >= finish_by) fail("response rendering timed out");
    };
    check();
    if (const auto* text = std::get_if<std::string>(&result.value)) return *text;
    if (outline) return compact_outline(result, symbol_text);
    if (const Json* files = result.get("files")) {
        std::string out;
        for (const auto& file : files->array()) {
            check();
            out += render_semantic_text(semantic_file_result(result, file), false, cancelled, line_numbers);
        }
        return semantic_read_notes(result) + out + semantic_fallback_text(result);
    }
    const Json* items = result.get("results");
    if (!items || !std::holds_alternative<Json::Array>(items->value)) return result.dump(check);
    std::string out;
    for (const auto& item : items->array()) {
        check();
        const Json* body = item.get("body");
        if (!body) { out += item.dump(check) + "\n"; continue; }
        const auto field = [&](const char* key) -> const Json* {
            if (const Json* value = item.get(key)) return value;
            return result.get(key);
        };
        const Json* bounds = item.get("body_range");
        if (!bounds) bounds = item.get("range");
        int64_t line = item.get("body_start_line") ? item.get("body_start_line")->integer()
            : (bounds && bounds->get("start_line") ? bounds->get("start_line")->integer()
                : (item.get("line") ? item.get("line")->integer() : 1));
        const std::string& source = body->string();
        int64_t last = line;
        if (!source.empty()) {
            for (size_t i = 0; i < source.size(); ++i) {
                if (source[i] == '\r' || source[i] == '\n') {
                    if (source[i] == '\r' && i + 1 < source.size() && source[i + 1] == '\n') ++i;
                    ++last;
                }
            }
            if (source.back() == '\r' || source.back() == '\n') --last;
        } else --last;
        out += "[";
        if (const Json* path = field("path")) out += path->string();
        if (const Json* name_path = item.get("name_path")) out += " | " + name_path->string();
        else if (const Json* owner = item.get("symbol")) out += " | " + owner->string();
        out += " | L" + std::to_string(line) + "-" + std::to_string(last);
        if (item.get("line") && item.get("column"))
            out += " | at " + std::to_string(item.get("line")->integer()) + ":" +
                   std::to_string(item.get("column")->integer());
        // sha256 and mtime stay in format=json only: about 40 tokens on every symbol read, and edits are checked
        // against the session's read snapshot, not a hash the agent copies (paper01 step 2, research 04 R3).
        out += " | source: ";
        out += semantic_source(result);
        out += "]\n";
        if (const Json* note = item.get("offset_note")) out += "[" + note->string() + "]\n";
        for (size_t at = 0; at < source.size();) {
            check();
            const size_t next = source.find_first_of("\r\n", at);
            const size_t end = next == std::string::npos ? source.size() : next;
            if (line_numbers) out += std::to_string(line) + " | ";
            ++line;
            out.append(source, at, end - at);
            out += '\n';
            if (next == std::string::npos) break;
            at = next + ((source[next] == '\r' && next + 1 < source.size() && source[next + 1] == '\n') ? 2 : 1);
        }
        if (const Json* next = item.get("next_offset"))
            out += "[more: read_symbol offset=" + std::to_string(next->integer()) + "]\n";
    }
    if (items->array().empty()) {
        out = "[lsp | 0 results";
        if (const Json* path = result.get("path")) out += " | " + path->string();
        else if (const Json* requested = result.get("requested_path")) out += " | " + requested->string();
        out += "]\n";
    }
    std::string omitted;
    for (const char* key : {"outside_roots", "stale_locations", "ignored_locations", "symbols_omitted"})
        if (const Json* count = result.get(key); count && count->integer())
            omitted += std::string(omitted.empty() ? "" : ", ") + key + "=" + std::to_string(count->integer());
    if (!omitted.empty()) out += "[lsp result notes: " + omitted + "]\n";
    return semantic_read_notes(result) + out + semantic_fallback_text(result);
}

Json apply_source_changes(const std::vector<SourceChange>& changes, const Json& arguments,
                          const SearchContext& context, const std::shared_ptr<std::atomic_bool>& cancelled,
                          const Json* move_arguments) {
    if (context.read_only) fail("writes are disabled: --read-only");
    const bool dry = bool_arg(arguments, "dry_run", false);
    const auto deadline = request_deadline(Clock::now() + std::chrono::milliseconds(int_arg(arguments, "timeout_ms", 30000, 1, 300000)));
    auto check = [&] {
        if (cancelled && cancelled->load()) fail("edit cancelled before commit");
        if (Clock::now() >= deadline) fail("edit timed out before commit");
    };
    std::lock_guard lock(write_mutex());
    struct Pending {
        Target target;
        Handle parent, original;
        FileInfo basic{};
        std::string old_bytes, new_bytes;
        std::unique_ptr<StagedWrite> replacement, recovery;
        bool committed = false;
    };
    std::vector<std::unique_ptr<Pending>> pending;
    std::vector<std::pair<fs::path, std::string>> preview_snapshots;
    std::set<std::wstring> seen;
    std::string out;
    std::string committed_metadata, commit_warnings;
    Json::Array committed_files;
    std::optional<Target> move_source, move_destination;
    std::string move_source_sha;
    bool move_is_file = false;
    if (move_arguments) {
        move_source = resolve(context, string_arg(*move_arguments, "source"));
        move_destination = resolve(context, string_arg(*move_arguments, "destination"));
        bool directory = false;
        (void)source_descriptor(context, string_arg(*move_arguments, "source"), &directory);
        if (!directory) {
            Handle parent = open_parent(*move_source, false);
            Handle file = open_file(parent.h, *move_source, stable_read_share);
            move_source_sha = hash_file_handle(file.h, move_source->display(), cancelled);
            move_is_file = true;
            check_digest_guards(*move_arguments, move_source->display(), move_source_sha, basic_info(file.h, move_source->display()));
            const fs::path path = native_path(utf8(move_source->full(move_source->parts.size())));
            if (dry) preview_snapshots.emplace_back(path, move_source_sha);
            else require_read_snapshot(context, path, move_source_sha, move_arguments->get("expected_sha256"));
        } else if (move_arguments->get("expected_sha256") || move_arguments->get("expected_mtime")) {
            fail("move snapshot guards apply to files, not directories");
        }
        const Json* destination_sha = move_arguments->get("expected_destination_sha256");
        if (destination_sha && !bool_arg(*move_arguments, "overwrite", false))
            fail("expected_destination_sha256 requires overwrite=true");
        if (dry && bool_arg(*move_arguments, "overwrite", false)) {
            bool exists = false;
            (void)source_descriptor(context, string_arg(*move_arguments, "destination"), nullptr, true, &exists);
            if (exists) {
                Handle parent = open_parent(*move_destination, false);
                Handle file = open_file(parent.h, *move_destination, stable_read_share);
                const std::string digest = hash_file_handle(file.h, move_destination->display(), cancelled);
                if (destination_sha) check_digest_guards(Json::Object{{"expected_sha256", *destination_sha}},
                    move_destination->display(), digest, FileInfo{});
                preview_snapshots.emplace_back(native_path(utf8(move_destination->full(move_destination->parts.size()))), digest);
            } else if (destination_sha) fail("expected move destination does not exist; nothing moved");
        }
    }
    std::wstring primary;
    if (arguments.get("path")) { const Target target = resolve(context, string_arg(arguments, "path")); primary = target.full(target.parts.size()); }
    for (const auto& change : changes) {
        check();
        auto p = std::make_unique<Pending>();
        p->target = resolve(context, utf8(path_text(change.before.path)));
        std::wstring key = p->target.full(p->target.parts.size());
#if defined(_WIN32)
        std::transform(key.begin(), key.end(), key.begin(), [](wchar_t c) { return static_cast<wchar_t>(std::towlower(c)); });
#endif
        if (!seen.insert(key).second) fail("duplicate file in workspace edit");
        p->parent = open_parent(p->target, false);
        p->original = open_file(p->parent.h, p->target, stable_read_share);
        p->basic = basic_info(p->original.h, p->target.display());
        if (!read_all(p->original.h, p->target.display(), max_text_bytes, p->old_bytes)) fail("workspace edit file exceeds 64 MiB");
        const std::string digest = sha256_hex(p->old_bytes);
        if (digest != change.before.sha256) fail(p->target.display() + " changed before commit; nothing was written");
        const bool is_primary = (!primary.empty() && primary == p->target.full(p->target.parts.size())) ||
            (move_source && move_source->full(move_source->parts.size()) == p->target.full(p->target.parts.size()));
        if (is_primary) check_digest_guards(arguments, p->target.display(), digest, p->basic);
        const fs::path snapshot_path = native_path(utf8(p->target.full(p->target.parts.size())));
        if (dry) preview_snapshots.emplace_back(snapshot_path, digest);
        else if (!change.anchored)
            require_read_snapshot(context, snapshot_path, digest, is_primary && arguments.get("expected_sha256"));
        const TextFile text = decode(p->old_bytes);
        if (text.binary || text.invalid || text.text != change.before.text) fail("workspace edit snapshot mismatch");
        if (!dry && (file_attributes(p->basic) & read_only_attribute)) fail(p->target.display() + " is read-only; nothing was written");
        p->new_bytes = change.encoded_after ? *change.encoded_after : encode(change.after, text.encoding);
        if (p->new_bytes.size() > max_text_bytes) fail("workspace edit result exceeds 64 MiB");
        if (p->new_bytes == p->old_bytes) continue;
        out += unified_diff(text.text, change.after, p->target.relative(), cancelled).text;
        pending.push_back(std::move(p));
    }
    if (dry) {
        for (const auto& [path, digest] : preview_snapshots) remember_read_snapshot(context, path, digest);
        return Json::Object{{"text", "Dry run, nothing written. " + std::to_string(pending.size()) + " files would change.\n" +
            (move_arguments ? "Would move " + string_arg(*move_arguments, "source") + " -> " + string_arg(*move_arguments, "destination") + "\n" : "") + out}};
    }
    // Stage every replacement and recovery before the first target is changed.
    for (auto& p : pending) {
        check();
        p->replacement = stage_write(p->parent.h, p->target, p->new_bytes,
                                     file_attributes(p->basic) & kept_attributes, p->original.h, cancelled);
        p->recovery = stage_write(p->parent.h, p->target, p->old_bytes,
                                  file_attributes(p->basic) & kept_attributes, p->original.h, cancelled);
        restore_stage_metadata(*p->recovery, p->basic);
    }
    try {
        check();
        for (auto& p : pending) {
            check();
            commit_warnings += commit_staged(p->parent.h, p->target, *p->replacement, p->original.h, &p->basic);
            p->replacement->armed = false;
            p->replacement->file.close();
            p->committed = true;
            p->original.close();
            p->original = open_file(p->parent.h, p->target, stable_read_share);
            std::string actual;
            if (!read_all(p->original.h, p->target.display(), max_text_bytes, actual) || actual != p->new_bytes)
                fail(p->target.display() + ": replacement read-back differs");
            Target result_target = p->target;
            if (move_source && same_name(move_source->root, p->target.root.c_str()) &&
                p->target.parts.size() >= move_source->parts.size() &&
                same_parts(move_source->parts, p->target.parts, move_source->parts.size())) {
                result_target = *move_destination;
                result_target.parts.insert(result_target.parts.end(),
                    p->target.parts.begin() + move_source->parts.size(), p->target.parts.end());
            }
            const std::string path = result_target.display();
            const std::string digest = sha256_hex(actual);
            const std::string mtime = format_mtime(file_modified(basic_info(p->original.h, p->target.display())));
            committed_files.emplace_back(Json::Object{{"path", path}, {"sha256", digest}, {"mtime", mtime}});
            committed_metadata += path + " | mtime " + mtime + " | sha256 " + digest + "\n";
        }
        // The move is last: its failure restores all preceding import/reference edits.
        if (move_arguments) {
            for (auto& p : pending) {
                if (move_is_file && p->target.full(p->target.parts.size()) == move_source->full(move_source->parts.size()))
                    move_source_sha = sha256_hex(p->new_bytes);
                p->original.close();
            }
            const Json moved = move_file_unlocked(*move_arguments, context, cancelled, move_is_file ? &move_source_sha : nullptr);
            out += moved.get("text")->string();
            for (const auto& file : moved.get("files")->array()) {
                const std::string path = file.get("path")->string();
                const bool already_reported = std::any_of(committed_files.begin(), committed_files.end(),
                    [&](const Json& previous) { return previous.get("path")->string() == path; });
                if (!already_reported) committed_files.push_back(file);
            }
        }
    } catch (const std::exception& error) {
        std::string recovery_errors;
        for (auto it = pending.rbegin(); it != pending.rend(); ++it) {
            auto& p = *it;
            if (!p->committed) continue;
            try {
                p->original.close();
                p->original = open_file(p->parent.h, p->target, stable_read_share);
                const FileInfo recovery_expected = basic_info(p->original.h, p->target.display());
                std::string actual;
                if (!read_all(p->original.h, p->target.display(), max_text_bytes, actual) || actual != p->new_bytes)
                    fail("concurrent modification; recovery refused to overwrite it");
                commit_warnings += commit_staged(p->parent.h, p->target, *p->recovery, p->original.h, &recovery_expected);
                p->recovery->armed = false;
            } catch (const std::exception& e) {
                std::string backup;
                try { try_utf8(without_verbatim(final_path(p->recovery->file.h)), backup); } catch (...) {}
                p->recovery->armed = false;
                recovery_errors += "\n" + p->target.display() + ": " + e.what() + "; recovery bytes retained at " + backup;
            }
        }
        fail(std::string(error.what()) + (recovery_errors.empty() ? "; committed text changes restored" :
             "; recovery incomplete, inspect these files:" + recovery_errors) +
             (commit_warnings.empty() ? "" : "\n" + commit_warnings));
    }
    for (const auto& file : committed_files)
        remember_read_snapshot(context, native_path(file.get("path")->string()), file.get("sha256")->string());
    return Json::Object{{"text", "Applied " + std::to_string(pending.size()) + " file changes.\n" + committed_metadata +
                                 commit_warnings + out},
                        {"files", std::move(committed_files)}};
}

void write_workspace_metadata(const SearchContext& context, const fs::path& path, const std::string& bytes) {
#if defined(__linux__)
    if (context.read_only) throw std::runtime_error("writes are disabled: --read-only");
    std::lock_guard lock(write_mutex());
    auto parent = posix_fs::context_parent(context, path, true);
    posix_fs::Descriptor original(openat(parent.directory.value, parent.name.c_str(),
        O_RDONLY | O_CLOEXEC | O_NOFOLLOW | O_NONBLOCK));
    if (original.value < 0 && errno != ENOENT)
        throw std::runtime_error(std::string("opening metadata: ") + std::strerror(errno));
    std::optional<posix_fs::Metadata> expected;
    if (original.value >= 0) {
        const auto info = posix_fs::metadata(original.value);
        if (!info.regular()) throw std::runtime_error("metadata entry is not a regular file");
        if (info.size == bytes.size() && posix_fs::read_all(original.value, info.size) == bytes) return;
        if (!(info.mode & 0222)) throw std::runtime_error("metadata entry is read-only");
        expected = info;
    }
    posix_fs::StagedFile staged(parent.directory.value);
    posix_fs::write_all(staged.file(), bytes);
    if (original.value >= 0) posix_fs::copy_permissions(original.value, staged.file());
    const auto result = staged.commit(parent.name, expected ? &expected->identity : nullptr, expected ? &*expected : nullptr);
    if (!result.recovery.empty())
        index_log(true, "previous metadata file retained as " + result.recovery);
    if (!result.durability_error.empty())
        index_log(true, "metadata committed but directory flush failed: " + result.durability_error);
#else

    if (context.read_only) fail("writes are disabled: --read-only");
    const Target target = resolve(context, utf8(path.wstring()));
    if (target.parts.empty()) fail("metadata path names a configured root");
    std::lock_guard lock(write_mutex());
    Handle parent = open_parent(target, true);
    Handle original;
    const NTSTATUS status = nt_open(parent.h, target.name(), FILE_GENERIC_READ, FILE_SHARE_READ | FILE_SHARE_DELETE,
                                    disposition_open, option_non_directory | option_open_reparse_point, 0, original);
    DWORD attributes = 0;
    if (status >= 0) {
        refuse_link(original.h, target.display());
        const FileInfo basic = basic_info(original.h, target.display());
        std::string current;
        if (read_all(original.h, target.display(), static_cast<uint64_t>(bytes.size()), current) && current == bytes) return;
        if (file_attributes(basic) & read_only_attribute) fail(target.display() + " is read-only");
        attributes = file_attributes(basic) & kept_attributes;
    } else if (static_cast<uint32_t>(status) != 0xC0000034) fail(target.display() + ": " + status_text(status));
    (void)atomic_write(parent.h, target, bytes, static_cast<bool>(original), attributes, original ? &original : nullptr);
#endif
}

// The metadata folder `path` (and its missing parents), made through the same no-link handles.
void create_workspace_metadata_directory(const SearchContext& context, const fs::path& path) {
#if defined(__linux__)
    if (context.read_only) throw std::runtime_error("writes are disabled: --read-only");
    std::lock_guard lock(write_mutex());
    auto parent = posix_fs::context_parent(context, path, true);
    (void)posix_fs::child_directory(parent.directory.value, parent.name, true);
#else

    if (context.read_only) fail("writes are disabled: --read-only");
    const Target target = resolve(context, utf8(path.wstring()));
    if (target.parts.empty()) fail("metadata path names a configured root");
    std::lock_guard lock(write_mutex());
    Handle parent = open_parent(target, true);
    Handle directory;
    const NTSTATUS status = nt_open(parent.h, target.name(), directory_access, share_all, disposition_open_if,
                                    option_directory | option_open_reparse_point, 0, directory);
    if (status < 0) fail(target.display() + ": " + status_text(status));
    refuse_link(directory.h, target.display());
#endif
}

// SAFETY (#93): the folder `path` and its missing parents, made one component at a time from the configured root with
// no link or junction followed (as create_workspace_metadata_directory). Every component stays open without delete
// sharing while the returned pin lives, so none can be renamed, removed or replaced by a junction while a child
// process uses the path. shgrep's own state, so --read-only does not refuse it.
std::shared_ptr<void> pin_workspace_metadata_directory(const SearchContext& context, const fs::path& path,
    fs::path& stable_path) {
    const Target target = resolve(context, utf8(path_text(path)));
    if (target.parts.empty()) fail("metadata path names a configured root");
    std::lock_guard lock(write_mutex());
    auto pins = std::make_shared<std::vector<Handle>>();
    Handle root = open_root(target);
#if defined(__linux__)
    if (context.read_only) fail("writes are disabled: --read-only");
    for (size_t i = 0; i < target.parts.size(); ++i) {
        auto child = posix_fs::child_directory(pins->empty() ? root.h : pins->back().h,
            utf8(target.parts[i]), true);
        pins->emplace_back(child.release());
    }
    // The child follows our descriptor, not a pathname that can be swapped.
    stable_path = fs::path("/proc") / std::to_string(getpid()) / "fd" / std::to_string(pins->back().h);
#else
    constexpr ULONG share_no_delete = FILE_SHARE_READ | FILE_SHARE_WRITE;
    for (size_t i = 0; i < target.parts.size(); ++i) {
        Handle child;
        const NTSTATUS status = nt_open(pins->empty() ? root.h : pins->back().h, target.parts[i], directory_access,
                                        share_no_delete, disposition_open_if, option_directory | option_open_reparse_point,
                                        0, child);
        if (status < 0) fail(target.display(i + 1) + ": " + status_text(status));
        refuse_link(child.h, target.display(i + 1));
        pins->push_back(std::move(child));
    }
    stable_path = path;
#endif
    return pins;
}

// Opens the metadata file `path` emptied for writing, through the same no-link handles; inheritable, for a child
// process's output. Others may read it meanwhile.
MetadataLogHandle create_workspace_metadata_log(const SearchContext& context, const fs::path& path) {
    if (context.read_only) fail("writes are disabled: --read-only");
    const Target target = resolve(context, utf8(path_text(path)));
    if (target.parts.empty()) fail("metadata path names a configured root");
    std::lock_guard lock(write_mutex());
    Handle parent = open_parent(target, true);
    Handle file;
#if defined(__linux__)
    file = Handle(openat(parent.h, utf8(target.name()).c_str(),
        O_WRONLY | O_CREAT | O_NOFOLLOW | O_NONBLOCK | O_CLOEXEC, 0600));
    if (!file) fail(target.display() + ": " + std::strerror(errno));
    if (!posix_fs::metadata(file.h).regular())
        fail(target.display() + ": metadata log must be a regular file");
    if (ftruncate(file.h, 0) != 0)
        fail(target.display() + ": cannot empty metadata log: " + std::strerror(errno));
    return std::exchange(file.h, -1);
#else
    // Attribute access is required by refuse_link.
    const NTSTATUS status = nt_open(parent.h, target.name(), FILE_GENERIC_WRITE | FILE_READ_ATTRIBUTES, FILE_SHARE_READ,
                                    disposition_open_if,
                                    option_non_directory | option_open_reparse_point, FILE_ATTRIBUTE_NORMAL, file);
    if (status < 0) fail(target.display() + ": " + status_text(status));
    refuse_link(file.h, target.display());
    FILE_END_OF_FILE_INFO end{};
    if (!SetFileInformationByHandle(file.h, FileEndOfFileInfo, &end, sizeof(end)) ||
        !SetHandleInformation(file.h, HANDLE_FLAG_INHERIT, HANDLE_FLAG_INHERIT)) {
        const DWORD code = GetLastError();
        fail(target.display() + ": cannot prepare it for writing (" + win32_text(code) + ")");
    }
    return std::exchange(file.h, INVALID_HANDLE_VALUE);
#endif
}

Json save_output_artifact(const SearchContext& context, const std::function<bool(std::string&)>& next,
                          const std::function<void()>& check) {
    if (context.read_only) fail("output offloading is disabled in read-only mode");
    if (context.allowed_roots.empty()) fail("output offloading requires a configured root");
    check();
    std::lock_guard lock(write_mutex());
    static std::atomic<uint64_t> serial{0};
    const auto candidate = [&] {
#if defined(__linux__)
        return context.allowed_roots.front() / ".shgrep-output" /
            ("result-" + posix_fs::temporary_name() + "-" + std::to_string(++serial) + ".txt");
#else
        return context.allowed_roots.front() / L".shgrep-output" /
            (L"result-" + std::to_wstring(GetCurrentProcessId()) + L"-" + std::to_wstring(GetTickCount64()) +
             L"-" + std::to_wstring(++serial) + L".txt");
#endif
    };
    Target target = resolve(context, utf8(path_text(candidate())));
    Handle parent = open_parent(target, true);
    auto staged = stage_write(parent.h, target, {}, 0);
    uint64_t total = 0;
    size_t preview_characters = 0;
    std::string preview, piece;
    while (next(piece)) {
        check();
        for (size_t at = 0; at < piece.size();) {
            check();
            const uint32_t count = static_cast<uint32_t>(std::min<size_t>(piece.size() - at, size_t{1} << 20));
            uint32_t written = 0;
            if (!native_io::write(staged->file.h, piece.data() + at, count, written) || !written)
                fail("cannot save output: " + win32_text(native_io::last_error()));
            at += written;
            total += written;
        }
        for (const unsigned char c : piece) {
            if ((c & 0xC0) != 0x80) {
                if (preview_characters == 500) break;
                ++preview_characters;
            }
            preview += static_cast<char>(c);
        }
        piece.clear();
    }
    check();
    if (!native_io::flush(staged->file.h)) fail("cannot flush saved output: " + win32_text(native_io::last_error()));
#if defined(__linux__)
    const auto result = staged->native->commit(utf8(target.name()));
    // No old entry exists for an artifact; publication uses RENAME_NOREPLACE.
    if (!result.durability_error.empty())
        index_log(true, "output saved at " + target.display() + "; directory flush failed: " + result.durability_error);
#else
    for (int attempt = 0;; ++attempt) {
        check();
        const DWORD code = rename_handle(staged->file.h, parent.h, target.name(), false, nullptr);
        if (!code) break;
        if ((code != ERROR_ALREADY_EXISTS && code != ERROR_FILE_EXISTS) || attempt == 8)
            fail("cannot publish saved output: " + rename_error(code));
        target = resolve(context, utf8(path_text(candidate())));
    }
#endif
    staged->armed = false;
    return Json::Object{{"path", target.display()}, {"bytes", total}, {"preview", std::move(preview)}};
}

std::string source_text_digest(std::string_view text) { return sha256_hex(text); }

// SHA-256 of a whole file's bytes, read sequentially in 1 MiB blocks (for large files such as model weights).
std::string file_sha256(const fs::path& path) {
#if defined(__linux__)
    int descriptor;
    do { descriptor = open(path.c_str(), O_RDONLY | O_CLOEXEC | O_NONBLOCK); }
    while (descriptor < 0 && errno == EINTR);
    Handle file(descriptor);
    if (!file) fail(path.native() + ": cannot open it to fingerprint (" + std::strerror(errno) + ")");
    return hash_file_handle(file.h, path.native(), {});
#else

    Handle file(CreateFileW(long_path(path.wstring()).c_str(), GENERIC_READ, FILE_SHARE_READ, nullptr, OPEN_EXISTING,
                            FILE_FLAG_SEQUENTIAL_SCAN, nullptr));
    if (!file) fail(utf8(path.wstring()) + ": cannot open it to fingerprint (" + win32_text(GetLastError()) + ")");
    Sha256 hash;
    std::string buffer(size_t{1} << 20, '\0');
    for (;;) {
        DWORD got = 0;
        if (!ReadFile(file.h, buffer.data(), static_cast<DWORD>(buffer.size()), &got, nullptr))
            fail(utf8(path.wstring()) + ": read failed while fingerprinting (" + win32_text(GetLastError()) + ")");
        if (!got) break;
        hash.add(std::string_view(buffer.data(), got));
    }
    return hash.hex();
#endif
}

static std::wstring snapshot_key(const fs::path& path) {
    // Windows directories can be case-sensitive. Different spellings must never share a guard.
    return path_text(path.lexically_normal());
}

void remember_read_snapshot(const SearchContext& context, const fs::path& path, const std::string& sha256) {
    if (context.read_snapshots) context.read_snapshots->remember(snapshot_key(path), sha256);
}

void forget_read_snapshot(const SearchContext& context, const fs::path& path) {
    if (context.read_snapshots) context.read_snapshots->erase(snapshot_key(path));
}

void forget_read_snapshots_under(const SearchContext& context, const fs::path& path) {
    if (!context.read_snapshots) return;
    const std::wstring key = snapshot_key(path);
    context.read_snapshots->erase_under(key, key.ends_with(L"\\") ? key : key + L"\\");
}

void require_read_snapshot(const SearchContext& context, const fs::path& path,
                           const std::string& sha256, bool explicit_sha_guard) {
    if (explicit_sha_guard) return;  // The ordinary expected_sha256 check validates this guard under the write lock.
    if (!context.read_snapshots) fail("read history is unavailable; supply expected_sha256");
    const std::string remembered = context.read_snapshots->find(snapshot_key(path));
    if (remembered.empty()) {
        // Each named REPL session keeps its own reads; an agent that switched session ids needs to know which one.
        const std::string& owner = context.read_snapshots->owner;
        fail("no read of this file is recorded in " +
             (owner.empty() ? std::string("direct tools or the default REPL session") : "REPL session " + owner) +
             " (reads in other REPL sessions do not count, and old records expire); read it here, or supply "
             "expected_sha256, before editing; nothing was written");
    }
    if (remembered != sha256)
        fail("file changed since it was read in this session; read it again; nothing was written");
}

// The first max_bytes of a file, through the same guarded open as read_source_text; no decoding, no snapshot.
std::string read_source_head(const SearchContext& context, const std::string& path, size_t max_bytes) {
    const Target target = resolve(context, path);
    if (target.parts.empty()) fail("expected a file: " + path);
    Handle parent = open_parent(target, false);
    Handle file = open_file(parent.h, target, share_all);
#if defined(__linux__)
    if (max_bytes > UINT32_MAX) fail("source-head read exceeds 4 GiB");
    const auto before = posix_fs::metadata(file.h);
#endif
    std::string head(max_bytes, '\0');
    uint32_t read = 0;
    if (!native_io::read(file.h, head.data(), static_cast<uint32_t>(head.size()), read))
        fail(path + ": cannot read its first bytes");
    head.resize(read);
#if defined(__linux__)
    if (!before.same_snapshot(posix_fs::metadata(file.h))) fail(path + ": file changed while reading its first bytes");
#endif
    return head;
}

SourceText read_source_text(const SearchContext& context, const std::string& path, std::string* original_bytes) {
    const Target target = resolve(context, path);
    if (target.parts.empty()) fail("expected a file: " + path);
    Handle parent = open_parent(target, false);
    Handle file = open_file(parent.h, target, share_all);
    std::string raw;
    if (!read_all(file.h, path, max_text_bytes, raw)) fail(path + " is larger than 64 MiB");
    TextFile text = decode(raw);
    if (text.binary || text.invalid) fail(path + " is not valid Unicode source text");
    SourceText source{native_path(utf8(target.full(target.parts.size()))), native_path(utf8(target.root)),
                      std::move(text.text), sha256_hex(raw), format_mtime(file_modified(basic_info(file.h, path))),
                      target.first_root};
    if (original_bytes) *original_bytes = std::move(raw);
    return source;
}

std::filesystem::path executable_directory() {
#if defined(__linux__)
    std::string buffer(256, '\0');
    for (;;) {
        const ssize_t count = readlink("/proc/self/exe", buffer.data(), buffer.size());
        if (count < 0) return {};
        if (static_cast<size_t>(count) < buffer.size()) {
            buffer.resize(static_cast<size_t>(count));
            return fs::path(buffer).parent_path();
        }
        if (buffer.size() >= 1048576) return {};
        buffer.resize(buffer.size() * 2);
    }
#else

    std::wstring buffer(MAX_PATH, L'\0');
    for (;;) {
        const DWORD n = GetModuleFileNameW(nullptr, buffer.data(), static_cast<DWORD>(buffer.size()));
        if (n == 0) return {};
        if (n < buffer.size()) { buffer.resize(n); break; }
        if (buffer.size() >= 32768) return {};
        buffer.resize(buffer.size() * 2);
    }
    return std::filesystem::path(buffer).parent_path();
#endif
}

std::string language_extension(const std::filesystem::path& path) {
#if defined(__linux__)
    if (path.filename().native() == "CMakeLists.txt") return ".cmake";
    std::string ext = path.extension().native();
    std::transform(ext.begin(), ext.end(), ext.begin(),
        [](unsigned char c) { return static_cast<char>(std::tolower(c)); });
    return ext;
#else

    // CMake's project file has no .cmake extension, but its server and language are CMake's.
    if (_wcsicmp(path.filename().c_str(), L"CMakeLists.txt") == 0) return ".cmake";
    std::string ext;
    if (!try_utf8(path.extension().wstring(), ext)) return {};
    std::transform(ext.begin(), ext.end(), ext.begin(), [](unsigned char c) { return static_cast<char>(std::tolower(c)); });
    return ext;
#endif
}

std::vector<std::string> source_paths(const SearchContext& context, const std::string& root,
    const std::vector<std::string>& extensions, Clock::time_point deadline,
    const std::shared_ptr<std::atomic_bool>& cancelled,
    const std::function<bool(const std::string&, bool)>& filter) {
    global_ignore_revision();
#if defined(__linux__)
    namespace fs = std::filesystem;
    if (context.allowed_roots.empty()) throw std::runtime_error("no configured filesystem roots");
    const fs::path base = fs::absolute(context.allowed_roots.front()).lexically_normal();
    const fs::path supplied = root.empty() ? base : native_path(root);
    const fs::path requested = fs::absolute(supplied.is_absolute() ? supplied :
        base / supplied).lexically_normal();
    bool configured = false;
    for (const auto& allowed : context.allowed_roots)
        if (requested == fs::absolute(allowed).lexically_normal()) { configured = true; break; }
    if (!configured) throw std::runtime_error("LSP workspace must be a configured root");
    auto directory = posix_fs::open_directory(requested);
    std::vector<std::string> paths;
    const auto check = [&] {
        if (cancelled && cancelled->load()) throw std::runtime_error("LSP request cancelled");
        if (Clock::now() >= deadline) throw std::runtime_error("LSP synchronization timed out");
    };
    std::function<void(int, const std::string&, std::shared_ptr<const IgnoreScope>, size_t)> walk;
    walk = [&](int handle, const std::string& relative, std::shared_ptr<const IgnoreScope> scope, size_t depth) {
        check();
        if (depth > 256) throw std::runtime_error("source directory depth exceeds 256");
        const auto entries = posix_fs::entries(handle, check);
        bool gitignore = false, dotignore = false, git_dir = false;
        for (const auto& entry : entries) {
            if (entry.metadata.link()) continue;
            const auto attributes = static_cast<IgnoreAttributes>(entry.metadata.directory() ? 0x10 : 0);
            try { note_rule_file(unicode::wide(entry.name), attributes, gitignore, dotignore, git_dir); }
            catch (const std::runtime_error&) {}
        }
        if (gitignore || dotignore || git_dir) {
            auto next = std::make_shared<IgnoreScope>();
            next->parent = scope;
            read_ignore_rules({}, relative, gitignore, dotignore, next->rules, handle, git_dir);
            if (!next->rules.empty()) scope = std::move(next);
        }
        for (const auto& entry : entries) {
            check();
            if (entry.metadata.link() || entry.name.empty() || entry.name.front() == '.') continue;
            try { (void)unicode::decode(entry.name); }
            catch (const std::runtime_error&) { continue; }
            const bool folder = entry.metadata.directory();
            const std::string child = relative.empty() ? entry.name : relative + "/" + entry.name;
            if (ignored_path(scope.get(), child, folder) || (filter && !filter(child, folder))) continue;
            if (folder) {
                auto sub = posix_fs::child_directory(handle, entry.name);
                walk(sub.value, child, scope, depth + 1);
            } else if (entry.metadata.regular()) {
                const std::string ext = language_extension(fs::path(entry.name));
                if (!extensions.empty() && std::find(extensions.begin(), extensions.end(), ext) == extensions.end()) continue;
                if (extensions.empty() && paths.size() >= 1000000)
                    throw std::runtime_error("file enumeration exceeds one million paths; narrow the edit scope");
                paths.push_back((requested / fs::path(child)).native());
            }
        }
    };
    walk(directory.value, "", nullptr, 0);
    std::sort(paths.begin(), paths.end());
    return paths;
#else

    const Target target = resolve(context, root);
    if (!target.parts.empty()) fail("LSP workspace must be a configured root");
    Handle directory = open_root(target);
    std::vector<std::string> paths;
    std::function<void(HANDLE, const std::wstring&, const std::string&, std::shared_ptr<const IgnoreScope>, size_t)> walk;
    walk = [&](HANDLE handle, const std::wstring& absolute, const std::string& relative,
               std::shared_ptr<const IgnoreScope> scope, size_t depth) {
        if (cancelled && cancelled->load()) fail("LSP request cancelled");
        if (Clock::now() >= deadline) fail("LSP synchronization timed out");
        if (depth > 256) fail("source directory depth exceeds 256");
        std::vector<uint64_t> buffer((64 * 1024) / sizeof(uint64_t));
        std::vector<DirEntry> entries;
        if (!list_directory(handle, buffer, entries)) fail("cannot enumerate LSP workspace: " + root);
        bool gitignore = false, dotignore = false, git_dir = false;
        for (const auto& e : entries) note_rule_file(e.name, e.attributes, gitignore, dotignore, git_dir);
        if (gitignore || dotignore || git_dir) {
            auto next = std::make_shared<IgnoreScope>();
            next->parent = scope;
            read_ignore_rules(absolute, relative, gitignore, dotignore, next->rules, handle, git_dir);
            if (!next->rules.empty()) scope = std::move(next);
        }
        for (const auto& e : entries) {
            if (cancelled && cancelled->load()) fail("LSP request cancelled");
            if (Clock::now() >= deadline) fail("LSP synchronization timed out");
            if (e.attributes & (FILE_ATTRIBUTE_REPARSE_POINT | FILE_ATTRIBUTE_HIDDEN)) continue;
            std::string name;
            if (!try_utf8(e.name, name) || name.empty() || name.front() == '.') continue;
            const bool folder = (e.attributes & FILE_ATTRIBUTE_DIRECTORY) != 0;
            const std::string child = relative.empty() ? name : relative + "/" + name;
            if (ignored_path(scope.get(), child, folder) || (filter && !filter(child, folder))) continue;
            if (folder) {
                bool denied = false;
                Handle sub(open_relative(handle, e.name, true, denied));
                if (!sub) fail("cannot enumerate LSP directory: " + child);
                walk(sub.h, join_path(absolute, e.name), child, scope, depth + 1);
            } else {
                const std::string ext = language_extension(std::filesystem::path(e.name));
                if (extensions.empty() || std::find(extensions.begin(), extensions.end(), ext) != extensions.end()) {
                    std::string path;
                    if (!try_utf8(join_path(absolute, e.name), path)) fail("invalid source path");
                    if (extensions.empty() && paths.size() >= 1000000) fail("file enumeration exceeds one million paths; narrow the edit scope");
                    paths.push_back(std::move(path));
                }
            }
        }
    };
    walk(directory.h, target.root, "", nullptr, 0);
    std::sort(paths.begin(), paths.end());
    return paths;
#endif
}

bool is_file_tool(const std::string& name) {
    return name == "read_file" || name == "list_dir" || name == "file_info" || is_write_tool(name);
}

bool is_write_tool(const std::string& name) {
    return name == "edit_file" || name == "write_file" || name == "delete_file" || name == "move_file" || name == "create_directory";
}

// Report the same live decision that unrestricted text edits use, without making an edit.
Json file_lsp_availability(const Json& arguments, const SearchContext& context, const CancelFlag& cancelled) {
    if (arguments.get("paths")) fail("availability requires a single path");
    const std::string path = string_arg(arguments, "path");
    bool directory = false;
    const SourceText source = source_descriptor(context, path, &directory);
    if (directory) fail("availability requires a file, not a directory");
    Json::Object result{{"path", path}, {"fallback_eligible", false},
                        {"requires_text_fallback", lsp_required(source.path, source.root)}};
    if (!lsp_required(source.path, source.root)) {
        result["state"] = "not_applicable";
        result["reason"] = "This file does not require LSP for text edits.";
        return result;
    }
    try {
        const std::string reason = lsp_fallback_reason(source, arguments, context, cancelled);
        if (reason.empty()) {
            result["state"] = "available";
            result["reason"] = "The current file overview probe succeeded.";
        } else {
            result["state"] = "unavailable";
            result["reason"] = reason;
            result["fallback_eligible"] = true;
        }
    } catch (const IndexWarmingFailure& error) {
        if ((cancelled && cancelled->load()) || Clock::now() >= request_deadline(Clock::time_point::max())) throw;
        result["state"] = "warming";
        result["reason"] = error.what();
        result["details"] = error.details;
    }
    return result;
}


// Identity of an error diagnostic across edits: line numbers shift, so only source, code and message count.
static std::string diagnostic_identity(const Json& item) {
    std::string key;
    for (const char* field : {"source", "code", "message"}) {
        if (const Json* value = item.get(field))
            key += std::holds_alternative<std::string>(value->value) ? value->string() : value->dump();
        key += '\x1f';
    }
    return key;
}
static void add_rollback_warning(Json& result, const std::string& message) {
    auto& object = std::get<Json::Object>(result.value);
    object.at("text") = object.at("text").string() + message;
    if (auto it = object.find("warning"); it != object.end()) it->second = it->second.string() + message;
    else object.emplace("warning", message);
}
static std::map<std::string, size_t> error_identities(const Json& report) {
    std::map<std::string, size_t> keys;
    if (const Json* items = report.get("items"))
        for (const auto& item : items->array()) {
            const Json* severity = item.get("severity");
            if (severity && std::holds_alternative<int64_t>(severity->value) && severity->integer() != 1) continue;
            ++keys[diagnostic_identity(item)];
        }
    return keys;
}

namespace {
// Keep benchmark timings out of the MCP response and the model prompt.
struct EditTiming {
    const char* path;
    Clock::time_point started = path && *path ? Clock::now() : Clock::time_point{};
    Clock::duration diagnostics{};
    bool requested_diagnostics = false;

    ~EditTiming() {
        if (!path || !*path) return;
        const auto elapsed = std::chrono::duration_cast<std::chrono::microseconds>(Clock::now() - started);
        const auto diagnostic_time = std::chrono::duration_cast<std::chrono::microseconds>(diagnostics);
        static std::mutex mutex;
        const std::lock_guard lock(mutex);
        if (auto* output = std::fopen(path, "a")) {
            std::fprintf(output, "{\"edit_us\":%lld,\"diagnostics_us\":%lld,\"requested_diagnostics\":%s}\n",
                static_cast<long long>(elapsed.count()), static_cast<long long>(diagnostic_time.count()),
                requested_diagnostics ? "true" : "false");
            std::fclose(output);
        }
    }
};
}

// edit_file's new-file form: a file's only edit has an empty old_text, and the file is missing or empty. new_text then
// becomes the whole file, the way apply_patch adds one (serious-3 edit-005 spent seven calls finding another way to
// create a header). Returns the write_file arguments, or nothing for an ordinary edit. A missing file is created with
// its folders; an empty one is replaced only while it is still empty (its hash guards the write).
static std::optional<Json> new_file_write(const Json& entry, const SearchContext& context) {
    const Json* edits = entry.get("edits");
    const auto* list = edits ? std::get_if<Json::Array>(&edits->value) : nullptr;
    if (!list || list->size() != 1 || !std::holds_alternative<Json::Object>(list->front().value)) return std::nullopt;
    const Json* old_text = list->front().get("old_text");
    const Json* new_text = list->front().get("new_text");
    const Json* path = entry.get("path");
    if (!old_text || !std::holds_alternative<std::string>(old_text->value) || !old_text->string().empty() ||
        !new_text || !std::holds_alternative<std::string>(new_text->value) ||
        !path || !std::holds_alternative<std::string>(path->value))
        return std::nullopt;
    bool exists = false, directory = false;
    const SourceText target = source_descriptor(context, path->string(), &directory, true, &exists);
    if (directory) return std::nullopt;
    Json::Object write{{"path", path->string()}, {"content", new_text->string()}};
    if (exists) {
        std::error_code size_error;
        if (fs::file_size(target.path, size_error) != 0 || size_error) return std::nullopt;
        write.emplace("overwrite", true);
        write.emplace("expected_sha256", sha256_hex(""));
    }
    return Json(std::move(write));
}

// The header named by a "file not found" include error in a diagnostics list (clangd code pp_file_not_found, message
// "'Volk/volk.h' file not found" or "In included file: '...' file not found"), or empty when there is none.
static std::string missing_include(const Json::Array& items) {
    static constexpr std::string_view marker = "' file not found";
    for (const auto& item : items) {
        const Json* message = item.get("message");
        if (!message || !std::holds_alternative<std::string>(message->value)) continue;
        const std::string& text = message->string();
        const size_t end = text.find(marker);
        if (end != std::string::npos && end > 0) {
            const size_t start = text.rfind('\'', end - 1);
            if (start != std::string::npos) return text.substr(start + 1, end - start - 1);
        }
        const Json* code = item.get("code");
        if (code && std::holds_alternative<std::string>(code->value) && code->string() == "pp_file_not_found")
            return text.substr(0, std::min<size_t>(text.size(), 120));
    }
    return {};
}

// A dry run's line for one new_file_write.
static std::string new_file_preview(const std::string& path, const Json& write) {
    const std::string& content = write.get("content")->string();
    size_t lines = static_cast<size_t>(std::count(content.begin(), content.end(), '\n'));
    if (!content.empty() && content.back() != '\n') ++lines;
    return "Would write " + path + " as a new file (" + std::to_string(lines) + " lines)\n";
}

Json run_file_tool(const std::string& name, const Json& arguments, const SearchContext& context,
                   const std::shared_ptr<std::atomic_bool>& cancelled) {
    if (!std::holds_alternative<Json::Object>(arguments.value)) fail("arguments must be an object");
    if (context.read_only && is_write_tool(name)) fail(name + " is disabled: this server runs with --read-only");
    reject_unknown(name, arguments);
    const bool edit = name == "edit_file" || name == "write_file";
    LatencyTrace latency(edit ? std::string_view(name) : std::string_view{});
    EditTiming timing{context.code_work_only && edit ? std::getenv("SHGREP_EDIT_TIMING_FILE") : nullptr};
    const char* opt_in = context.code_work_only && edit ? std::getenv("SHGREP_EDIT_DIAGNOSTICS_OPT_IN") : nullptr;
    const bool want_diagnostics = edit && bool_arg(arguments, "diagnostics",
        !(opt_in && std::string_view(opt_in) == "1"));
    timing.requested_diagnostics = want_diagnostics;
    const bool dry_run = is_write_tool(name) && bool_arg(arguments, "dry_run", false);
    if (name == "edit_file") (void)max_output_arg(arguments);
    if (cancelled && cancelled->load()) fail("request cancelled");
    const std::string operation = arguments.get("operation") ? string_arg(arguments, "operation") : "auto";
    if (name == "read_file") return read_file(arguments, context, cancelled);
    if (name == "list_dir") {
        if (operation == "auto" || operation == "filesystem") {
            if (arguments.get("format")) fail("format is only for operation=overview");
            return list_dir(arguments, context, cancelled);
        }
        if (operation != "overview") fail("list_dir operation must be filesystem or overview");
        for (const char* key : {"hidden", "no_ignore", "max_results", "max_output_bytes"})
            if (arguments.get(key)) fail(std::string(key) + " is only for filesystem listing");
        Json::Object query = arguments.object();
        if (!query.contains("path")) query.emplace("path", ".");
        const bool json_format = outline_format(arguments) == "json";
        query.erase("format");
        try {
            const Json result = lsp_query("overview", query, context, cancelled);
            if (json_format) return Json::Object{{"structured_result", result}};
            return Json::Object{{"text", compact_outline(result)}};
        }
        catch (const LspFailure&) { throw; }
    }
    if (name == "file_info") {
        if (arguments.get("check") && string_arg(arguments, "check") != "lsp" && arguments.get("paths"))
            fail("external checks require one path; paths is not supported");
        if (operation != "diagnostics")
            for (const char* key : {"start_line", "end_line", "group_by_symbol", "check"})
                if (arguments.get(key)) fail(std::string(key) + " requires operation=diagnostics");
        if (arguments.get("detail") && operation != "lsp" && operation != "restart")
            fail("detail is only for LSP status or restart");
        if (operation == "availability") {
            if (arguments.get("name_path") || arguments.get("severity") || arguments.get("max_output_bytes"))
                fail("availability accepts only path and timeout_ms");
            return Json::Object{{"structured_result", file_lsp_availability(arguments, context, cancelled)}};
        }
        if (operation == "auto" || operation == "metadata") {
            if (arguments.get("name_path") || arguments.get("severity")) fail("name_path/severity require diagnostics");
            return file_info(arguments, context);
        }
        if (operation != "lsp" && operation != "diagnostics" && operation != "restart")
            fail("file_info operation must be metadata, lsp, diagnostics, or restart");
        if (arguments.get("max_output_bytes")) fail("LSP information has no output byte cap");
        if (operation != "diagnostics" && (arguments.get("name_path") || arguments.get("severity")))
            fail("name_path/severity require diagnostics");
        const std::string method = operation == "lsp" ? "status" : operation;
        if (!arguments.get("paths")) {
            Json status = lsp_query(method, arguments, context, cancelled);
            return Json::Object{{"text", status.dump() + "\n"}};
        }
        std::string out, warning;
        const auto add_warning = [&](const std::string& message) { out += message; warning += message; };
        for (const auto& path : path_args(arguments)) {
            Json::Object query = arguments.object(); query.erase("paths"); query["path"] = path;
            try { out += lsp_query(method, query, context, cancelled).dump() + "\n"; }
            catch (const IndexWarmingFailure& e) {
                Json details = e.details;
                if (std::holds_alternative<Json::Object>(details.value)) std::get<Json::Object>(details.value)["path"] = path;
                throw IndexWarmingFailure(path + ": " + e.what(), std::move(details));
            }
            catch (const SymbolLookupFailure& e) {
                Json details = e.details;
                if (std::holds_alternative<Json::Object>(details.value)) std::get<Json::Object>(details.value)["path"] = path;
                throw SymbolLookupFailure(path + ": " + e.what(), std::move(details));
            }
            catch (const LspFailure& e) { add_warning(lsp_failure_banner(path + ": " + e.what(), "No fallback exists for this request")); }
            catch (const std::exception& e) { add_warning("[error " + path + ": " + e.what() + "]\n"); }
        }
        return Json::Object{{"text", std::move(out)}, {"warning", std::move(warning)}};
    }
    // on_new_errors=rollback: compare error diagnostics before and after a single-file write, and restore the previous
    // contents when the write adds errors. Line numbers shift, so errors match by source, code and message.
    const std::string on_new_errors = arguments.get("on_new_errors") ? string_arg(arguments, "on_new_errors") : "warn";
    const Json* file_batch = name == "edit_file" ? arguments.get("files") : nullptr;
    if (on_new_errors != "warn" && on_new_errors != "rollback") fail("on_new_errors must be warn or rollback");
    const bool rollback = on_new_errors == "rollback" && !dry_run;
    if (on_new_errors == "rollback") {
        if (!want_diagnostics) fail("on_new_errors=rollback requires diagnostics=true");
        if (file_batch || operation == "rename" || operation == "replace_in_files")
            fail("on_new_errors=rollback supports single-file edits; rename and replace_in_files only report diagnostics");
    }
    struct ErrorBaseline {
        bool applies = false, ready = false, existed = false;
        SourceText before;
        std::string original_bytes;
        std::map<std::string, size_t> errors;
        std::string problem;
    } baseline;
    if (rollback) {
        const std::string path = string_arg(arguments, "path");
        const SourceText descriptor = source_descriptor(context, path, nullptr, true, &baseline.existed);
        baseline.applies = lsp_required(descriptor.path, descriptor.root);
        if (baseline.applies) {
            const auto diagnostics_started = Clock::now();
            try {
                if (baseline.existed) {
                    baseline.before = read_source_text(context, path, &baseline.original_bytes);
                    // Rollback compares before and after, so both reads may wait for a slow server (Roslyn on a real
                    // solution needs more than the 3 seconds ordinary post-edit diagnostics allow).
                    const Json report = lsp_query("diagnostics", Json::Object{{"path", path}, {"severity", 1},
                        {"timeout_ms", int64_t{60000}}}, context, cancelled);
                    if (bool_arg(report, "partial", false)) fail("the pre-write diagnostic report is partial");
                    if (!report.get("sha256") || report.get("sha256")->string() != baseline.before.sha256)
                        fail("the file changed during pre-write diagnostics");
                    baseline.errors = error_identities(report);
                }
                baseline.ready = true;
            } catch (const std::exception& e) { baseline.problem = e.what(); }
            timing.diagnostics += Clock::now() - diagnostics_started;
        }
    }
    std::optional<std::map<std::string, size_t>> errors_after;
    std::vector<std::string> error_lines_after;
    Json result;
    latency.mark("setup and pre-write diagnostics");
    if (file_batch) {
        if (!context.direct_file_tools) fail("files is available through the direct edit_file tool");
        for (const auto& [key, value] : arguments.object()) {
            (void)value;
            if (key != "files" && key != "operation" && key != "dry_run" && key != "timeout_ms" &&
                key != "diagnostics" && key != "on_new_errors")
                fail("edit_file files cannot be combined with " + key);
        }
        if (operation != "auto" && operation != "text") fail("edit_file files requires text edits");
        const auto& files = file_batch->array();
        if (files.empty() || files.size() > 8) fail("edit_file files requires 1-8 files");
        std::vector<SourceChange> changes;
        std::vector<size_t> change_files;  // files[] index of each change; new files are not in changes
        std::vector<std::pair<std::string, Json>> creates;  // path and write_file arguments (new_file_write)
        changes.reserve(files.size());
        std::string batch_errors;
        size_t conflict_excerpts = 0;
        for (size_t file_index = 0; file_index < files.size(); ++file_index) {
            check_cancelled(cancelled);
            const auto& file = files[file_index];
            std::string path = "file " + std::to_string(file_index + 1);
            try {
                path = string_arg(file, "path");
                if (auto write = new_file_write(file, context)) {
                    creates.emplace_back(path, std::move(*write));
                    continue;
                }
                SourceText source = read_source_text(context, path);
                const auto edits = parse_edits(file);
                std::string after = source.text;
                uint64_t replacements = 0;
                bool rejected = false;
                for (size_t i = 0; i < edits.size(); ++i) {
                    try {
                        apply_edit(after, edits[i], Eol::none, i, edits.size(), replacements, cancelled,
                                   conflict_excerpts < 6, dry_run);
                    } catch (const std::exception& e) {
                        check_cancelled(cancelled);
                        batch_errors += "\n" + path + ": " + e.what() + "\n";
                        ++conflict_excerpts;
                        rejected = true;
                    }
                }
                if (!rejected) {
                    changes.push_back({std::move(source), std::move(after), true});
                    change_files.push_back(file_index);
                }
            } catch (const std::exception& e) {
                check_cancelled(cancelled);
                batch_errors += "\n" + path + ": " + e.what() + "\n";
            }
        }
        if (!batch_errors.empty())
            fail("Edit batch rejected. Nothing was written. Later edits were checked after earlier successful matches."
                 + batch_errors);
        std::string notice;
        for (size_t i = 0; i < changes.size(); ++i) {
            check_cancelled(cancelled);
            const auto& source = changes[i].before;
            const Json& file = files[change_files[i]];
            notice += search_lsp_policy_upgrade() && lsp_required(source.path, source.root)
                ? code_text_edit_policy(source, file, context, cancelled)
                : require_text_access(source, file, context, cancelled);
        }
        latency.mark("prepare batch and check symbols");
        result = changes.empty()
            ? Json(Json::Object{{"text", dry_run ? std::string("Dry run, nothing written.\n") : std::string()},
                                {"files", Json::Array{}}})
            : apply_source_changes(changes, arguments, context, cancelled);
        // New files are written after the edits commit: every edit was matched above, and each new file was checked
        // missing or empty, so a failure here is a race; the reply then says what was already written.
        std::string created_text;
        std::string written = changes.empty() ? std::string() : std::to_string(changes.size()) + " edited file(s)";
        for (auto& [create_path, write] : creates) {
            check_cancelled(cancelled);
            if (dry_run) { created_text += new_file_preview(create_path, write); continue; }
            try { created_text += write_file(write, context, cancelled).get("text")->string(); }
            catch (const std::exception& e) {
                fail(create_path + ": creating the file failed: " + e.what() +
                     (written.empty() ? std::string("; nothing was written") : "; already written: " + written));
            }
            std::get<Json::Array>(std::get<Json::Object>(result.value).at("files").value)
                .emplace_back(Json::Object{{"path", create_path}});
            written += (written.empty() ? "" : ", ") + create_path;
        }
        auto& text = std::get<Json::Object>(result.value).at("text");
        text = notice + text.string() + created_text;
    } else if (name == "edit_file") {
        const bool content = operation == "replace_content" || operation == "replace_in_files" ||
            operation == "insert_at_line" || operation == "replace_lines" || operation == "delete_lines";
        const bool scoped = operation == "replace_in_symbol" || operation == "insert_in_symbol" ||
            operation == "replace_outside_symbols" || operation == "insert_outside_symbols";
        if (arguments.get("indent") && operation != "insert_in_symbol") fail("indent requires operation=insert_in_symbol");
        if (!content && !scoped && operation != "auto" && operation != "symbol" && operation != "text" && operation != "insert_before" &&
            operation != "insert_after" && operation != "rename" && operation != "safe_delete") fail("unknown edit_file operation");
        if (!content && !scoped)
            for (const char* key : {"needle", "repl", "mode", "allow_multiple_occurrences", "paths_include_glob",
                                    "paths_exclude_glob", "occurrence_ids", "expected_count", "start_line", "end_line"})
                if (arguments.get(key)) fail(std::string(key) + " requires a content or line edit operation");
        const bool semantic = !content && operation != "text" && (operation != "auto" || arguments.get("name_path"));
        // A code file's lines between symbols (blank lines, stray comments) are deleted by line number through its
        // language server, which refuses a range that touches a symbol. Other line edits of code stay refused.
        const auto code_line_delete = [&] {
            if (operation != "delete_lines" || bool_arg(arguments, "allow_text_fallback", false)) return false;
            const SourceText descriptor = source_descriptor(context, string_arg(arguments, "path"));
            return lsp_required(descriptor.path, descriptor.root);
        };
        if (content && code_line_delete()) result = lsp_edit(arguments, context, cancelled);
        else if (content) result = content_edit(arguments, context, cancelled);
        else if (semantic) {
            if (arguments.get("edits")) fail("semantic edits do not accept text edits");
            if (operation != "rename" && arguments.get("new_name")) fail("new_name requires operation=rename");
            if (operation != "rename" && arguments.get("rename_text_occurrences"))
                fail("rename_text_occurrences requires operation=rename");
            if ((operation == "rename" || operation == "safe_delete") && arguments.get("new_text")) fail("rename/safe_delete do not accept new_text");
            result = lsp_edit(arguments, context, cancelled);
        } else {
            for (const char* key : {"name_path", "new_text", "new_name", "line", "column", "rename_text_occurrences"})
                if (arguments.get(key)) fail(std::string(key) + " is only for semantic edits");
            const std::string path = string_arg(arguments, "path");
            if (auto write = new_file_write(arguments, context)) {
                // A new (or empty) file has no symbols to check: new_text is written as the whole file.
                result = dry_run
                    ? Json(Json::Object{{"text", "Dry run, nothing written.\n" + new_file_preview(path, *write)}})
                    : write_file(*write, context, cancelled);
            } else {
                // Research 11: under the upgrade policy a unique old_text edit of a code file is checked against the
                // file's symbols (code_text_edit_policy) instead of refused outright.
                const SourceText edited = source_descriptor(context, path);
                std::optional<SourceText> checked_source;
                if (search_lsp_policy_upgrade() && lsp_required(edited.path, edited.root))
                    checked_source = read_source_text(context, path);
                const std::string notice = checked_source
                    ? code_text_edit_policy(*checked_source, arguments, context, cancelled)
                    : require_text_access(edited, arguments, context, cancelled);
                latency.mark("check symbols and text policy");
                result = edit_file(arguments, context, cancelled, checked_source ? &*checked_source : nullptr);
                auto& text = std::get<Json::Object>(result.value).at("text");
                text = notice + text.string();
                std::get<Json::Object>(result.value)["access_note"] = notice;
            }
        }
    } else if (name == "write_file") result = write_file(arguments, context, cancelled);
    else if (name == "delete_file") result = delete_file(arguments, context, cancelled);
    else if (name == "move_file") {
        try { result = lsp_move(arguments, context, cancelled); }
        catch (const LspFailure& e) {
            // Import planning failed before anything was written; auto moves still happen, without import edits.
            if (operation != "auto") throw;
            Json::Object plain = arguments.object();
            plain["operation"] = "filesystem";
            result = lsp_move(Json(std::move(plain)), context, cancelled);
            auto& text = std::get<Json::Object>(result.value).at("text");
            const std::string warning = lsp_failure_banner(e.what(), "Fallback: the move was done without import updates; check references by hand");
            text = warning + text.string();
            std::get<Json::Object>(result.value)["warning"] = warning;
        }
    }
    else if (name == "create_directory") result = create_directory(arguments, context, cancelled);
    else fail("unknown tool");
    if (name == "edit_file" && arguments.get("max_output_bytes") &&
        (operation == "replace_content" || operation == "replace_in_files" || operation == "insert_at_line" ||
         operation == "replace_lines" || operation == "delete_lines")) {
        Budget budget(max_output_arg(arguments));
        auto& text = std::get<Json::Object>(result.value).at("text");
        text = fit(text.string(), budget, dry_run ? "[preview cut at max_output_bytes; nothing written]\n"
                                                : "[diff cut at max_output_bytes; edits applied in full]\n");
    }
    latency.mark("plan edit, apply and render diff");
    if (!dry_run) {
        if (file_batch) {
            for (const auto& file : result.get("files")->array())
                lsp_after_mutation(result, name, Json::Object{{"path", file.get("path")->string()},
                    {"operation", "batch_text"}}, context, cancelled);
        } else if (!result.get("changed") || result.get("changed")->boolean()) {
            lsp_after_mutation(result, name, arguments, context, cancelled);
        }
        latency.mark("post-write LSP sync");
        if (want_diagnostics) {
            const auto diagnostics_started = Clock::now();
            const auto add_warning = [&](const std::string& message) {
                auto& object = std::get<Json::Object>(result.value);
                object.at("text") = object.at("text").string() + message;
                if (auto it = object.find("warning"); it != object.end()) it->second = it->second.string() + message;
                else object.emplace("warning", message);
            };
            std::vector<std::string> diagnostic_paths;
            const Json* files = result.get("files");
            if (files && std::holds_alternative<Json::Array>(files->value)) {
                for (const auto& file : files->array())
                    if (const Json* path = file.get("path")) diagnostic_paths.push_back(path->string());
            } else if (!result.get("changed") || result.get("changed")->boolean()) {
                diagnostic_paths.push_back(string_arg(arguments, "path"));
            }
            const auto deadline = request_deadline(Clock::now() + std::chrono::seconds(rollback ? 60 : 3));
            Json::Array reports;
            const bool compact_diagnostics = context.direct_file_tools && name == "edit_file";
            size_t remaining_examples = 5;
            for (const auto& path : diagnostic_paths) {
                try {
                    const SourceText checked = source_descriptor(context, path);
                    if (!lsp_required(checked.path, checked.root)) continue;
                    const auto remaining = std::chrono::duration_cast<std::chrono::milliseconds>(deadline - Clock::now()).count();
                    if (remaining < 1) fail("diagnostics time budget exhausted");
                    Json::Object query{{"path", path}, {"severity", 1}, {"timeout_ms", static_cast<int64_t>(remaining)}};
                    Json report = lsp_query("diagnostics", query, context, cancelled);
                    if (rollback && !errors_after && !bool_arg(report, "partial", false)) {
                        errors_after = error_identities(report);
                        for (const auto& item : report.get("items")->array()) {
                            const Json* range = item.get("range");
                            const Json* start = range ? range->get("start_line") : nullptr;
                            const Json* message = item.get("message");
                            error_lines_after.push_back(
                                (start && std::holds_alternative<int64_t>(start->value) ? "L" + std::to_string(start->integer()) + ": " : std::string()) +
                                (message && std::holds_alternative<std::string>(message->value) ? message->string() : std::string("error")));
                        }
                    }
                    auto& report_object = std::get<Json::Object>(report.value);
                    auto& items = std::get<Json::Array>(report_object.at("items").value);
                    // A header the server cannot find turns the rest of the file into errors (unknown types and the
                    // like) whatever the edit did: serious-3 printed the same 20 'Volk/volk.h' errors after every
                    // edit, each flagged as a warning. The reply then names the header once and lists none of them;
                    // the structured report keeps every item.
                    const std::string missing_header = missing_include(items);
                    const size_t total_errors = items.size();
                    if (items.size() > 20) {
                        report_object["omitted_errors"] = static_cast<uint64_t>(items.size() - 20);
                        items.resize(20);
                    }
                    auto& text = std::get<Json::Object>(result.value).at("text");
                    if (!missing_header.empty()) {
                        report_object["missing_include"] = missing_header;
                        text = text.string() + "[post-edit diagnostics " + path + ": not usable, the language server "
                               "cannot find the header '" + missing_header + "'; its " + std::to_string(total_errors) +
                               " error" + (total_errors == 1 ? "" : "s") + " are not listed]\n";
                        reports.push_back(std::move(report));
                        continue;
                    }
                    if (!items.empty())
                        add_warning("[warning: write applied; error diagnostics reported for " + path + "]\n");
                    // Text keeps only what an agent acts on: the error count and the error items. Project-loading
                    // and coverage details stay in the structured diagnostics field.
                    std::string line = "[post-edit diagnostics " + path + ": " + std::to_string(items.size()) + " error" +
                                       (items.size() == 1 ? "" : "s");
                    if (const Json* omitted = report_object.contains("omitted_errors") ? &report_object.at("omitted_errors") : nullptr)
                        line += " (+" + std::to_string(omitted->integer()) + " more)";
                    if (const Json* partial = report.get("partial"); partial && partial->boolean()) line += ", partial";
                    line += "]";
                    if (compact_diagnostics) {
                        const size_t examples = std::min(items.size(), remaining_examples);
                        for (size_t i = 0; i < examples; ++i) {
                            const Json* message = items[i].get("message");
                            if (!message || !std::holds_alternative<std::string>(message->value)) continue;
                            const Json* range = items[i].get("range");
                            const Json* start = range ? range->get("start_line") : nullptr;
                            const std::string& detail = message->string();
                            size_t length = std::min({size_t{240}, detail.size(), detail.find_first_of("\r\n")});
                            if (length < detail.size())
                                while (length && (static_cast<unsigned char>(detail[length]) & 0xc0) == 0x80) --length;
                            line += "\n  ";
                            if (start && std::holds_alternative<int64_t>(start->value))
                                line += "L" + std::to_string(start->integer()) + " ";
                            line += detail.substr(0, length);
                            if (length < detail.size()) line += "…";
                        }
                        remaining_examples -= examples;
                    } else if (!items.empty()) line += " " + Json(items).dump();
                    text = text.string() + line + "\n";
                    reports.push_back(std::move(report));
                } catch (const IndexWarmingFailure& e) {
                    add_warning("[warning: write applied; diagnostics unavailable for " + path + ": " + e.what() + "]\n");
                    auto& object = std::get<Json::Object>(result.value);
                    object["warning_code"] = "index_warming";
                    object["warning_details"] = e.details;
                } catch (const std::exception& e) {
                    add_warning("[warning: write applied; diagnostics unavailable for " + path + ": " + e.what() + "]\n");
                }
            }
            timing.diagnostics += Clock::now() - diagnostics_started;
            if (!reports.empty()) std::get<Json::Object>(result.value)["diagnostics"] = std::move(reports);
        }
        const bool changed = !result.get("changed") || result.get("changed")->boolean();
        if (rollback && baseline.applies && changed) {
            if (!baseline.ready) {
                add_rollback_warning(result, "[warning: on_new_errors=rollback could not read diagnostics before the write: " +
                                     baseline.problem + "; the write was kept]\n");
            } else if (!errors_after) {
                add_rollback_warning(result, "[warning: on_new_errors=rollback could not read diagnostics after the write; the write was kept]\n");
            } else {
                size_t added = 0;
                for (const auto& [identity, count] : *errors_after) {
                    const auto before = baseline.errors.find(identity);
                    const size_t old_count = before == baseline.errors.end() ? 0 : before->second;
                    if (count > old_count) added += count - old_count;
                }
                if (added) {
                    const std::string path = string_arg(arguments, "path");
                    std::string restore_problem;
                    try {
                        if (baseline.existed) {
                            SourceText now = read_source_text(context, path);
                            Json restored = apply_source_changes(
                                {SourceChange{std::move(now), baseline.before.text, false, &baseline.original_bytes}},
                                Json::Object{{"path", path}, {"timeout_ms", int64_t{30000}}}, context, cancelled);
                            lsp_after_mutation(restored, "edit_file", Json::Object{{"path", path}}, context, cancelled);
                        } else {
                            Json removed = delete_file(Json::Object{{"path", path}}, context, cancelled);
                            lsp_after_mutation(removed, "delete_file", Json::Object{{"path", path}}, context, cancelled);
                        }
                    } catch (const std::exception& e) { restore_problem = e.what(); }
                    std::string listed;
                    for (size_t i = 0; i < std::min<size_t>(5, error_lines_after.size()); ++i) listed += "\n  " + error_lines_after[i];
                    if (error_lines_after.size() > 5) listed += "\n  ...";
                    fail("write rejected: it added " + std::to_string(added) + " new error diagnostic" + (added == 1 ? "" : "s") +
                         " to " + path + (restore_problem.empty()
                             ? (baseline.existed ? "; the previous contents were restored" : "; the new file was removed")
                             : "; restoring failed (" + restore_problem + "), so the write remains applied") +
                         ". Current errors:" + listed);
                }
            }
        }
    }
    return result;
}

// CONTRACT: these descriptions are the model's only documentation of the tools; every statement must match the
// implementation. Update them with any behavior change.
Json file_tool_definitions(bool read_only) {
    return contracts::tool_definitions(1, read_only);
}
}
