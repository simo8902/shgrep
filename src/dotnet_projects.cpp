#include "dotnet_projects.hpp"
#include "lsp_watch.hpp"

#include <windows.h>
#include <algorithm>
#include <atomic>
#include <cstring>
#include <cwctype>
#include <map>
#include <memory>
#include <optional>
#include <set>
#include <stdexcept>
#include <vector>

namespace shgrep {
namespace {
namespace fs = std::filesystem;
using Clock = DotnetProjects::Clock;
std::wstring path_key(const fs::path& path) {
    std::wstring value = path.lexically_normal().wstring();
    if (value.starts_with(L"\\\\?\\UNC\\")) value = L"\\\\" + value.substr(8);
    else if (value.starts_with(L"\\\\?\\")) value.erase(0, 4);
    std::replace(value.begin(), value.end(), L'/', L'\\');
    return value;
}
std::string utf8_path(const fs::path& path) {
    const auto bytes = fs::path(path_key(path)).generic_u8string();
    return std::string(bytes.begin(), bytes.end());
}
fs::path native_path(const std::string& text) {
    return fs::path(std::u8string(text.begin(), text.end()));
}
struct Less {
    bool operator()(const fs::path& a, const fs::path& b) const {
        const auto x = path_key(a), y = path_key(b);
        return CompareStringOrdinal(x.data(), static_cast<int>(x.size()),
            y.data(), static_cast<int>(y.size()), TRUE) == CSTR_LESS_THAN;
    }
};
using Paths = std::set<fs::path, Less>;
std::string string_field(const Json& object, const char* name) {
    const Json* value = object.get(name);
    return value ? value->string() : std::string{};
}
std::vector<std::string> split_list(const std::string& text) {
    std::vector<std::string> result;
    for (size_t at = 0; at < text.size();) {
        const size_t end = text.find(';', at);
        if (end != at) result.push_back(text.substr(at, end == std::string::npos ? end : end - at));
        if (end == std::string::npos) break;
        at = end + 1;
    }
    return result;
}
bool within(const fs::path& path, const fs::path& root) {
    auto clean = [](const fs::path& p) {
        std::wstring value = p.lexically_normal().wstring();
        if (value.starts_with(L"\\\\?\\UNC\\")) value = L"\\\\" + value.substr(8);
        else if (value.starts_with(L"\\\\?\\")) value.erase(0, 4);
        std::replace(value.begin(), value.end(), L'/', L'\\');
        return value;
    };
    auto a = clean(path), b = clean(fs::absolute(root));
    if (a.size() == b.size()) return CompareStringOrdinal(a.data(), static_cast<int>(a.size()),
        b.data(), static_cast<int>(b.size()), TRUE) == CSTR_EQUAL;
    if (!b.ends_with(L"\\")) b += L'\\';
    return a.size() > b.size() && CompareStringOrdinal(a.data(), static_cast<int>(b.size()),
        b.data(), static_cast<int>(b.size()), TRUE) == CSTR_EQUAL;
}
bool workspace_path(const fs::path& path, const SearchContext& context) {
    return std::any_of(context.allowed_roots.begin(), context.allowed_roots.end(),
        [&](const auto& root) { return within(path, root); });
}
// Reading of project XML without MSBuild, for projects MSBuild could not evaluate.
std::string ascii_lower(std::string text) {
    std::transform(text.begin(), text.end(), text.begin(),
                   [](char c) { return c >= 'A' && c <= 'Z' ? static_cast<char>(c + 32) : c; });
    return text;
}
// The value of attribute `name` in the tag spanning [at, end), or nullopt when absent or malformed.
std::optional<std::string> xml_attribute(const std::string& text, const std::string& lower, size_t at, size_t end,
                                         std::string_view name) {
    const auto space = [](char c) { return c == ' ' || c == '\t' || c == '\r' || c == '\n'; };
    for (size_t probe = lower.find(name, at); probe != std::string::npos && probe < end; probe = lower.find(name, probe + 1)) {
        size_t after = probe + name.size();
        while (after < end && space(lower[after])) ++after;
        if (probe == 0 || !space(lower[probe - 1]) || after >= end || lower[after] != '=') continue;
        const size_t quote = lower.find_first_of("\"'", after);
        if (quote == std::string::npos || quote > end) return std::nullopt;
        const size_t close = lower.find(lower[quote], quote + 1);
        if (close == std::string::npos || close > end) return std::nullopt;
        return text.substr(quote + 1, close - quote - 1);
    }
    return std::nullopt;
}
// A path MSBuild would read without evaluation: relative to `base`, or after a leading $(MSBuildThisFileDirectory) or
// $(MSBuildProjectDirectory). nullopt for any other property, item, metadata or wildcard.
std::optional<fs::path> literal_msbuild_path(std::string value, const fs::path& base, const fs::path& this_file_directory,
                                             const fs::path& project_directory) {
    const std::string lower = ascii_lower(value);
    fs::path from = base;
    for (const auto& [macro, directory] : {std::pair<std::string_view, const fs::path*>{"$(msbuildthisfiledirectory)", &this_file_directory},
                                           std::pair<std::string_view, const fs::path*>{"$(msbuildprojectdirectory)", &project_directory}}) {
        if (!lower.starts_with(macro)) continue;
        value.erase(0, macro.size());
        while (!value.empty() && (value.front() == '\\' || value.front() == '/')) value.erase(0, 1);
        from = *directory;
        break;
    }
    if (value.empty() || value.find_first_of("$@%*?;") != std::string::npos) return std::nullopt;
    std::replace(value.begin(), value.end(), '/', '\\');
    return (from / native_path(value)).lexically_normal();
}
// The project references a project that MSBuild could not evaluate declares in its own XML and in the workspace files it
// imports (Directory.Build files included), used only to decide whether that failure can affect a request. nullopt
// when they cannot be known without MSBuild: property-built paths, wildcards, imports outside the roots, or old-format
// GUID references.
std::optional<Paths> raw_project_references(const SearchContext& context, const SourceText& project) {
    if (project.path.empty()) return std::nullopt;
    const fs::path project_directory = project.path.parent_path();
    Paths result, seen;
    std::function<bool(const fs::path&, const std::string&, int)> scan = [&](const fs::path& file, const std::string& text, int depth) {
        const std::string lower = ascii_lower(text);
        const fs::path directory = file.parent_path();
        if (lower.find("<visualstudioproject") != std::string::npos &&
            (lower.find("project = \"{") != std::string::npos || lower.find("project=\"{") != std::string::npos)) return false;
        for (size_t at = lower.find("<projectreference"); at != std::string::npos; at = lower.find("<projectreference", at + 17)) {
            if (at + 17 < lower.size() && !std::strchr(" \t\r\n/>", lower[at + 17])) continue;
            const size_t end = lower.find('>', at);
            if (end == std::string::npos) return false;
            const auto include = xml_attribute(text, lower, at, end, "include");
            if (!include) return false;
            // Item paths resolve against the project's folder, wherever the item is declared.
            const auto path = literal_msbuild_path(*include, project_directory, directory, project_directory);
            if (!path) return false;
            result.insert(*path);
        }
        for (size_t at = lower.find("<import"); at != std::string::npos; at = lower.find("<import", at + 7)) {
            // <Import ...> only; <ImportGroup> merely wraps imports.
            if (at + 7 < lower.size() && !std::strchr(" \t\r\n/>", lower[at + 7])) continue;
            const size_t end = lower.find('>', at);
            if (end == std::string::npos) return false;
            const std::string_view tag(lower.data() + at, end - at);
            if (tag.find("sdk=") != std::string_view::npos) continue;
            const auto imported = xml_attribute(text, lower, at, end, "project");
            if (!imported) return false;
            const std::string target = ascii_lower(*imported);
            if (target.starts_with("$(msbuild") && !target.starts_with("$(msbuildthisfiledirectory)") &&
                !target.starts_with("$(msbuildprojectdirectory)")) continue;  // toolchain-owned imports
            if (target.starts_with("$(vctargetspath)") || target.starts_with("$(userrootdir)")) continue;
            const auto path = literal_msbuild_path(*imported, directory, directory, project_directory);
            if (!path || depth >= 8 || !workspace_path(*path, context)) return false;
            if (!seen.insert(*path).second) continue;
            bool exists = false;
            try { (void)source_descriptor(context, utf8_path(*path), nullptr, true, &exists); }
            catch (const std::exception&) { return false; }
            if (!exists) continue;  // a missing import adds nothing
            try { if (!scan(*path, read_source_text(context, utf8_path(*path)).text, depth + 1)) return false; }
            catch (const std::exception&) { return false; }
        }
        return true;
    };
    for (fs::path parent = project_directory; within(parent, project.root); parent = parent.parent_path()) {
        for (const wchar_t* name : {L"Directory.Build.props", L"Directory.Build.targets"}) {
            const fs::path candidate = parent / name;
            if (GetFileAttributesW(candidate.c_str()) == INVALID_FILE_ATTRIBUTES || !seen.insert(candidate).second) continue;
            try { if (!scan(candidate, read_source_text(context, utf8_path(candidate)).text, 1)) return std::nullopt; }
            catch (const std::exception&) { return std::nullopt; }
        }
        if (parent == parent.parent_path()) break;
    }
    if (!scan(project.path, project.text, 0)) return std::nullopt;
    return result;
}
// Size and last-write time from the file's metadata, without opening it; empty for a missing file, a folder or a link.
std::string file_stamp(const fs::path& path) {
    std::wstring name = path_key(path);
    name = name.starts_with(L"\\\\") ? L"\\\\?\\UNC\\" + name.substr(2) : L"\\\\?\\" + name;
    WIN32_FILE_ATTRIBUTE_DATA data{};
    if (!GetFileAttributesExW(name.c_str(), GetFileExInfoStandard, &data)) return {};
    if (data.dwFileAttributes & (FILE_ATTRIBUTE_DIRECTORY | FILE_ATTRIBUTE_REPARSE_POINT)) return {};
    return std::to_string(data.nFileSizeHigh) + ":" + std::to_string(data.nFileSizeLow) + ":" +
           std::to_string(data.ftLastWriteTime.dwHighDateTime) + ":" + std::to_string(data.ftLastWriteTime.dwLowDateTime);
}
bool path_exists(const fs::path& path) {
    std::wstring name = path_key(path);
    name = name.starts_with(L"\\\\") ? L"\\\\?\\UNC\\" + name.substr(2) : L"\\\\?\\" + name;
    return GetFileAttributesW(name.c_str()) != INVALID_FILE_ATTRIBUTES;
}
bool same_path(const fs::path& a, const fs::path& b) { return !Less{}(a, b) && !Less{}(b, a); }
std::wstring lower_wide(std::wstring text) {
    std::transform(text.begin(), text.end(), text.begin(), [](wchar_t c) { return static_cast<wchar_t>(std::towlower(c)); });
    return text;
}
// `path` relative to `base` with forward slashes, so saved state also fits a copy of the workspace; nullopt when the
// two share no root.
std::optional<std::string> relative_text(const fs::path& path, const fs::path& base) {
    const fs::path relative = fs::path(path_key(path)).lexically_relative(fs::path(path_key(base)));
    if (relative.empty()) return std::nullopt;
    const auto bytes = relative.generic_u8string();
    return std::string(bytes.begin(), bytes.end());
}
fs::path rebased(const std::string& relative, const fs::path& base) { return (base / native_path(relative)).lexically_normal(); }

// Saved state lives in %LOCALAPPDATA%\shgrep\<folder>, outside every workspace, so a file planted in a repository cannot
// pose as a saved evaluation. Empty when LOCALAPPDATA is unset or the folder cannot be made: nothing is saved or reused.
std::wstring saved_directory(const wchar_t* folder) {
    wchar_t base[MAX_PATH] = {};
    const DWORD length = GetEnvironmentVariableW(L"LOCALAPPDATA", base, MAX_PATH);
    if (!length || length >= MAX_PATH) return {};
    const std::wstring shgrep = std::wstring(base, length) + L"\\shgrep";
    const std::wstring directory = shgrep + L"\\" + folder;
    CreateDirectoryW(shgrep.c_str(), nullptr);
    CreateDirectoryW(directory.c_str(), nullptr);
    const DWORD attributes = GetFileAttributesW(directory.c_str());
    return attributes != INVALID_FILE_ATTRIBUTES && (attributes & FILE_ATTRIBUTE_DIRECTORY) ? directory : std::wstring{};
}
constexpr size_t kMaxSavedBytes = 64u << 20;
constexpr size_t kMaxSavedEvaluations = 8192, kKeptSavedEvaluations = 6144;
constexpr size_t kRecentProjects = 8;
// A saved file as JSON; nullopt when it is missing, oversized or damaged (it is then evaluated again and replaced).
std::optional<Json> read_saved(const std::wstring& path) {
    const HANDLE file = CreateFileW(path.c_str(), GENERIC_READ, FILE_SHARE_READ | FILE_SHARE_DELETE, nullptr, OPEN_EXISTING,
                                    FILE_ATTRIBUTE_NORMAL, nullptr);
    if (file == INVALID_HANDLE_VALUE) return std::nullopt;
    std::string bytes;
    LARGE_INTEGER size{};
    if (GetFileSizeEx(file, &size) && size.QuadPart > 0 && size.QuadPart <= static_cast<LONGLONG>(kMaxSavedBytes)) {
        bytes.resize(static_cast<size_t>(size.QuadPart));
        DWORD read = 0;
        if (!ReadFile(file, bytes.data(), static_cast<DWORD>(bytes.size()), &read, nullptr) || read != bytes.size()) bytes.clear();
    }
    CloseHandle(file);
    if (bytes.empty()) return std::nullopt;
    try { return Json::parse(bytes); }
    catch (const std::exception&) { return std::nullopt; }
}
// Through a private temporary file and a rename, so a concurrent shgrep never reads half a file. False on failure.
bool write_saved(const std::wstring& path, const std::string& bytes) {
    if (bytes.size() > kMaxSavedBytes) return false;
    const std::wstring temporary = path + L"." + std::to_wstring(GetCurrentProcessId()) + L"." +
                                   std::to_wstring(GetCurrentThreadId()) + L".tmp";
    const HANDLE file = CreateFileW(temporary.c_str(), GENERIC_WRITE, 0, nullptr, CREATE_ALWAYS, FILE_ATTRIBUTE_NORMAL, nullptr);
    if (file == INVALID_HANDLE_VALUE) return false;
    bool written = true;
    for (size_t at = 0; written && at < bytes.size();) {
        DWORD wrote = 0;
        const DWORD chunk = static_cast<DWORD>(std::min<size_t>(bytes.size() - at, 1u << 20));
        written = WriteFile(file, bytes.data() + at, chunk, &wrote, nullptr) && wrote == chunk;
        at += wrote;
    }
    CloseHandle(file);
    if (written && MoveFileExW(temporary.c_str(), path.c_str(), MOVEFILE_REPLACE_EXISTING)) return true;
    DeleteFileW(temporary.c_str());
    return false;
}
// Keeps the saved evaluations bounded: past kMaxSavedEvaluations files the least recently written go, and temporary
// files an ended process left behind for an hour or more. Runs once per process.
void prune_saved_evaluations(const std::wstring& directory) {
    static std::atomic_bool done{false};
    if (directory.empty() || done.exchange(true)) return;
    struct Entry { FILETIME written; std::wstring name; };
    std::vector<Entry> entries;
    FILETIME now{};
    GetSystemTimeAsFileTime(&now);
    const auto hours_old = [&](const FILETIME& time) {
        ULARGE_INTEGER current{}, then{};
        current.LowPart = now.dwLowDateTime; current.HighPart = now.dwHighDateTime;
        then.LowPart = time.dwLowDateTime; then.HighPart = time.dwHighDateTime;
        return current.QuadPart > then.QuadPart ? (current.QuadPart - then.QuadPart) / 36'000'000'000ULL : 0;
    };
    WIN32_FIND_DATAW data{};
    const HANDLE find = FindFirstFileW((directory + L"\\*").c_str(), &data);
    if (find == INVALID_HANDLE_VALUE) return;
    do {
        if (data.dwFileAttributes & FILE_ATTRIBUTE_DIRECTORY) continue;
        const std::wstring name = data.cFileName;
        if (name.ends_with(L".tmp")) {
            if (hours_old(data.ftLastWriteTime) >= 1) DeleteFileW((directory + L"\\" + name).c_str());
        } else if (name.ends_with(L".json")) entries.push_back({data.ftLastWriteTime, name});
    } while (FindNextFileW(find, &data));
    FindClose(find);
    if (entries.size() <= kMaxSavedEvaluations) return;
    std::sort(entries.begin(), entries.end(),
              [](const Entry& a, const Entry& b) { return CompareFileTime(&a.written, &b.written) < 0; });
    for (size_t at = 0; at + kKeptSavedEvaluations < entries.size(); ++at)
        DeleteFileW((directory + L"\\" + entries[at].name).c_str());
}
}

struct DotnetProjects::State {
    struct Project {
        SourceText source;
        Paths references, compile;
        std::map<fs::path, std::string, Less> inputs;
        std::string revision, sdk, error, discovery_inputs;
        fs::path repository;
        // After an evaluation failure: references read from the project XML, or nullopt when unknown.
        std::optional<Paths> raw_references;
    };
    std::map<fs::path, Project, Less> catalog;
    std::map<fs::path, Clock::time_point, Less> seeds;
    std::vector<fs::path> active;
    std::string fingerprint;
    bool partial = false, syntax_only = false, over_budget = false;
    std::vector<std::string> blockers;
    mutable Paths unresolved;  // references a closure met that the catalogue does not hold; reported, not thrown
    size_t unevaluated = 0;
    fs::path focus;
    std::string focus_revision;
    Paths focus_refresh, unexamined;
    // focus_refresh holds only the projects whose folders hold the focus; when none of them compiles it, every
    // catalogued project is refreshed next, as a file can be linked in from another folder.
    bool focus_refresh_narrow = false;
    // sha256 of workspace files, with the metadata stamp each was read under (digest).
    struct Digest { std::string stamp, sha256; };
    std::map<fs::path, Digest, Less> digests;
    std::map<std::wstring, std::string> discovery_memo;  // discovery_inputs by root and folder, for one prepare call
    // The .csproj files of the last walk of the roots, kept while the watches report no project file, ignore file or
    // lost change.
    std::vector<fs::path> watched_roots;
    std::vector<std::unique_ptr<DirectoryWatch>> watches;
    Paths discovered;
    bool discovered_valid = false;
    // Projects that recently compiled a request's file, newest first, saved per set of roots; warm-up opens them.
    std::vector<fs::path> recent;
    std::wstring recent_file;
    bool recent_loaded = false;
    Clock::time_point recent_saved{};
    std::wstring evaluations_directory;  // %LOCALAPPDATA%\shgrep\dotnet-evaluations, or empty
    bool evaluations_directory_known = false;
    size_t evaluations_run = 0, evaluations_reused = 0, evaluation_save_failures = 0;

    Paths closure(const Paths& seeds, const Check& check) const {
        Paths result;
        std::vector<fs::path> queue(seeds.begin(), seeds.end());
        for (size_t at = 0; at < queue.size(); ++at) {
            check();
            const auto& path = queue[at];
            if (!result.insert(path).second) continue;
            const auto found = catalog.find(path);
            if (found == catalog.end()) { unresolved.insert(path); continue; }
            for (const auto& reference : found->second.references) queue.push_back(reference);
        }
        return result;
    }
    // PERF: sha256 of a workspace file through read_source_text, read again only when its size or last-write time
    //   changed, so checking a large solution's project inputs on every request costs metadata reads, not file reads.
    //   nullopt when the file does not exist.
    std::optional<std::string> digest(const SearchContext& context, const fs::path& path) {
        const std::string stamp = file_stamp(path);
        if (!stamp.empty())
            if (const auto found = digests.find(path); found != digests.end() && found->second.stamp == stamp)
                return found->second.sha256;
        bool exists = false;
        (void)source_descriptor(context, utf8_path(path), nullptr, true, &exists);
        if (!exists) { digests.erase(path); return std::nullopt; }
        std::string sha256 = read_source_text(context, utf8_path(path)).sha256;
        // Stamped before the read: a write during it changes the stamp, so the next check reads the file again.
        if (stamp.empty()) digests.erase(path);  // a link or unreadable metadata is read every time
        else digests[path] = Digest{stamp, sha256};
        return sha256;
    }
    // The configuration files MSBuild reads before a project, as "path\nsha256\n" lines (sha256 empty when absent), from
    // `directory` up to `root`. With relative_to, paths are relative to it (saved evaluation keys) and nothing is memoized.
    std::string discovery_inputs(const SearchContext& context, const fs::path& directory, const fs::path& root,
                                 const Check& check, const fs::path* relative_to = nullptr) {
        std::vector<std::pair<std::wstring, std::string>> own;
        std::string tail;
        for (fs::path parent = directory; within(parent, root); parent = parent.parent_path()) {
            check();
            const std::wstring key = path_key(root) + L"|" + path_key(parent);
            if (!relative_to)
                if (const auto found = discovery_memo.find(key); found != discovery_memo.end()) { tail = found->second; break; }
            std::string piece;
            for (const wchar_t* name : {L"global.json", L"Directory.Build.props", L"Directory.Build.targets", L"Directory.Packages.props"}) {
                const fs::path candidate = parent / name;
                const DWORD attributes = GetFileAttributesW(candidate.c_str());
                const DWORD access_error = attributes == INVALID_FILE_ATTRIBUTES ? GetLastError() : ERROR_SUCCESS;
                if (relative_to) {
                    const auto relative = relative_text(candidate, *relative_to);
                    if (!relative) throw std::runtime_error("cannot relate project configuration to its project: " + utf8_path(candidate));
                    piece += *relative + "\n";
                } else piece += utf8_path(candidate) + "\n";
                if (attributes != INVALID_FILE_ATTRIBUTES) {
                    if (const auto sha256 = digest(context, candidate)) piece += *sha256;
                } else if (access_error != ERROR_FILE_NOT_FOUND && access_error != ERROR_PATH_NOT_FOUND)
                    throw std::runtime_error("cannot inspect project configuration: " + utf8_path(candidate));
                piece += "\n";
            }
            own.emplace_back(key, std::move(piece));
            if (parent == parent.parent_path()) break;
        }
        std::string text = std::move(tail);
        for (auto at = own.rbegin(); at != own.rend(); ++at) {
            text = at->second + text;
            if (!relative_to) discovery_memo[at->first] = text;
        }
        return text;
    }
    // PERF: the roots are walked for .csproj files once, then only again when a watch reports a project file, an ignore
    //   file or lost changes; walking a large monorepo on every request cost more than the request.
    Paths discover(const SearchContext& context, Clock::time_point deadline,
                   const std::shared_ptr<std::atomic_bool>& cancelled, const Check& check, bool rescan) {
        std::vector<fs::path> roots;
        for (const auto& root : context.allowed_roots) roots.push_back(fs::absolute(root).lexically_normal());
        if (roots.size() != watched_roots.size() || !std::equal(roots.begin(), roots.end(), watched_roots.begin(), same_path)) {
            watches.clear();
            watched_roots = roots;
            for (const auto& root : roots) watches.push_back(std::make_unique<DirectoryWatch>(root));
            discovered_valid = false;
        }
        for (const auto& watch : watches) {
            std::vector<fs::path> changed;
            bool reload = false;
            watch->take(changed, reload);
            if (reload) discovered_valid = false;
            for (const auto& path : changed) {
                if (!discovered_valid) break;
                const std::wstring name = lower_wide(path.filename().wstring());
                if (name.ends_with(L".csproj") || name == L".gitignore" || name == L".ignore" || name == L".shignore")
                    discovered_valid = false;
            }
        }
        if (rescan) discovered_valid = false;
        if (discovered_valid) {
            // A folder moved out of the roots is reported as itself only, so its projects are checked one by one.
            for (auto at = discovered.begin(); at != discovered.end();) {
                check();
                if (!path_exists(*at)) at = discovered.erase(at);
                else ++at;
            }
            return discovered;
        }
        Paths found;
        for (const auto& root : context.allowed_roots) {
            check();
            for (const auto& path : source_paths(context, utf8_path(root), {".csproj"}, deadline, cancelled)) {
                check();
                found.insert(source_descriptor(context, path).path);
            }
        }
        discovered = std::move(found);
        discovered_valid = true;
        return discovered;
    }
    const std::wstring& saved_evaluations() {
        if (!evaluations_directory_known) {
            evaluations_directory_known = true;
            evaluations_directory = saved_directory(L"dotnet-evaluations");
        }
        return evaluations_directory;
    }
    void load_recent(const SearchContext& context) {
        recent_loaded = true;
        std::vector<std::wstring> keys;
        for (const auto& root : context.allowed_roots) keys.push_back(lower_wide(path_key(fs::absolute(root))));
        std::sort(keys.begin(), keys.end());
        std::string joined;
        for (const auto& key : keys) joined += utf8_path(fs::path(key)) + "\n";
        const std::wstring directory = saved_directory(L"dotnet-recent");
        if (directory.empty()) return;
        recent_file = directory + L"\\" + native_path(source_text_digest(joined)).wstring() + L".json";
        const auto saved = read_saved(recent_file);
        if (!saved) return;
        try {
            if (const Json* projects = saved->get("projects"))
                for (const auto& item : projects->array()) {
                    if (recent.size() >= kRecentProjects) break;
                    recent.push_back(native_path(item.string()));
                }
        } catch (const std::exception&) { recent.clear(); }  // a damaged list is replaced by the next save
    }
    void note_recent(const Paths& owners) {
        std::vector<fs::path> updated(owners.begin(), owners.end());
        for (const auto& path : recent)
            if (updated.size() < kRecentProjects && !owners.contains(path)) updated.push_back(path);
        if (updated.size() > kRecentProjects) updated.resize(kRecentProjects);
        const bool same_order = updated.size() == recent.size() && std::equal(updated.begin(), updated.end(), recent.begin(), same_path);
        const Paths before(recent.begin(), recent.end()), after(updated.begin(), updated.end());
        const bool same_members = before.size() == after.size() && std::equal(before.begin(), before.end(), after.begin(), same_path);
        recent = std::move(updated);
        const auto now = Clock::now();
        if (recent_file.empty() || same_order || (same_members && now - recent_saved < std::chrono::seconds(60))) return;
        Json::Array items;
        for (const auto& path : recent) items.emplace_back(utf8_path(path));
        if (write_saved(recent_file, Json(Json::Object{{"version", static_cast<uint64_t>(1)}, {"projects", std::move(items)}}).dump()))
            recent_saved = now;
    }
};
DotnetProjects::DotnetProjects() : state_(std::make_unique<State>()) {}
DotnetProjects::~DotnetProjects() = default;

DotnetProjects::Plan DotnetProjects::prepare(const SearchContext& context, const SourceText* focus,
    bool reverse, bool whole_workspace, const Evaluate& evaluate, const std::function<bool(const SourceText&)>& in_profile,
    const Check& check, const std::shared_ptr<std::atomic_bool>& cancelled,
    std::chrono::milliseconds idle_timeout, size_t project_budget, Clock::time_point deadline, bool touch_owners,
    const std::string& toolchain) {
    auto& state = *state_;
    auto now = Clock::now();
    state.discovery_memo.clear();
    state.unresolved.clear();
    const auto compiles_focus = [&](const State::Project& project) {
        return focus && project.error.empty() && !project.revision.empty() && project.compile.contains(focus->path);
    };
    const bool focus_changed = focus && (Less{}(state.focus, focus->path) || Less{}(focus->path, state.focus) ||
                                         state.focus_revision != focus->sha256);
    const bool focus_owned = focus &&
        std::any_of(state.catalog.begin(), state.catalog.end(), [&](const auto& item) { return compiles_focus(item.second); });
    // A new file without an owner may belong to a project created a moment ago, before the watch reported it.
    const Paths discovered = state.discover(context, deadline, cancelled, check, focus_changed && !focus_owned);
    // Warm start: the first request of this pool, when it names no file (the warm-up), opens the projects last used in
    // these roots, so the first real request finds them loaded.
    const bool first_prepare = !state.recent_loaded;
    if (first_prepare) state.load_recent(context);
    Paths warm;
    if (first_prepare && !focus && !reverse && !whole_workspace && touch_owners)
        for (const auto& path : state.recent)
            if (discovered.contains(path)) warm.insert(path);
    if (focus_changed) {
        state.focus = focus->path;
        state.focus_revision = focus->sha256;
        state.focus_refresh.clear();
        state.focus_refresh_narrow = false;
        // PERF: a file an evaluated project already compiles needs no new evaluation; the input check below still
        //   evaluates again every project whose files changed. Only a file no evaluated project compiles (added since,
        //   or linked in) refreshes projects: first those whose folders hold it, then, if none compiles it, all of them.
        //   Refreshing every project on each new file ran MSBuild once per project for every file read (1.2 s here).
        if (!focus_owned) {
            for (const auto& [path, project] : state.catalog) {
                (void)project;
                if (within(focus->path, path.parent_path())) state.focus_refresh.insert(path);
            }
            state.focus_refresh_narrow = !state.focus_refresh.empty();
            if (!state.focus_refresh_narrow)
                for (const auto& [path, project] : state.catalog) {
                    (void)project;
                    state.focus_refresh.insert(path);
                }
        }
    }
    std::vector<fs::path> queue;
    Paths queued, force_refresh;
    const auto enqueue = [&](const fs::path& path) {
        if (queued.insert(path).second) queue.push_back(path);
    };
    if (reverse || whole_workspace) {
        for (const auto& path : discovered) enqueue(path);
    } else {
        // Refresh known projects and give likely owners priority. Linked owners are discovered incrementally.
        for (const auto& path : warm) enqueue(path);
        for (const auto& path : discovered) {
            check();
            const auto known = state.catalog.find(path);
            const bool likely_owner = focus && (within(focus->path, path.parent_path()) ||
                (known != state.catalog.end() && known->second.compile.contains(focus->path)));
            if (known != state.catalog.end() || likely_owner) enqueue(path);
            if (likely_owner && state.focus_refresh.contains(path)) force_refresh.insert(path);
        }
        // PERF: a request whose file already has an owner discovers no other projects; the reaper keeps discovering
        //   in the background. A file without an owner, and the warm-up, look through up to 8 more per request.
        const size_t discovery_batch = !touch_owners ? 1 : focus_owned ? 0 : 8;
        size_t added = 0;
        for (const auto& path : discovered) {
            check();
            if (added == discovery_batch) break;
            const bool needs_refresh = state.focus_refresh.contains(path) && !force_refresh.contains(path);
            const bool needs_discovery = !queued.contains(path);
            if (!needs_refresh && !needs_discovery) continue;
            enqueue(path);
            if (needs_refresh) force_refresh.insert(path);
            ++added;
        }
        for (const auto& path : state.focus_refresh) {
            check();
            if (added == discovery_batch) break;
            if (discovered.contains(path) || force_refresh.contains(path)) continue;
            enqueue(path);
            force_refresh.insert(path);
            ++added;
        }
    }
    Paths visited, evaluated;
    state.partial = false;
    const auto refresh = [&](const fs::path& path, bool force) {
        auto& project = state.catalog[path];
        try {
            const auto project_digest = state.digest(context, path);
            if (!project_digest) throw std::runtime_error("project file does not exist: " + utf8_path(path));
            const fs::path root = project.source.path.empty() ? source_descriptor(context, utf8_path(path)).root
                                                              : project.source.root;
            std::string discovery_inputs = state.discovery_inputs(context, path.parent_path(), root, check);
            bool changed = force || project.revision.empty() || project.source.sha256 != *project_digest ||
                project.discovery_inputs != discovery_inputs || !project.error.empty();
            if (!changed) for (const auto& [input, digest] : project.inputs) {
                check();
                const auto current = state.digest(context, input);
                if (!current || *current != digest) { changed = true; break; }
            }
            if (!changed) return;
            evaluated.insert(path);
            const SourceText source = read_source_text(context, utf8_path(path));
            project = State::Project{};
            project.source = source;
            project.discovery_inputs = std::move(discovery_inputs);
            project.repository = source.root;
            for (fs::path parent = source.path.parent_path(); within(parent, source.root); parent = parent.parent_path()) {
                check();
                const DWORD attributes = GetFileAttributesW((parent / L".git").c_str());
                if (attributes != INVALID_FILE_ATTRIBUTES) { project.repository = parent; break; }
                if (parent == parent.parent_path()) break;
            }
            for (fs::path parent = source.path.parent_path(); within(parent, source.root); parent = parent.parent_path()) {
                check();
                const fs::path global = parent / L"global.json";
                const DWORD attributes = GetFileAttributesW(global.c_str());
                if (attributes != INVALID_FILE_ATTRIBUTES) {
                    const auto snapshot = read_source_text(context, utf8_path(global));
                    project.inputs[snapshot.path] = snapshot.sha256;
                    break;
                }
                const DWORD error = GetLastError();
                if (error != ERROR_FILE_NOT_FOUND && error != ERROR_PATH_NOT_FOUND)
                    throw std::runtime_error("cannot inspect project SDK selection: " + utf8_path(global));
                if (parent == parent.parent_path()) break;
            }
            const auto add_evaluation = [&](const Json& data) {
                const Json* properties = data.get("Properties"), *items = data.get("Items");
                if (!properties || !items) throw std::runtime_error("MSBuild evaluation did not return Properties and Items");
                project.sdk = string_field(*properties, "NETCoreSdkVersion");
                if (project.sdk.empty()) project.sdk = string_field(*properties, "MSBuildToolsPath");
                for (const auto& input : split_list(string_field(*properties, "MSBuildAllProjects"))) {
                    const fs::path candidate = native_path(input);
                    if (!workspace_path(candidate, context)) continue; // SDK imports are owned by the installed toolchain.
                    const auto snapshot = read_source_text(context, input);
                    project.inputs[snapshot.path] = snapshot.sha256;
                }
                for (const char* kind : {"Compile", "ProjectReference"}) {
                    const Json* values = items->get(kind);
                    if (!values) continue;
                    for (const auto& item : values->array()) {
                        check();
                        const std::string full = string_field(item, "FullPath");
                        if (full.empty()) throw std::runtime_error(std::string("MSBuild ") + kind + " has no FullPath");
                        if (!workspace_path(native_path(full), context)) {
                            if (std::string_view(kind) == "ProjectReference")
                                throw std::runtime_error("project reference is outside configured roots: " + full);
                            continue; // External generated/framework source is not editable workspace source.
                        }
                        const auto descriptor = source_descriptor(context, full, nullptr, true);
                        if (std::string_view(kind) == "Compile") project.compile.insert(descriptor.path);
                        else project.references.insert(descriptor.path);
                    }
                }
            };
            // PERF: saved evaluations, keyed by the project's bytes, its configuration files (paths relative to it) and
            //   the toolchain, so a new session or a copy of the workspace skips MSBuild (0.4-1.2 s per project). Only
            //   an unforced refresh reuses one: a forced refresh looks for a file added since, which no key covers.
            const fs::path directory = source.path.parent_path();
            std::string saved_key;
            std::wstring saved_path;
            if (!toolchain.empty() && !state.saved_evaluations().empty()) {
                try {
                    saved_key = source_text_digest("shgrep dotnet evaluation 1\n" + toolchain + "\n" + source.sha256 + "\n" +
                        state.discovery_inputs(context, directory, source.root, check, &directory));
                    saved_path = state.saved_evaluations() + L"\\" + native_path(saved_key).wstring() + L".json";
                } catch (const std::exception&) {
                    check();
                    saved_key.clear();  // not relatable: evaluated without saved state
                }
            }
            const auto reuse = [&]() -> bool {
                const auto saved = read_saved(saved_path);
                if (!saved || string_field(*saved, "key") != saved_key) return false;
                const Json* inputs = saved->get("inputs"), *compile = saved->get("compile"), *references = saved->get("references");
                if (!inputs || !compile || !references) return false;
                State::Project candidate = project;  // the project file, configuration and global.json are already set
                for (const auto& item : inputs->array()) {
                    check();
                    const fs::path input = rebased(string_field(item, "path"), directory);
                    if (!workspace_path(input, context)) return false;
                    const auto current = state.digest(context, input);
                    if (!current || *current != string_field(item, "sha256")) return false;
                    candidate.inputs[input] = *current;
                }
                for (const auto& [values, target] : {std::pair{compile, &candidate.compile}, std::pair{references, &candidate.references}})
                    for (const auto& item : values->array()) {
                        check();
                        const fs::path full = rebased(item.string(), directory);
                        if (!workspace_path(full, context)) return false;
                        target->insert(source_descriptor(context, utf8_path(full), nullptr, true).path);
                    }
                candidate.sdk = string_field(*saved, "sdk");
                project = std::move(candidate);
                return true;
            };
            bool reused = false;
            if (!force && !saved_key.empty()) {
                try { reused = reuse(); }
                catch (const std::exception&) { check(); reused = false; }  // damaged or stale: evaluate instead
            }
            if (reused) ++state.evaluations_reused;
            else {
                const Json outer = evaluate(path, {});
                add_evaluation(outer);
                const auto* properties = outer.get("Properties");
                for (const auto& framework : split_list(properties ? string_field(*properties, "TargetFrameworks") : "")) {
                    check();
                    add_evaluation(evaluate(path, framework));
                }
                ++state.evaluations_run;
                if (!saved_key.empty()) {
                    Json::Array inputs, compile, references;
                    bool relatable = true;
                    for (const auto& [input, digest] : project.inputs) {
                        const auto relative = relative_text(input, directory);
                        if (!relative) { relatable = false; break; }
                        inputs.emplace_back(Json::Object{{"path", *relative}, {"sha256", digest}});
                    }
                    for (const auto& [values, target] : {std::pair{&project.compile, &compile}, std::pair{&project.references, &references}})
                        for (const auto& item : *values) {
                            const auto relative = relative_text(item, directory);
                            if (!relative) { relatable = false; break; }
                            target->emplace_back(*relative);
                        }
                    if (relatable) {
                        if (!write_saved(saved_path, Json(Json::Object{{"version", static_cast<uint64_t>(1)}, {"key", saved_key},
                                {"sdk", project.sdk}, {"inputs", std::move(inputs)}, {"compile", std::move(compile)},
                                {"references", std::move(references)}}).dump()))
                            ++state.evaluation_save_failures;
                        prune_saved_evaluations(state.saved_evaluations());
                    }
                }
            }
            std::string revision = source.sha256 + project.sdk + project.discovery_inputs;
            for (const auto& [input, digest] : project.inputs) revision += utf8_path(input) + digest;
            for (const auto& item : project.compile) revision += utf8_path(item);
            for (const auto& item : project.references) revision += utf8_path(item);
            project.revision = source_text_digest(revision);
        } catch (const std::exception& error) {
            check(); // A cancellation or deadline never becomes a partial catalog.
            project.error = error.what();
            project.revision.clear();
            project.raw_references = raw_project_references(context, project.source);
        }
    };
    for (size_t at = 0; at < queue.size(); ++at) {
        check();
        const fs::path path = queue[at];
        if (!visited.insert(path).second) continue;
        // Reverse and whole-workspace requests need every pending ownership refresh done; other projects are
        // evaluated again only when their files changed.
        const bool forced = force_refresh.contains(path) || ((reverse || whole_workspace) && state.focus_refresh.contains(path));
        refresh(path, forced);
        if (forced || evaluated.contains(path)) state.focus_refresh.erase(path);
        const auto& project = state.catalog.at(path);
        if (!project.error.empty()) state.partial = true;
        for (const auto& reference : project.references) queue.push_back(reference);
    }
    for (auto at = state.catalog.begin(); at != state.catalog.end();) {
        if (!visited.contains(at->first)) { state.seeds.erase(at->first); at = state.catalog.erase(at); }
        else ++at;
    }
    Paths owners;
    const auto find_owners = [&] {
        owners.clear();
        if (!focus) return;
        for (const auto& [path, project] : state.catalog)
            if (project.compile.contains(focus->path)) owners.insert(path);
    };
    find_owners();
    // The projects whose folders hold the focus were refreshed and none compiles it: it may be linked in from anywhere.
    if (focus && owners.empty() && state.focus_refresh_narrow) {
        state.focus_refresh_narrow = false;
        for (const auto& [path, project] : state.catalog) {
            (void)project;
            if (!evaluated.contains(path)) state.focus_refresh.insert(path);
        }
    }
    for (const auto& path : warm)
        if (const auto found = state.catalog.find(path); found != state.catalog.end() && found->second.error.empty())
            owners.insert(path);
    for (auto at = state.focus_refresh.begin(); at != state.focus_refresh.end();) {
        if (!state.catalog.contains(*at)) at = state.focus_refresh.erase(at);
        else ++at;
    }
    state.unexamined.clear();
    for (const auto& path : discovered) {
        check();
        if (!visited.contains(path)) state.unexamined.insert(path);
    }
    state.unevaluated = state.focus_refresh.size() + state.unexamined.size();
    state.partial = state.unevaluated != 0;  // failed projects count below, once the required set is known
    state.blockers.clear();
    if (state.unevaluated)
        state.blockers.push_back(std::to_string(state.unevaluated) + " discovered project(s) not evaluated yet");
    if (whole_workspace) for (const auto& [path, project] : state.catalog) {
        check();
        if (!project.source.path.empty() && in_profile(project.source)) owners.insert(path);
    }
    state.syntax_only = focus && owners.empty();
    if (reverse) {
        bool added;
        do {
            added = false;
            for (const auto& [path, project] : state.catalog) {
                check();
                if (!owners.contains(path) && std::any_of(project.references.begin(), project.references.end(),
                    [&](const auto& target) { return owners.contains(target); }))
                    added = owners.insert(path).second || added;
            }
        } while (added);
    }
    if (focus && touch_owners && !owners.empty() && !reverse && !whole_workspace) state.note_recent(owners);
    const Paths required = state.closure(owners, check);
    for (const auto& path : required) {
        const auto& project = state.catalog.at(path);
        if (!project.error.empty()) {
            state.partial = true;
            state.syntax_only = true;
            if (state.blockers.size() < 5) state.blockers.push_back(utf8_path(path) + ": required project failed evaluation");
        }
    }
    // A failed project outside the required set matters only when it could add to it: for reverse and
    // whole-workspace requests, when its own XML references a required project or its references are unknown.
    // Forward navigation needs only the closure. Failures stay visible in status either way.
    if (reverse || whole_workspace)
        for (const auto& [path, project] : state.catalog) {
            check();
            if (project.error.empty() || required.contains(path)) continue;
            const bool unknown = !project.raw_references;
            if (unknown || std::any_of(project.raw_references->begin(), project.raw_references->end(),
                    [&](const auto& target) { return required.contains(target); })) {
                state.partial = true;
                if (state.blockers.size() >= 5) break;
                state.blockers.push_back(utf8_path(path) + (unknown
                    ? ": failed evaluation and its project references cannot be read without MSBuild"
                    : ": failed evaluation and references a required project"));
            }
        }
    now = Clock::now(); // Evaluation time does not consume a project's idle allowance.
    for (auto at = state.seeds.begin(); at != state.seeds.end();) {
        if (!state.catalog.contains(at->first) || now - at->second >= idle_timeout) at = state.seeds.erase(at);
        else ++at;
    }
    auto owner_used = now;
    if (!touch_owners && !state.seeds.empty()) {
        owner_used = Clock::time_point::min();
        for (const auto& [path, used] : state.seeds) owner_used = std::max(owner_used, used);
    }
    for (const auto& owner : owners) {
        if (touch_owners) state.seeds[owner] = now;
        else state.seeds.try_emplace(owner, owner_used);
    }
    const auto active_closure = [&] {
        Paths roots;
        for (const auto& [path, used] : state.seeds) roots.insert(path);
        return state.closure(roots, check);
    };
    Paths active = active_closure();
    while (active.size() > project_budget) {
        auto oldest = state.seeds.end();
        for (auto at = state.seeds.begin(); at != state.seeds.end(); ++at)
            if (!owners.contains(at->first) && (oldest == state.seeds.end() || at->second < oldest->second)) oldest = at;
        if (oldest == state.seeds.end()) break; // Required closures are never clipped to meet a memory target.
        state.seeds.erase(oldest);
        active = active_closure();
    }
    state.over_budget = active.size() > project_budget;
    if (!state.unresolved.empty()) {
        state.partial = true;
        for (const auto& path : state.unresolved)
            if (state.blockers.size() < 5) state.blockers.push_back(utf8_path(path) + ": project reference is not catalogued");
    }
    std::vector<fs::path> selected;
    std::string fingerprint;
    for (const auto& path : active) {
        const auto& project = state.catalog.at(path);
        if (!project.error.empty()) continue; // Syntax-only requests expose failed projects in status.
        selected.push_back(path);
        fingerprint += utf8_path(path) + "\n" + project.revision + "\n";
    }
    state.active = selected;
    state.fingerprint = source_text_digest(fingerprint);
    return {state.active, state.fingerprint, state.partial || state.syntax_only, state.syntax_only, state.blockers};
}
bool DotnetProjects::contains_source(const fs::path& path) const {
    for (const auto& project : state_->active) {
        const auto found = state_->catalog.find(project);
        if (found != state_->catalog.end() && found->second.compile.contains(path)) return true;
    }
    return false;
}
std::vector<std::string> DotnetProjects::sources() const {
    Paths unique;
    for (const auto& path : state_->active) {
        const auto found = state_->catalog.find(path);
        if (found != state_->catalog.end()) unique.insert(found->second.compile.begin(), found->second.compile.end());
    }
    std::vector<std::string> result;
    for (const auto& path : unique) result.push_back(utf8_path(path));
    return result;
}
bool DotnetProjects::expire_idle(Clock::time_point now, std::chrono::milliseconds timeout) {
    bool expired = false;
    for (auto at = state_->seeds.begin(); at != state_->seeds.end();) {
        if (now - at->second >= timeout) { expired = true; at = state_->seeds.erase(at); }
        else ++at;
    }
    return expired;
}
void DotnetProjects::unloaded() { state_->active.clear(); state_->fingerprint.clear(); }
const std::vector<fs::path>& DotnetProjects::requested() const { return state_->active; }
std::string DotnetProjects::revision(const fs::path& project) const {
    const auto found = state_->catalog.find(project);
    return found == state_->catalog.end() || !found->second.error.empty() ? std::string{} : found->second.revision;
}
size_t DotnetProjects::unevaluated() const { return state_->unevaluated; }
Json DotnetProjects::status() const {
    Json::Array projects;
    Paths active(state_->active.begin(), state_->active.end());
    for (const auto& [path, project] : state_->catalog) {
        Json::Object item{{"path", utf8_path(path)}, {"repository", utf8_path(project.repository)},
            {"sdk", project.sdk}, {"state", !project.error.empty() ? "evaluation_failed" :
                active.contains(path) ? "requested" : "unloaded"}};
        if (!project.error.empty()) item["error"] = project.error;
        if (state_->focus_refresh.contains(path)) item["ownership_refresh_pending"] = true;
        Json::Array references;
        for (const auto& target : project.references) references.emplace_back(utf8_path(target));
        item["references"] = std::move(references);
        projects.emplace_back(std::move(item));
    }
    for (const auto& path : state_->unexamined)
        projects.emplace_back(Json::Object{{"path", utf8_path(path)}, {"state", "discovered"}});
    return Json::Object{{"projects", std::move(projects)}, {"partial", state_->partial || state_->syntax_only},
        {"syntax_only", state_->syntax_only}, {"over_project_budget", state_->over_budget},
        {"requested_projects", static_cast<uint64_t>(state_->active.size())},
        {"unevaluated_projects", static_cast<uint64_t>(state_->unevaluated)},
        {"evaluations_run", static_cast<uint64_t>(state_->evaluations_run)},
        {"evaluations_reused", static_cast<uint64_t>(state_->evaluations_reused)},
        {"evaluation_save_failures", static_cast<uint64_t>(state_->evaluation_save_failures)}};
}

}
