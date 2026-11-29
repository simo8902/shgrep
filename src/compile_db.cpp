#include "compile_db.hpp"
#include "process.hpp"
#include <cwchar>
#include "files.hpp"
#if defined(_WIN32)
#include <windows.h>
#else
#include "native_unicode.hpp"
#include "filesystem_posix.hpp"
#include "process_posix.hpp"
#include "native_io.hpp"
#include <cerrno>
#include <cstdlib>
#include <cstring>
#include <fcntl.h>
#include <sys/stat.h>
#include <unistd.h>
#endif
#include <algorithm>
#include <cctype>
#include <cstdio>
#include <cwctype>
#include <fstream>
#include <iterator>
#include <map>
#include <mutex>
#include <optional>
#include <set>
#include <stdexcept>
#include <thread>
#include <utility>
#include <vector>

namespace shgrep {
namespace {
namespace fs = std::filesystem;
using Clock = std::chrono::steady_clock;
using J = Json;

constexpr auto kRescan = std::chrono::seconds(10);
constexpr auto kFallbackRescan = std::chrono::seconds(60);
constexpr int kScanDepth = 5;
constexpr size_t kScanFolders = 20000;
constexpr size_t kFallbackIncludes = 1024;
constexpr size_t kProjectBytes = 16u << 20;
constexpr auto kConfigureTimeout = std::chrono::minutes(15);
constexpr uint64_t kSeed = 14695981039346656037ull;

#if defined(_WIN32)
struct Handle {
    HANDLE h = nullptr;
    Handle() = default;
    explicit Handle(HANDLE value) : h(value) {}
    ~Handle() { reset(); }
    Handle(const Handle&) = delete;
    Handle& operator=(const Handle&) = delete;
    void reset(HANDLE value = nullptr) {
        if (h && h != INVALID_HANDLE_VALUE) CloseHandle(h);
        h = value;
    }
    bool valid() const { return h && h != INVALID_HANDLE_VALUE; }
};
#endif

std::string utf8(const std::wstring& s) {
#if defined(__linux__)
    return unicode::utf8(s);
#else

    if (s.empty()) return {};
    const int n = WideCharToMultiByte(CP_UTF8, 0, s.data(), static_cast<int>(s.size()), nullptr, 0, nullptr, nullptr);
    std::string out(static_cast<size_t>(n), 0);
    WideCharToMultiByte(CP_UTF8, 0, s.data(), static_cast<int>(s.size()), out.data(), n, nullptr, nullptr);
    return out;
#endif
}
std::wstring wide(const std::string& s) {
#if defined(__linux__)
    return unicode::wide(s);
#else

    if (s.empty()) return {};
    const int n = MultiByteToWideChar(CP_UTF8, 0, s.data(), static_cast<int>(s.size()), nullptr, 0);
    std::wstring out(static_cast<size_t>(n), 0);
    MultiByteToWideChar(CP_UTF8, 0, s.data(), static_cast<int>(s.size()), out.data(), n);
    return out;
#endif
}
std::wstring lower(std::wstring s) {
    std::transform(s.begin(), s.end(), s.begin(), [](wchar_t c) { return static_cast<wchar_t>(std::towlower(c)); });
    return s;
}
std::wstring path_text(const fs::path& path) {
#if defined(__linux__)
    return unicode::wide(path.native());
#else
    return path.wstring();
#endif
}

std::wstring path_key(const fs::path& path) {
#if defined(__linux__)
    return path_text(path);
#else
    return lower(path_text(path));
#endif
}
std::string lower_ascii(std::string s) {
    std::transform(s.begin(), s.end(), s.begin(), [](unsigned char c) { return static_cast<char>(std::tolower(c)); });
    return s;
}
// Paths handed to cmake, clangd and status output carry no \\?\ prefix.
fs::path plain(const fs::path& path) {
#if defined(__linux__)
    return path;
#else

    const std::wstring p = path.wstring();
    if (p.starts_with(L"\\\\?\\UNC\\")) return fs::path(L"\\\\" + p.substr(8));
    if (p.starts_with(L"\\\\?\\")) return fs::path(p.substr(4));
    return path;
#endif
}
fs::path extended(const fs::path& path) {
#if defined(__linux__)
    return path;
#else

    const std::wstring p = path.wstring();
    if (p.starts_with(L"\\\\?\\")) return p;
    if (p.starts_with(L"\\\\")) return L"\\\\?\\UNC\\" + p.substr(2);
    return L"\\\\?\\" + p;
#endif
}
uint64_t mix(uint64_t h, std::string_view s) {
    for (unsigned char c : s) { h ^= c; h *= 1099511628211ull; }
    h ^= 0xff; h *= 1099511628211ull;
    return h;
}
std::string hex(uint64_t v) {
    char buffer[17];
    std::snprintf(buffer, sizeof buffer, "%016llx", static_cast<unsigned long long>(v));
    return buffer;
}

struct Stamp { uint64_t size = 0, time = 0; bool exists = false; };
Stamp stamp(const fs::path& path) {
#if defined(__linux__)
    struct stat data{};
    if (lstat(path.c_str(), &data) != 0 || !S_ISREG(data.st_mode) || data.st_size < 0) return {};
    return {static_cast<uint64_t>(data.st_size),
        static_cast<uint64_t>(data.st_mtim.tv_sec) * 1000000000ull +
        static_cast<uint64_t>(data.st_mtim.tv_nsec), true};
#else

    WIN32_FILE_ATTRIBUTE_DATA data{};
    if (!GetFileAttributesExW(extended(path).c_str(), GetFileExInfoStandard, &data) ||
        (data.dwFileAttributes & FILE_ATTRIBUTE_DIRECTORY)) return {};
    return {(static_cast<uint64_t>(data.nFileSizeHigh) << 32) | data.nFileSizeLow,
            (static_cast<uint64_t>(data.ftLastWriteTime.dwHighDateTime) << 32) | data.ftLastWriteTime.dwLowDateTime, true};
#endif
}
// Names, sizes and write times of build inputs; any edit, addition or removal changes it.
std::string inputs_fingerprint(const std::vector<fs::path>& files) {
    uint64_t h = kSeed;
    for (const auto& file : files) {
        const Stamp s = stamp(file);
        h = mix(h, utf8(path_key(file)));
        h = mix(h, std::to_string(s.size) + ":" + std::to_string(s.time));
    }
    return hex(h);
}
std::string read_text(const fs::path& path, size_t limit = 4096) {
#if defined(__linux__)
    try {
        posix_fs::Descriptor file(open(path.c_str(), O_RDONLY | O_NOFOLLOW | O_NONBLOCK | O_CLOEXEC));
        if (file.value < 0) return {};
        return posix_fs::read_all(file.value, limit);
    } catch (const std::runtime_error&) { return {}; }
#else
    std::ifstream in(extended(path), std::ios::binary);
    if (!in) return {};
    std::string text;
    text.resize(limit + 1);
    in.read(text.data(), static_cast<std::streamsize>(text.size()));
    text.resize(static_cast<size_t>(in.gcount()));
    if (text.size() > limit) return {};
    return text;
#endif
}
// SAFETY: every file and folder shgrep makes below <root>\.shgrep\lsp-state\cpp goes through files.cpp's metadata
//   writers (write_workspace_metadata and its siblings): root checks, no-link traversal from the root's handle and
//   atomic replacement, so a junction at .shgrep or below cannot redirect them outside the root.

// The request's deadline (request_deadline) and cancellation, which bound waits and scans here.
struct Budget {
    Clock::time_point deadline;
    const std::shared_ptr<std::atomic_bool>& cancelled;
    void check() const {
        if (cancelled && cancelled->load()) throw std::runtime_error("C++ compile setup cancelled");
        if (Clock::now() >= deadline) throw std::runtime_error("C++ compile setup timed out");
    }
};

// Windows compilation databases use CRT quoting: backslashes are special only before a double quote.
J::Array command_arguments(std::string_view command) {
#if defined(__linux__)
    // Compilation databases contain quoted argv, never shell expansion.
    J::Array result;
    std::string argument;
    char quote = 0;
    bool started = false;
    for (size_t at = 0; at < command.size(); ++at) {
        const char c = command[at];
        if (!quote && (c == ' ' || c == '\t' || c == '\r' || c == '\n')) {
            if (started) { result.emplace_back(std::move(argument)); argument.clear(); started = false; }
            continue;
        }
        if (c == '\\' && quote != '\'') {
            if (++at == command.size()) throw std::runtime_error("trailing escape in compile database command");
            const char next = command[at];
            if (!quote || next == '"' || next == '\\' || next == '$' || next == '`' || next == '\n') {
                if (next != '\n') { argument += next; started = true; }
            } else { argument += c; argument += next; started = true; }
        } else if ((c == '"' || c == '\'') && (!quote || quote == c)) {
            quote = quote ? 0 : c;
            started = true;
        } else { argument += c; started = true; }
    }
    if (quote) throw std::runtime_error("unterminated quote in compile database command");
    if (started) result.emplace_back(std::move(argument));
    return result;
#else

    J::Array result;
    size_t p = 0;
    while (p < command.size()) {
        while (p < command.size() && (command[p] == ' ' || command[p] == '\t')) ++p;
        if (p == command.size()) break;
        std::string argument;
        bool quoted = false;
        while (p < command.size() && (quoted || (command[p] != ' ' && command[p] != '\t'))) {
            size_t slashes = 0;
            while (p < command.size() && command[p] == '\\') { ++slashes; ++p; }
            if (p < command.size() && command[p] == '"') {
                argument.append(slashes / 2, '\\');
                if (slashes % 2) { argument.push_back('"'); ++p; }
                else if (quoted && p + 1 < command.size() && command[p + 1] == '"') {
                    argument.push_back('"'); p += 2;
                } else { quoted = !quoted; ++p; }
            } else {
                argument.append(slashes, '\\');
                if (p < command.size() && (quoted || (command[p] != ' ' && command[p] != '\t')))
                    argument.push_back(command[p++]);
                else break;
            }
        }
        result.emplace_back(std::move(argument));
    }
    return result;

#endif
}
struct CompilePathLess {
    bool operator()(const std::wstring& a, const std::wstring& b) const {
#if defined(__linux__)
        return a < b;
#else
        return CompareStringOrdinal(a.data(), static_cast<int>(a.size()), b.data(), static_cast<int>(b.size()), TRUE) == CSTR_LESS_THAN;
#endif
    }
};
// One compilation database's commands for files inside the configured roots.
struct FilteredDatabase {
    fs::path database;      // where the commands came from
    J::Array entries;       // kept commands, with an absolute directory and file
    uint64_t dropped = 0;   // commands naming a file outside the roots
    uint64_t duplicates = 0;
    std::string error;      // why the database cannot be used, when it cannot
};
std::wstring directory_key(const fs::path& path) {
    std::wstring key = path_key(path);
    while (key.size() > 1 && (key.back() == L'\\' || key.back() == L'/')) key.pop_back();
    return key;
}
bool under_roots(const std::wstring& file, const std::vector<std::wstring>& roots) {
    for (const auto& root : roots) {
        if (file == root) return true;
        if (file.size() <= root.size() || file.compare(0, root.size(), root) != 0) continue;
        const wchar_t next = file[root.size()];
        if (next == L'\\' || next == L'/') return true;
    }
    return false;
}
// CONTRACT: a command is kept only when it names a file inside the roots. A command for code the request cannot read is
//   not a capability, it is index time, so it is dropped and counted. Kept commands carry an absolute directory and
//   file, and one command per file survives.
FilteredDatabase filter_database(const fs::path& database, const std::vector<std::wstring>& roots, const Budget& budget) {
    FilteredDatabase result;
    result.database = database;
    constexpr size_t database_bytes = 256u << 20;
    const Stamp size = stamp(database);
    if (!size.exists) { result.error = "compile database is gone"; return result; }
    if (size.size > database_bytes) { result.error = "compile database is larger than 256 MiB"; return result; }
    const std::string bytes = read_text(database, static_cast<size_t>(size.size));
    if (bytes.empty()) { result.error = "compile database cannot be read"; return result; }
    const J parsed = J::parse(bytes);
    if (!std::holds_alternative<J::Array>(parsed.value)) { result.error = "compile database is not an array"; return result; }
    std::set<std::wstring, CompilePathLess> seen;
    for (const auto& entry : parsed.array()) {
        budget.check();
        auto fields = entry.object();
        const auto directory_it = fields.find("directory"), file_it = fields.find("file");
        if (directory_it == fields.end() || file_it == fields.end()) {
            result.error = "a command has no directory or file";
            return result;
        }
        fs::path directory = fs::u8path(directory_it->second.string());
        fs::path file = fs::u8path(file_it->second.string());
        if (directory.empty() || file.empty()) { result.error = "a command has an empty directory or file"; return result; }
        if (directory.is_relative()) directory = database.parent_path() / directory;
        directory = plain(directory).lexically_normal();
        if (file.is_relative()) file = directory / file;
        file = plain(file).lexically_normal();
        const auto args = fields.find("arguments"), command = fields.find("command");
        if (args == fields.end() && command == fields.end()) {
            result.error = "a command has no arguments or command";
            return result;
        }
        if (args != fields.end()) {
            if (args->second.array().empty()) { result.error = "a command has empty arguments"; return result; }
            for (const auto& argument : args->second.array()) (void)argument.string();
        } else if (command->second.string().empty()) { result.error = "a command is empty"; return result; }
        if (!under_roots(path_key(file), roots)) { ++result.dropped; continue; }
        if (!seen.insert(path_key(file)).second) { ++result.duplicates; continue; }
        if (seen.size() > 1000000) { result.error = "the database has more than one million files"; return result; }
        fields["directory"] = utf8(path_text(directory));
        fields["file"] = utf8(path_text(file));
        result.entries.push_back(std::move(fields));
    }
    return result;
}
// CONTRACT: a root has one database, and each file inside the roots has one command. The workspace's own
//   compile_commands.json wins the files it names, then the newest database naming the rest, so two builds of one tree
//   never become two entries for one file. Commands for files outside the roots are dropped and counted: an index of
//   code the request cannot read is only cost. A database that cannot be parsed is reported and skipped, not fatal.
struct ResolvedDatabase {
    J::Array entries;       // one command per file inside the roots, in path order
    fs::path single;        // the workspace database covering the most in-root files, for --read-only
    uint64_t dropped = 0;   // commands naming a file outside the roots
    uint64_t conflicts = 0; // commands for a file another database already covered
};
ResolvedDatabase resolve_database(const fs::path& root, const std::vector<fs::path>& databases,
                                  const std::vector<std::wstring>& roots, const Budget& budget, J::Array& sources) {
    ResolvedDatabase result;
    const std::wstring root_database = path_key(root / L"compile_commands.json");
    struct Candidate { fs::path path; FilteredDatabase filtered; uint64_t written = 0; };
    std::vector<Candidate> candidates;
    size_t single_files = 0;
    uint64_t single_written = 0;
    for (const auto& database : databases) {
        budget.check();
        Candidate candidate{database, filter_database(database, roots, budget), stamp(database).time};
        J::Object row{{"path", utf8(path_text(database))},
                      {"files", static_cast<uint64_t>(candidate.filtered.entries.size())},
                      {"outside", candidate.filtered.dropped}};
        if (!candidate.filtered.error.empty()) row["error"] = candidate.filtered.error;
        sources.push_back(std::move(row));
        if (!candidate.filtered.error.empty() || candidate.filtered.entries.empty()) continue;
        const size_t files = candidate.filtered.entries.size();
        if (result.single.empty() || files > single_files || (files == single_files && candidate.written > single_written)) {
            result.single = database;
            single_files = files;
            single_written = candidate.written;
        }
        candidates.push_back(std::move(candidate));
    }
    if (candidates.empty()) return result;
    std::stable_sort(candidates.begin(), candidates.end(), [&](const Candidate& a, const Candidate& b) {
        const bool ar = path_key(a.path) == root_database, br = path_key(b.path) == root_database;
        if (ar != br) return ar;
        if (a.written != b.written) return a.written > b.written;
        return path_key(a.path) < path_key(b.path);
    });
    std::map<std::wstring, J::Object, CompilePathLess> chosen;
    for (const auto& candidate : candidates) {
        budget.check();
        result.dropped += candidate.filtered.dropped;
        for (const auto& entry : candidate.filtered.entries) {
            auto fields = entry.object();
            const std::string file = fields.at("file").string();
            if (!chosen.emplace(path_key(fs::u8path(file)), std::move(fields)).second) ++result.conflicts;
        }
    }
    for (auto& [key, entry] : chosen) {
        (void)key;
        result.entries.push_back(std::move(entry));
    }
    return result;
}
struct MaterializedDatabase {
    fs::path path;        // the file clangd is told to use
    std::string digest;   // content identity of the resolved commands
    uint64_t kept = 0;
};
// CONTRACT: whatever produced the commands, clangd gets one file at one path, <root>/.shgrep/lsp-state/cpp/
//   compile_commands.json. A stable path keeps clangd's project shards (.cache/clangd/index) in one place when the
//   workspace switches from an existing database to a configured or generated one, and the digest makes a rewrite with
//   unchanged flags a no-op, so the index outlives a build. When the file cannot be written, clangd reads the workspace
//   database `fallback` names instead and the status says why.
MaterializedDatabase materialize_database(const fs::path& base, const J::Array& entries, const fs::path& fallback,
                                          const SearchContext& context, J::Object& status) {
    MaterializedDatabase result;
    result.kept = entries.size();
    if (entries.empty()) return result;
    const std::string body = J(entries).dump();
    result.digest = hex(mix(kSeed, body));
    const fs::path target = base / L"compile_commands.json";
    if (read_text(base / L"compile_commands.digest", result.digest.size()) == result.digest &&
        read_text(target, body.size()) == body) {
        result.path = target;
        return result;
    }
    try {
        write_workspace_metadata(context, target, body);
        write_workspace_metadata(context, base / L"compile_commands.digest", result.digest);
        result.path = target;
    } catch (const std::exception& e) {
        // A read-only mount or a filesystem without RENAME_NOREPLACE: clangd reads the workspace's own file.
        status["storage"] = std::string("not materialized (") + e.what() + "); clangd reads " + utf8(path_text(fallback));
        result.path = fallback;
    }
    return result;
}

// Bounded structural walk for build metadata. Unlike source walks it enters .gitignore'd build folders, because
// that is where compile_commands.json lives.
struct Layout { std::vector<fs::path> databases, cmake_inputs, projects; };
bool skipped_folder(const std::wstring& name) {
    static const std::set<std::wstring> names{L".git", L".hg", L".svn", L".shgrep", L".vs", L".vscode", L".idea",
                                              L".cache", L".tgrep", L".serena", L"node_modules", L"__pycache__"};
    return names.contains(lower(name));
}
void scan_folder(const fs::path& folder, int depth, bool build_tree, Layout& layout, size_t& folders,
                 const Budget& budget) {
#if defined(__linux__)
    // Relative descriptors prevent entering a replaced directory through a link.
    posix_fs::Descriptor root;
    try { root = posix_fs::open_directory(folder); }
    catch (const std::runtime_error&) { return; }
    const auto walk = [&](auto&& self, int directory, const fs::path& path, int level, bool built) -> void {
        budget.check();
        if (++folders > kScanFolders) return;
        std::vector<posix_fs::Entry> entries;
        try { entries = posix_fs::entries(directory, [&] { budget.check(); }); }
        catch (const std::runtime_error&) { budget.check(); return; }
        built = built || std::any_of(entries.begin(), entries.end(), [](const auto& entry) {
            return entry.metadata.regular() && entry.name == "CMakeCache.txt";
        });
        std::vector<std::string> children;
        for (const auto& entry : entries) {
            budget.check();
            if (entry.metadata.link()) continue;
            try { (void)unicode::decode(entry.name); }
            catch (const std::runtime_error&) { continue; }
            const fs::path child = path / entry.name;
            if (entry.metadata.directory()) {
                if (level >= kScanDepth || skipped_folder(wide(entry.name))) continue;
                children.push_back(entry.name);
            } else if (entry.metadata.regular()) {
                if (entry.name == "compile_commands.json") layout.databases.push_back(child);
                else if (built) continue;
                else if (entry.name == "CMakeLists.txt" || entry.name == "CMakePresets.json" ||
                    entry.name == "CMakeUserPresets.json" || entry.name.ends_with(".cmake"))
                    layout.cmake_inputs.push_back(child);
                else if (entry.name.ends_with(".vcxproj")) layout.projects.push_back(child);
            }
        }
        // Collect this folder's metadata before spending the budget in children.
        for (const auto& name : children) {
            budget.check();
            if (folders >= kScanFolders) break;
            posix_fs::Descriptor sub;
            try { sub = posix_fs::child_directory(directory, name); }
            catch (const std::runtime_error&) { continue; }
            self(self, sub.value, path / name, level + 1, built);
        }
    };
    walk(walk, root.value, folder, depth, build_tree);
#else

    budget.check();
    if (++folders > kScanFolders) return;
    WIN32_FIND_DATAW data;
    HANDLE find = FindFirstFileExW(extended(folder / L"*").c_str(), FindExInfoBasic, &data, FindExSearchNameMatch,
                                   nullptr, FIND_FIRST_EX_LARGE_FETCH);
    if (find == INVALID_HANDLE_VALUE) return;
    std::vector<std::pair<std::wstring, bool>> entries;
    do {
        const std::wstring name = data.cFileName;
        if (name == L"." || name == L"..") continue;
        if (data.dwFileAttributes & FILE_ATTRIBUTE_REPARSE_POINT) continue;  // SAFETY: links are never followed
        entries.emplace_back(name, (data.dwFileAttributes & FILE_ATTRIBUTE_DIRECTORY) != 0);
    } while (FindNextFileW(find, &data));
    FindClose(find);
    // CONTRACT: a CMake build tree (CMakeCache.txt) contributes its compile_commands.json only. Its generated
    //   .cmake files and .vcxproj files change on every build and must not trigger a reconfigure.
    build_tree = build_tree || std::any_of(entries.begin(), entries.end(), [](const auto& entry) {
        return !entry.second && lower(entry.first) == L"cmakecache.txt";
    });
    std::vector<fs::path> children;
    for (const auto& [name, directory] : entries) {
        if (directory) {
            if (depth < kScanDepth && !skipped_folder(name)) children.push_back(folder / name);
            continue;
        }
        const std::wstring n = lower(name);
        if (n == L"compile_commands.json") layout.databases.push_back(folder / name);
        else if (build_tree) continue;
        else if (n == L"cmakelists.txt" || n == L"cmakepresets.json" || n == L"cmakeuserpresets.json" ||
                 (n.size() > 6 && n.ends_with(L".cmake"))) layout.cmake_inputs.push_back(folder / name);
        else if (n.ends_with(L".vcxproj")) layout.projects.push_back(folder / name);
    }
    for (const auto& child : children) scan_folder(child, depth + 1, build_tree, layout, folders, budget);

#endif
}

#if defined(_WIN32)
Handle null_device(bool write) {
    SECURITY_ATTRIBUTES security{sizeof(SECURITY_ATTRIBUTES), nullptr, TRUE};
    return Handle(CreateFileW(L"NUL", write ? GENERIC_WRITE : GENERIC_READ, FILE_SHARE_READ | FILE_SHARE_WRITE,
                              &security, OPEN_EXISTING, 0, nullptr));
}
fs::path system_folder() {
    wchar_t buffer[MAX_PATH];
    const UINT n = GetSystemDirectoryW(buffer, MAX_PATH);
    return n && n < MAX_PATH ? fs::path(std::wstring(buffer, n)) : fs::path(L"C:\\Windows\\System32");
}
// SAFETY: the child inherits only its standard handles and dies with its job object when shgrep exits.
bool launch(std::wstring command, HANDLE output, HANDLE error, const fs::path& folder, Handle& process, Handle& job,
            std::string& problem, void* environment = nullptr) {
    Handle input = null_device(false);
    if (!input.valid()) { problem = "cannot open NUL"; return false; }
    job.reset(CreateJobObjectW(nullptr, nullptr));
    if (!job.h) { problem = "cannot create a process job"; return false; }
    JOBOBJECT_EXTENDED_LIMIT_INFORMATION limits{};
    limits.BasicLimitInformation.LimitFlags = JOB_OBJECT_LIMIT_KILL_ON_JOB_CLOSE;
    if (!SetInformationJobObject(job.h, JobObjectExtendedLimitInformation, &limits, sizeof(limits))) {
        problem = "cannot configure a process job"; return false;
    }
    SIZE_T bytes = 0;
    InitializeProcThreadAttributeList(nullptr, 1, 0, &bytes);
    std::vector<unsigned char> storage(bytes);
    auto* attributes = reinterpret_cast<LPPROC_THREAD_ATTRIBUTE_LIST>(storage.data());
    if (!InitializeProcThreadAttributeList(attributes, 1, 0, &bytes)) { problem = "cannot prepare process attributes"; return false; }
    HANDLE inherited[3]{input.h, output, error};
    const size_t count = output == error ? 2 : 3;
    if (!UpdateProcThreadAttribute(attributes, 0, PROC_THREAD_ATTRIBUTE_HANDLE_LIST, inherited, count * sizeof(HANDLE),
                                   nullptr, nullptr)) {
        DeleteProcThreadAttributeList(attributes);
        problem = "cannot isolate child handles"; return false;
    }
    STARTUPINFOEXW startup{};
    startup.StartupInfo.cb = sizeof(startup);
    startup.StartupInfo.dwFlags = STARTF_USESTDHANDLES;
    startup.StartupInfo.hStdInput = input.h;
    startup.StartupInfo.hStdOutput = output;
    startup.StartupInfo.hStdError = error;
    startup.lpAttributeList = attributes;
    PROCESS_INFORMATION info{};
    const BOOL created = CreateProcessW(nullptr, command.data(), nullptr, nullptr, TRUE,
        CREATE_NO_WINDOW | CREATE_SUSPENDED | EXTENDED_STARTUPINFO_PRESENT | CREATE_UNICODE_ENVIRONMENT, environment, folder.c_str(), &startup.StartupInfo, &info);
    const DWORD code = GetLastError();
    DeleteProcThreadAttributeList(attributes);
    if (!created) { problem = "cannot start process (Windows error " + std::to_string(code) + ")"; return false; }
    process.reset(info.hProcess);
    Handle thread(info.hThread);
    if (!AssignProcessToJobObject(job.h, process.h)) {
        TerminateProcess(process.h, 1);
        problem = "cannot assign process to its job"; return false;
    }
    if (ResumeThread(thread.h) == static_cast<DWORD>(-1)) {
        problem = "cannot resume process (Windows error " + std::to_string(GetLastError()) + ")";
        TerminateJobObject(job.h, 1);
        return false;
    }
    return true;
}
std::optional<std::string> run_capture(const std::wstring& command, std::chrono::milliseconds timeout) {
    SECURITY_ATTRIBUTES security{sizeof(SECURITY_ATTRIBUTES), nullptr, TRUE};
    HANDLE r = nullptr, w = nullptr;
    if (!CreatePipe(&r, &w, &security, 0)) return std::nullopt;
    Handle read(r), write(w), error = null_device(true);
    if (!SetHandleInformation(read.h, HANDLE_FLAG_INHERIT, 0) || !error.valid()) return std::nullopt;
    Handle process, job;
    std::string problem;
    if (!launch(command, write.h, error.h, system_folder(), process, job, problem)) return std::nullopt;
    write.reset();
    const auto deadline = Clock::now() + timeout;
    std::string out;
    char buffer[4096];
    for (;;) {
        DWORD available = 0;
        if (!PeekNamedPipe(read.h, nullptr, 0, nullptr, &available, nullptr)) break;  // writer closed: finished
        if (available) {
            DWORD got = 0;
            if (!ReadFile(read.h, buffer, std::min<DWORD>(available, sizeof buffer), &got, nullptr) || !got) break;
            out.append(buffer, got);
            if (out.size() > (1u << 20)) return std::nullopt;
            continue;
        }
        if (Clock::now() >= deadline) return std::nullopt;
        WaitForSingleObject(process.h, 20);
    }
    return out;
}

#endif

// The CMake configure needs MSVC's environment; Visual Studio ships cmake.exe and ninja.exe with its C++ CMake tools.
struct Toolchain { fs::path vcvars, cmake, ninja; std::string problem; };
fs::path on_path(const wchar_t* name) {
#if defined(__linux__)
    const std::string file = utf8(name);
    const char* configured = std::getenv("PATH");
    const std::string search = configured ? configured : "/usr/bin:/bin";
    for (size_t begin = 0;;) {
        const size_t end = search.find(':', begin);
        const std::string part = search.substr(begin, end == std::string::npos ? end : end - begin);
        const auto candidate = fs::absolute((part.empty() ? fs::path(".") : fs::path(part)) / file).lexically_normal();
        struct stat data{};
        if (stat(candidate.c_str(), &data) == 0 && S_ISREG(data.st_mode) && access(candidate.c_str(), X_OK) == 0)
            return candidate;
        if (end == std::string::npos) break;
        begin = end + 1;
    }
    return {};
#else

    wchar_t buffer[MAX_PATH];
    const DWORD n = SearchPathW(nullptr, name, nullptr, MAX_PATH, buffer, nullptr);
    return n && n < MAX_PATH ? fs::path(std::wstring(buffer, n)) : fs::path{};

#endif
}
Toolchain find_toolchain() {
#if defined(__linux__)
    Toolchain tools;
    tools.cmake = on_path(L"cmake");
    tools.ninja = on_path(L"ninja");
    if (tools.cmake.empty()) tools.problem = "cmake not found on PATH";
    else if (tools.ninja.empty()) tools.problem = "ninja not found on PATH";
    return tools;
#else

    Toolchain tools;
    wchar_t base[MAX_PATH];
    const DWORD n = GetEnvironmentVariableW(L"ProgramFiles(x86)", base, MAX_PATH);
    const fs::path vswhere = n && n < MAX_PATH
        ? fs::path(std::wstring(base, n)) / L"Microsoft Visual Studio" / L"Installer" / L"vswhere.exe" : fs::path{};
    if (vswhere.empty() || !stamp(vswhere).exists) { tools.problem = "Visual Studio (vswhere.exe) not found"; return tools; }
    const auto found = run_capture(L"\"" + vswhere.wstring() + L"\" -latest -products * -requires "
        L"Microsoft.VisualStudio.Component.VC.Tools.x86.x64 -property installationPath -utf8", std::chrono::seconds(30));
    std::string install = found ? *found : "";
    while (!install.empty() && std::isspace(static_cast<unsigned char>(install.back()))) install.pop_back();
    if (const size_t line = install.find_first_of("\r\n"); line != std::string::npos) install.resize(line);
    if (install.empty()) { tools.problem = "no Visual Studio installation with the x64 C++ tools"; return tools; }
    const fs::path root = wide(install);
    tools.vcvars = root / L"VC" / L"Auxiliary" / L"Build" / L"vcvars64.bat";
    const fs::path bundled = root / L"Common7" / L"IDE" / L"CommonExtensions" / L"Microsoft" / L"CMake";
    tools.cmake = bundled / L"CMake" / L"bin" / L"cmake.exe";
    tools.ninja = bundled / L"Ninja" / L"ninja.exe";
    if (!stamp(tools.cmake).exists) tools.cmake = on_path(L"cmake.exe");
    if (!stamp(tools.ninja).exists) tools.ninja = on_path(L"ninja.exe");
    if (!stamp(tools.vcvars).exists) tools.problem = "vcvars64.bat not found in " + install;
    else if (tools.cmake.empty()) tools.problem = "cmake.exe not found (install Visual Studio's C++ CMake tools)";
    else if (tools.ninja.empty()) tools.problem = "ninja.exe not found (install Visual Studio's C++ CMake tools)";
    return tools;

#endif
}
const Toolchain& toolchain() {
    static const Toolchain tools = find_toolchain();
    return tools;
}
// COMPAT: a quoted argument ending in a backslash would escape its closing quote.
std::wstring argument(const fs::path& path) {
    std::wstring value = path.wstring();
    if (value.ends_with(L"\\")) value += L".";
    return value;
}

struct Fallback { std::vector<std::string> flags, sources; };  // fallback include flags and the files they serve
struct RootState {
    std::timed_mutex mutex;  // timed, so a request gives up waiting for another request's scan (Budget)
    Clock::time_point scanned{}, flags_time{};
    bool cached_ready = false, flags_ready = false, cmake_running = false;
    CompileSetup cached;
    Fallback fallback;
    std::string cmake_note;
    Clock::time_point cmake_retry{};
    std::thread worker;
#if defined(_WIN32)
    HANDLE job = nullptr;  // the running configure, so shutdown can end it
#endif
    std::atomic_bool stopping{false};
};
struct Registry {
    std::mutex mutex;
    std::map<std::wstring, std::shared_ptr<RootState>> roots;
    ~Registry() {
        for (auto& [key, state] : roots) {
            (void)key;
            state->stopping = true;
#if defined(_WIN32)
            { std::lock_guard lock(state->mutex); if (state->job) TerminateJobObject(state->job, 1); }
#endif
            if (state->worker.joinable()) state->worker.join();
        }
    }
};
Registry& registry() {
    static Registry instance;
    return instance;
}

// `context` is the server's copy: this runs on a background thread after the request returned.
void configure(const std::shared_ptr<RootState>& state, const fs::path& root, const std::string& inputs,
               const SearchContext& context) {
    const fs::path base = root / L".shgrep" / L"lsp-state" / L"cpp";
    const fs::path out = base / L"cmake";
    const Toolchain& tools = toolchain();
    std::string note;
    bool ok = false, configure_error = false;
#if defined(__linux__)
    try {
        create_workspace_metadata_directory(context, out);
        posix_fs::Descriptor log(create_workspace_metadata_log(context, base / "cmake.log"));
        if (!state->stopping) {
            PosixProcess process({tools.cmake.native(), "-S", root.native(), "-B", out.native(),
                "-G", "Ninja", "-DCMAKE_MAKE_PROGRAM=" + tools.ninja.native(),
                "-DCMAKE_EXPORT_COMPILE_COMMANDS=ON", "-DCMAKE_BUILD_TYPE=Debug",
                "-DFETCHCONTENT_FULLY_DISCONNECTED=ON", "-DVCPKG_MANIFEST_INSTALL=OFF",
                "-DCPM_USE_LOCAL_PACKAGES=ON"}, root, {}, true, log.value);
            process.input.reset();
            const auto deadline = Clock::now() + kConfigureTimeout;
            while (!process.poll()) {
                if (state->stopping) { process.terminate(); break; }
                if (Clock::now() >= deadline) {
                    process.terminate();
                    note = "CMake configure timed out";
                    break;
                }
                std::this_thread::sleep_for(std::chrono::milliseconds(50));
            }
            ok = note.empty() && !state->stopping && process.exit_code() == 0 &&
                stamp(out / "compile_commands.json").exists;
            if (!ok && note.empty()) {
                configure_error = true;
                note = "CMake configure failed; see .shgrep/lsp-state/cpp/cmake.log";
            }
            if (!native_io::flush(log.value) && note.empty()) {
                note = "cannot flush CMake log: " + std::string(std::strerror(errno));
                ok = false;
            }
        }
    } catch (const std::exception& e) { note = e.what(); }
#else
    Handle log;
    // The folders and cmake.log are shgrep's (SAFETY above). CMake then writes its build tree below `out` by path,
    // as any configure of the workspace's CMakeLists.txt runs that workspace's own code.
    try {
        create_workspace_metadata_directory(context, out);
        log.reset(create_workspace_metadata_log(context, base / L"cmake.log"));
    } catch (const std::exception& e) { note = e.what(); }
    if (note.empty()) {
        // cmd /s strips the outer quotes and runs: "vcvars64.bat" >nul && "cmake.exe" -S ... -B ...
        const std::wstring command = L"\"" + (system_folder() / L"cmd.exe").wstring() + L"\" /d /s /c \"\"" +
            tools.vcvars.wstring() + L"\" >nul && \"" + tools.cmake.wstring() + L"\" -S \"" + argument(root) +
            L"\" -B \"" + argument(out) + L"\" -G Ninja \"-DCMAKE_MAKE_PROGRAM=" + tools.ninja.wstring() +
            L"\" -DCMAKE_EXPORT_COMPILE_COMMANDS=ON -DCMAKE_BUILD_TYPE=Debug"
            // SAFETY: no downloads during configure: FetchContent stays offline and vcpkg manifests do not install.
            L" -DFETCHCONTENT_FULLY_DISCONNECTED=ON -DVCPKG_MANIFEST_INSTALL=OFF -DCPM_USE_LOCAL_PACKAGES=ON\"";
        Handle process, job;
        if (!log.valid()) note = "cannot create cmake.log";
        else if (!launch(command, log.h, log.h, root, process, job, note)) {}
        else {
            { std::lock_guard lock(state->mutex); state->job = job.h; }
            const auto deadline = Clock::now() + kConfigureTimeout;
            while (WaitForSingleObject(process.h, 250) == WAIT_TIMEOUT) {
                if (state->stopping) break;
                if (Clock::now() >= deadline) {
                    TerminateJobObject(job.h, 1);
                    note = "CMake configure timed out";
                    break;
                }
            }
            { std::lock_guard lock(state->mutex); state->job = nullptr; }
            DWORD code = 1;
            const bool exited = GetExitCodeProcess(process.h, &code) && code != STILL_ACTIVE;
            ok = note.empty() && exited && code == 0 && stamp(out / L"compile_commands.json").exists;
            if (!ok && note.empty()) {
                configure_error = exited;
                note = "CMake configure failed; see .shgrep/lsp-state/cpp/cmake.log";
            }
        }
    }

#endif
    if (state->stopping) return;
    // Persist deterministic failures only. A timeout gets a process-local retry delay.
    if (ok || configure_error) {
        try {
            write_workspace_metadata(context, base / (ok ? L"cmake.inputs" : L"cmake.failed"),
                                     ok ? inputs : "configure-error:" + inputs);
        } catch (const std::exception& error) {
            if (note.empty()) note = error.what();
        }
    }
    std::lock_guard lock(state->mutex);
    state->cmake_retry = !ok && !configure_error ? Clock::now() + kFallbackRescan : Clock::time_point{};
    state->cmake_running = false;
    state->cmake_note = ok ? "" : note;
    state->cached_ready = false;
}
void start_configure(const std::shared_ptr<RootState>& state, const fs::path& root, const std::string& inputs,
                     const SearchContext& context) {
    const Toolchain& tools = toolchain();
    if (!tools.problem.empty()) { state->cmake_note = "skipped: " + tools.problem; return; }
    if (state->worker.joinable()) state->worker.join();  // the previous run already cleared cmake_running
    state->cmake_running = true;
    state->cmake_note.clear();
    try {
        state->worker = std::thread([state, root, inputs, context] { configure(state, root, inputs, context); });
    } catch (...) {
        state->cmake_running = false;
        throw;
    }
}

// .vcxproj reading: the Debug|x64 ClCompile settings and every ClCompile item. Property sheets and MSBuild
// functions are not evaluated; values that still hold macros are dropped.
size_t find_ci(std::string_view text, std::string_view needle, size_t from = 0) {
    if (needle.empty() || text.size() < needle.size()) return std::string_view::npos;
    for (size_t i = from; i + needle.size() <= text.size(); ++i) {
        size_t k = 0;
        while (k < needle.size() && std::tolower(static_cast<unsigned char>(text[i + k])) ==
                                    std::tolower(static_cast<unsigned char>(needle[k]))) ++k;
        if (k == needle.size()) return i;
    }
    return std::string_view::npos;
}
void replace_ci(std::string& text, std::string_view from, std::string_view to) {
    for (size_t at = find_ci(text, from); at != std::string::npos; at = find_ci(text, from, at + to.size()))
        text.replace(at, from.size(), to);
}
std::string attribute(std::string_view tag, std::string_view name) {
    const std::string key = std::string(name) + "=\"";
    size_t at = find_ci(tag, key);
    if (at == std::string_view::npos) return {};
    at += key.size();
    const size_t end = tag.find('"', at);
    return end == std::string_view::npos ? std::string{} : std::string(tag.substr(at, end - at));
}
std::string element(std::string_view block, std::string_view name) {
    const std::string open = "<" + std::string(name), close = "</" + std::string(name) + ">";
    for (size_t at = block.find(open); at != std::string_view::npos; at = block.find(open, at + open.size())) {
        const size_t after = at + open.size();
        if (after >= block.size() || (block[after] != '>' && block[after] != ' ')) continue;
        const size_t start = block.find('>', after);
        if (start == std::string_view::npos || block[start - 1] == '/') return {};
        const size_t end = block.find(close, start);
        return end == std::string_view::npos ? std::string{} : std::string(block.substr(start + 1, end - start - 1));
    }
    return {};
}
std::string unescape(std::string text) {
    static constexpr std::pair<const char*, const char*> entities[]{
        {"&lt;", "<"}, {"&gt;", ">"}, {"&quot;", "\""}, {"&apos;", "'"}, {"&amp;", "&"}};
    for (const auto& [from, to] : entities) replace_ci(text, from, to);
    return text;
}
std::vector<std::string> split(const std::string& text) {
    std::vector<std::string> parts;
    size_t start = 0;
    for (size_t at = 0; at <= text.size(); ++at) {
        if (at < text.size() && text[at] != ';') continue;
        std::string part = text.substr(start, at - start);
        const auto first = part.find_first_not_of(" \t\r\n"), last = part.find_last_not_of(" \t\r\n");
        if (first != std::string::npos) parts.push_back(part.substr(first, last - first + 1));
        start = at + 1;
    }
    return parts;
}
struct Project {
    std::string folder, root, name;
    std::optional<std::string> expand(std::string value) const {
        replace_ci(value, "$(ProjectDir)", folder + "\\");
        replace_ci(value, "$(MSBuildProjectDirectory)", folder);
        replace_ci(value, "$(MSBuildThisFileDirectory)", folder + "\\");
        replace_ci(value, "$(SolutionDir)", root + "\\");
        replace_ci(value, "$(Platform)", "x64");
        replace_ci(value, "$(Configuration)", "Debug");
        replace_ci(value, "$(ProjectName)", name);
        replace_ci(value, "$(TargetName)", name);
        if (value.empty() || value.find("$(") != std::string::npos || value.find("%(") != std::string::npos) return std::nullopt;
        return value;
    }
    std::string absolute(const std::string& value) const {
        std::string spelling = value;
#if defined(__linux__)
        std::replace(spelling.begin(), spelling.end(), '\\', '/');
        if (spelling.size() > 1 && spelling[1] == ':')
            throw std::runtime_error("Windows drive path in .vcxproj is unavailable on Linux");
#endif
        fs::path path = fs::u8path(spelling);
        if (path.is_relative()) path = fs::u8path(folder) / path;
        return utf8(path_text(path.lexically_normal()));
    }
};
std::string standard(const std::string& value) {
    static const std::map<std::string, std::string> flags{
        {"stdcpp14", "/std:c++14"}, {"stdcpp17", "/std:c++17"}, {"stdcpp20", "/std:c++20"},
        {"stdcpplatest", "/std:c++latest"}, {"stdc11", "/std:c11"}, {"stdc17", "/std:c17"}};
    const auto found = flags.find(lower_ascii(value));
    return found == flags.end() ? std::string{} : found->second;
}
void read_project(const fs::path& path, const fs::path& root, J::Array& entries, std::set<std::wstring>& seen) {
    std::string text = read_text(path, kProjectBytes);
    if (text.starts_with("\xEF\xBB\xBF")) text.erase(0, 3);
    if (text.empty()) return;
    const Project project{utf8(path_text(path.parent_path())), utf8(path_text(root)), utf8(path_text(path.stem()))};
    std::string settings;
    int best = -1;
    for (size_t at = text.find("<ItemDefinitionGroup"); at != std::string::npos; at = text.find("<ItemDefinitionGroup", at + 1)) {
        const size_t open = text.find('>', at), close = text.find("</ItemDefinitionGroup>", at);
        if (open == std::string::npos || close == std::string::npos || close < open) break;
        const std::string condition = attribute(std::string_view(text).substr(at, open - at), "Condition");
        const int rank = condition.find("Debug|x64") != std::string::npos ? 3
                       : condition.find("|x64") != std::string::npos ? 2 : condition.empty() ? 1 : 0;
        if (rank > best) { best = rank; settings = element(std::string_view(text).substr(at, close - at + 22), "ClCompile"); }
    }
    std::vector<std::string> includes, defines;
    for (const auto& part : split(unescape(element(settings, "AdditionalIncludeDirectories"))))
        if (auto value = project.expand(part)) includes.push_back(project.absolute(*value));
    for (const auto& part : split(unescape(element(settings, "PreprocessorDefinitions"))))
        if (auto value = project.expand(part)) defines.push_back(*value);
    const std::string cpp_standard = standard(element(settings, "LanguageStandard"));
    const std::string c_standard = standard(element(settings, "LanguageStandard_C"));
    static const std::set<std::string> sources{".c", ".cc", ".cpp", ".cxx", ".c++"};
    const std::string marker = "<ClCompile Include=\"";
    for (size_t at = text.find(marker); at != std::string::npos; at = text.find(marker, at)) {
        at += marker.size();
        const size_t end = text.find('"', at);
        if (end == std::string::npos) break;
        const auto value = project.expand(unescape(text.substr(at, end - at)));
        at = end;
        if (!value || value->find_first_of("*?") != std::string::npos) continue;
        const std::string file = project.absolute(*value);
        const std::string extension = lower_ascii(utf8(path_text(fs::u8path(file).extension())));
        if (!sources.contains(extension) || !seen.insert(path_key(fs::u8path(file))).second) continue;
        const bool c = extension == ".c";
        J::Array arguments{"cl.exe", "/nologo", "/EHsc", c ? "/TC" : "/TP"};
        const std::string& language = c ? c_standard : cpp_standard;
        if (!language.empty()) arguments.push_back(language);
        for (const auto& include : includes) arguments.push_back("/I" + include);
        for (const auto& define : defines) arguments.push_back("/D" + define);
        arguments.push_back("/c");
        arguments.push_back(file);
        entries.push_back(J::Object{{"directory", project.folder}, {"file", file}, {"arguments", std::move(arguments)}});
    }
}
fs::path project_database(const fs::path& base, const fs::path& root, const std::vector<fs::path>& projects,
                          const SearchContext& context, const Budget& budget) {
    const fs::path out = base / L"vcxproj", database = out / L"compile_commands.json";
    const std::string inputs = inputs_fingerprint(projects);
    if (stamp(database).exists && read_text(base / L"vcxproj.inputs") == inputs) return database;
    J::Array entries;
    std::set<std::wstring> seen;
    for (const auto& project : projects) {
        budget.check();
        read_project(project, root, entries, seen);
    }
    if (entries.empty()) throw std::runtime_error("the .vcxproj files list no C/C++ sources");
    write_workspace_metadata(context, database, J(std::move(entries)).dump());
    write_workspace_metadata(context, base / L"vcxproj.inputs", inputs);
    return database;
}

// Last resort: every folder holding a header, plus its parents up to the root, so "x.h" and "dir/x.h" resolve.
// The sources are listed too, so clangd's background index covers the workspace without a real database.
Fallback scan_fallback(const fs::path& root, const SearchContext& context, const Budget& budget) {
    static const std::set<std::string> header_types{".h", ".hh", ".hpp", ".hxx", ".inl", ".ipp"};
    std::vector<std::string> files;
    try {
        files = source_paths(context, utf8(path_text(root)),
                             {".h", ".hh", ".hpp", ".hxx", ".inl", ".ipp", ".c", ".cc", ".cpp", ".cxx", ".c++"},
                             std::min(budget.deadline, Clock::now() + std::chrono::seconds(30)), budget.cancelled);
    } catch (const std::exception&) {
        budget.check();  // the request's own end fails the setup; other walk failures leave no fallback flags
        return {};
    }
    Fallback result;
    std::vector<std::string> headers;
    for (auto& file : files) {
        const std::string clean = utf8(path_text(plain(fs::u8path(file))));
        if (header_types.contains(lower_ascii(utf8(path_text(fs::u8path(clean).extension()))))) headers.push_back(clean);
        else result.sources.push_back(clean);
    }
    const std::wstring top = path_key(root.lexically_normal());
    std::map<std::pair<size_t, std::wstring>, fs::path> folders;  // shallow folders first
    for (const auto& header : headers) {
        for (fs::path folder = fs::u8path(header).parent_path(); ; folder = folder.parent_path()) {
            const std::wstring key = path_key(folder.lexically_normal());
#if defined(__linux__)
            if (key != top && (!key.starts_with(top) ||
                (top.back() != L'/' && key[top.size()] != L'/'))) break;
#else
            if (!key.starts_with(top)) break;
#endif
            const auto depth = static_cast<size_t>(std::count(key.begin() + static_cast<std::ptrdiff_t>(top.size()), key.end(),
#if defined(__linux__)
                L'/'
#else
                L'\\'
#endif
            ));
            if (!folders.emplace(std::pair{depth, key}, folder).second || key.size() == top.size()) break;
        }
    }
    for (const auto& [key, folder] : folders) {
        (void)key;
        if (result.flags.size() == kFallbackIncludes) break;
        result.flags.push_back("-I" + utf8(path_text(folder)));
    }
    return result;
}
// Rewritten only when the source list or flags change; clangd picks up new files through didOpen meanwhile.
fs::path fallback_database(const fs::path& base, const fs::path& root, const Fallback& fallback,
                           const SearchContext& context) {
    uint64_t h = mix(kSeed, "fallback-v3");  // v2: C++ entries name a standard; v3: that standard is C++26
    for (const auto& flag : fallback.flags) h = mix(h, flag);
    for (const auto& source : fallback.sources) h = mix(h, source);
    const fs::path out = base / L"fallback", database = out / L"compile_commands.json";
    if (stamp(database).exists && read_text(base / L"fallback.inputs") == hex(h)) return database;
    J::Array entries;
    for (const auto& source : fallback.sources) {
        const bool c = lower_ascii(utf8(path_text(fs::u8path(source).extension()))) == ".c";
        J::Array arguments{c ? "clang" : "clang++"};
        // COMPAT: clang's default is C++17, which misparses newer code until the tree is lost (references then go
        //   missing); C++26, the newest standard, also parses most code written for older ones.
        if (!c) arguments.push_back("-std=c++26");
        for (const auto& flag : fallback.flags) arguments.push_back(flag);
        arguments.push_back("-c");
        arguments.push_back(source);
        entries.push_back(J::Object{{"directory", utf8(path_text(root))}, {"file", source}, {"arguments", std::move(arguments)}});
    }
    write_workspace_metadata(context, database, J(std::move(entries)).dump());
    write_workspace_metadata(context, base / L"fallback.inputs", hex(h));
    return database;
}
} // namespace

#if defined(_WIN32)
CapturedProcess capture_process(const std::vector<std::string>& arguments, const fs::path& directory,
    Clock::time_point deadline, const std::shared_ptr<std::atomic_bool>& cancelled, size_t max_output_bytes) {
    if (arguments.empty() || arguments.size() > 256 || arguments.front().empty())
        throw std::runtime_error("external check needs 1-256 command arguments");
    const auto check_cancelled = [&] {
        if (cancelled && cancelled->load()) throw std::runtime_error("external check cancelled");
    };
    check_cancelled();
    if (Clock::now() >= deadline) return {"timed_out", {}, "request deadline expired before launch", {}, false};
    const auto quote = [](const std::wstring& value) {
        if (value.find(L'\0') != std::wstring::npos) throw std::runtime_error("NUL in command argument");
        std::wstring result = L"\"";
        size_t slashes = 0;
        for (wchar_t c : value) {
            if (c == L'\\') { ++slashes; continue; }
            if (c == L'"') result.append(slashes * 2 + 1, L'\\');
            else result.append(slashes, L'\\');
            slashes = 0;
            result += c;
        }
        result.append(slashes * 2, L'\\');
        result += L'"';
        return result;
    };
    fs::path program = wide(arguments.front());
    if (!program.is_absolute() && program.has_parent_path()) program = plain(directory) / program;
    if (!program.is_absolute()) {
        const DWORD required = SearchPathW(nullptr, program.c_str(), L".exe", 0, nullptr, nullptr);
        if (!required) return {"not_started", {}, "configured executable was not found", {}, false};
        std::wstring resolved(required, L'\0');
        const DWORD length = SearchPathW(nullptr, program.c_str(), L".exe", required, resolved.data(), nullptr);
        if (!length || length >= required)
            return {"not_started", {}, "cannot resolve configured executable", {}, false};
        resolved.resize(length);
        program = resolved;
    }
    program = plain(program).lexically_normal();
    std::wstring command = quote(program.wstring());
    for (size_t i = 1; i < arguments.size(); ++i) {
        command += L" " + quote(wide(arguments[i]));
        if (command.size() >= 32767) throw std::runtime_error("external command exceeds Windows command-line limit");
    }
    // Keep the parent's environment intact; GCC subprocesses need the matching compiler DLL directory.
    std::wstring environment;
    LPWCH inherited_environment = GetEnvironmentStringsW();
    if (!inherited_environment) throw std::runtime_error("cannot read process environment");
    struct EnvironmentOwner {
        LPWCH value;
        ~EnvironmentOwner() { FreeEnvironmentStringsW(value); }
    } environment_owner{inherited_environment};
    std::map<std::wstring, std::wstring> variables;
    std::wstring original_path;
    for (const wchar_t* entry = inherited_environment; *entry; entry += std::wcslen(entry) + 1) {
        std::wstring value(entry);
        const size_t equal = value.find(L'=', value.starts_with(L"=") ? 1 : 0);
        if (equal == std::wstring::npos) continue;
        const auto key = lower(value.substr(0, equal));
        if (key == L"path") original_path = value.substr(equal + 1);
        else variables.emplace(key, std::move(value));
    }
    variables[L"path"] = L"PATH=" + program.parent_path().wstring() +
        (original_path.empty() ? L"" : L";" + original_path);
    // SAFETY (#51): the mandatory offline values go last, replacing any inherited spelling of the same name.
    for (const auto& [name, value] : offline_environment()) variables[lower(name)] = name + L"=" + value;
    for (const auto& [key, value] : variables) {
        (void)key;
        environment.append(value);
        environment.push_back(L'\0');
    }
    environment.push_back(L'\0');
    SECURITY_ATTRIBUTES security{sizeof(SECURITY_ATTRIBUTES), nullptr, TRUE};
    HANDLE read_handle = nullptr, write_handle = nullptr;
    if (!CreatePipe(&read_handle, &write_handle, &security, 0))
        throw std::runtime_error("cannot create external diagnostic pipe");
    Handle read(read_handle), write(write_handle), process, job;
    if (!SetHandleInformation(read.h, HANDLE_FLAG_INHERIT, 0))
        throw std::runtime_error("cannot isolate external diagnostic pipe");
    std::string problem;
    if (!launch(command, write.h, write.h, plain(directory), process, job, problem, environment.data()))
        return {"not_started", {}, problem, {}, false};
    write.reset();
    CapturedProcess result{"completed", {}, {}, {}, false, true};
    const auto terminate = [&](const char* status, const char* message) {
        result.status = status;
        result.error = message;
        if (job.valid() && !TerminateJobObject(job.h, 1))
            result.error += "; terminating process tree failed (Windows error " + std::to_string(GetLastError()) + ")";
        WaitForSingleObject(process.h, 5000);
    };
    char buffer[16384];
    bool finished = false;
    for (;;) {
        check_cancelled();
        if (Clock::now() >= deadline) {
            terminate("timed_out", "external check exceeded request deadline");
            break;
        }
        DWORD available = 0;
        if (!PeekNamedPipe(read.h, nullptr, 0, nullptr, &available, nullptr)) {
            if (GetLastError() != ERROR_BROKEN_PIPE) {
                terminate("failed", "cannot read external check output");
                break;
            }
            available = 0;
        }
        if (available) {
            DWORD got = 0;
            if (!ReadFile(read.h, buffer, std::min<DWORD>(available, sizeof buffer), &got, nullptr) || !got) {
                terminate("failed", "external check output read failed");
                break;
            }
            const size_t remaining = max_output_bytes > result.output.size() ? max_output_bytes - result.output.size() : 0;
            result.output.append(buffer, std::min<size_t>(remaining, got));
            if (got > remaining) {
                result.truncated = true;
                terminate("output_limit", "external check exceeded output limit");
                break;
            }
            continue;
        }
        if (finished) break;
        const DWORD waited = WaitForSingleObject(process.h, 20);
        if (waited == WAIT_FAILED) {
            terminate("failed", "cannot wait for external check");
            break;
        }
        if (waited == WAIT_OBJECT_0) {
            finished = true;
            // The configured command has exited; close its remaining descendant processes and output writers.
            job.reset();
        }
    }
    DWORD exit_code = 0;
    if (WaitForSingleObject(process.h, 0) == WAIT_OBJECT_0 && GetExitCodeProcess(process.h, &exit_code)) {
        result.exit_code = exit_code;
        if (result.status == "completed" && exit_code != 0) result.status = "failed";
    } else if (result.status == "completed") {
        result.status = "failed";
        result.error = "external check exit status is unavailable";
    }
    return result;
}

#endif

// SAFETY: environment for every child that may reach a network: language servers and the runtimes they start
//   (dotnet/MSBuild, node/npm, cargo, deno, uv/pip, PowerShell), and configured compiler/build checks. It disables
//   telemetry, update checks and package downloads. The firewall rules from tools/egress_firewall.ps1 are the
//   enforcement; this removes the reasons.
const std::vector<std::pair<std::wstring, std::wstring>>& offline_environment() {
    static const std::vector<std::pair<std::wstring, std::wstring>> values{
        {L"DO_NOT_TRACK", L"1"},
        {L"DOTNET_CLI_TELEMETRY_OPTOUT", L"1"}, {L"DOTNET_NOLOGO", L"1"}, {L"DOTNET_SKIP_FIRST_TIME_EXPERIENCE", L"1"},
        {L"DOTNET_CLI_WORKLOAD_UPDATE_NOTIFY_DISABLE", L"1"}, {L"DOTNET_GENERATE_ASPNET_CERTIFICATE", L"false"},
        {L"MSBUILDDISABLENODEREUSE", L"1"},
        {L"NO_UPDATE_NOTIFIER", L"1"}, {L"NPM_CONFIG_OFFLINE", L"true"}, {L"NPM_CONFIG_UPDATE_NOTIFIER", L"false"},
        {L"NPM_CONFIG_AUDIT", L"false"}, {L"NPM_CONFIG_FUND", L"false"}, {L"YARN_ENABLE_TELEMETRY", L"0"},
        {L"NEXT_TELEMETRY_DISABLED", L"1"}, {L"CARGO_NET_OFFLINE", L"true"}, {L"DENO_NO_UPDATE_CHECK", L"1"},
        {L"DENO_NO_PROMPT", L"1"}, {L"UV_OFFLINE", L"1"}, {L"PIP_NO_INDEX", L"1"},
        {L"POWERSHELL_TELEMETRY_OPTOUT", L"1"}, {L"POWERSHELL_UPDATECHECK", L"Off"}};
    return values;
}

CompileSetup cpp_compile_setup(const fs::path& workspace, const SearchContext& context, bool cmake_enabled,
                               const std::shared_ptr<std::atomic_bool>& cancelled) {
    const Budget budget{request_deadline(Clock::time_point::max()), cancelled};
#if defined(__linux__)
    const fs::path root = fs::absolute(plain(workspace)).lexically_normal();
#else
    const fs::path root = plain(workspace).lexically_normal();
#endif
    std::shared_ptr<RootState> state;
    {
        auto& roots = registry();
        std::lock_guard lock(roots.mutex);
        auto& slot = roots.roots[path_key(root)];
        if (!slot) slot = std::make_shared<RootState>();
        state = slot;
    }
    // Another request may be scanning this root; the wait ends with this request, in slices so cancellation is seen.
    std::unique_lock lock(state->mutex, std::defer_lock);
    while (!lock.try_lock_for(std::chrono::milliseconds(50))) budget.check();
    const auto now = Clock::now();
    if (state->cached_ready && now - state->scanned < kRescan) return state->cached;
    Layout layout;
    size_t folders = 0;
    scan_folder(root, 0, false, layout, folders, budget);
    std::sort(layout.cmake_inputs.begin(), layout.cmake_inputs.end());
    std::sort(layout.projects.begin(), layout.projects.end());
    const fs::path base = root / L".shgrep" / L"lsp-state" / L"cpp";
    J::Object status;
    std::string source;
    fs::path database;
    J::Object initialization;
    // Every command must name a file the request can read, so the roots are the filter for the database as well.
    std::vector<std::wstring> scope;
    scope.push_back(directory_key(root));
    for (const auto& allowed : context.allowed_roots) scope.push_back(directory_key(allowed));
    // 1. The workspace's own databases feed the root's one database (see resolve_database).
    std::vector<fs::path> sources;
    if (!layout.databases.empty()) { sources = layout.databases; source = "existing"; }
    // 2. CMake configure in the background; until it finishes, an older result or the steps below are used.
    if (sources.empty() && stamp(root / L"CMakeLists.txt").exists) {
        if (!cmake_enabled) status["cmake"] = "disabled by \"cmake_configure\": false in .shgrep/lsp.json";
        else if (context.read_only) status["cmake"] = "skipped: --read-only";
        else {
            const std::string inputs = inputs_fingerprint(layout.cmake_inputs);
            const fs::path generated = base / L"cmake" / L"compile_commands.json";
            const bool present = stamp(generated).exists;
            if (present && read_text(base / L"cmake.inputs") == inputs) { sources.push_back(generated); source = "cmake"; }
            else {
                if (!state->cmake_running && now >= state->cmake_retry &&
                    read_text(base / L"cmake.failed") != "configure-error:" + inputs)
                    start_configure(state, root, inputs, context);
                status["cmake"] = state->cmake_running ? "configuring in the background; log: .shgrep/lsp-state/cpp/cmake.log"
                                : state->cmake_note.empty() ? "failed for the current CMake files; see .shgrep/lsp-state/cpp/cmake.log"
                                : state->cmake_note;
                if (present) { sources.push_back(generated); source = "cmake (outdated until the configure finishes)"; }
            }
        }
    }
    // 3. Visual Studio projects.
    if (sources.empty() && !layout.projects.empty() && !context.read_only) {
        try { sources.push_back(project_database(base, root, layout.projects, context, budget)); source = "vcxproj"; }
        catch (const std::exception& e) {
            budget.check();  // a cancelled or timed-out request fails the setup instead of recording a status
            status["vcxproj"] = e.what();
        }
    }
    // 4. One database for clangd, at one path, identified by the commands it resolves to rather than by a write time: a
    //    rebuild that computes the same flags keeps the index this server already has.
    std::string identity;
    J::Array candidate_rows;
    const ResolvedDatabase resolved = resolve_database(root, sources, scope, budget, candidate_rows);
    if (!candidate_rows.empty()) status["candidates"] = std::move(candidate_rows);
    if (resolved.dropped) status["dropped_outside"] = resolved.dropped;
    if (resolved.conflicts) status["duplicate_commands"] = resolved.conflicts;
    if (!resolved.entries.empty() && context.read_only) {
        // Nothing is written: clangd reads the workspace database covering the most files inside the roots, and the status
        // names the commands that stay out of reach.
        database = resolved.single;
        identity = source + "|read-only|" + hex(mix(kSeed, J(resolved.entries).dump()));
        initialization["compilationDatabasePath"] = utf8(path_text(database.parent_path()));
        status["path"] = utf8(path_text(database));
        status["files"] = static_cast<uint64_t>(resolved.entries.size());
        if (resolved.dropped)
            status["filter"] = "not applied: --read-only leaves " + std::to_string(resolved.dropped) +
                               " commands for files outside the roots";
    } else if (!resolved.entries.empty()) {
        const MaterializedDatabase materialized = materialize_database(base, resolved.entries, resolved.single, context, status);
        if (materialized.kept) {
            database = materialized.path;
            identity = source + "|" + materialized.digest;
            initialization["compilationDatabasePath"] = utf8(path_text(database.parent_path()));
            status["path"] = utf8(path_text(database));
            status["files"] = materialized.kept;
        }
    }
    if (database.empty()) {
        // 5. Fallback include paths; recomputed at most once a minute because it walks every C/C++ file.
        source = "fallback";
        if (!state->flags_ready || now - state->flags_time >= kFallbackRescan) {
            state->fallback = scan_fallback(root, context, budget);
            state->flags_ready = true;
            state->flags_time = now;
        }
        J::Array flags;
        identity = source;
        for (const auto& flag : state->fallback.flags) { flags.push_back(flag); identity += "|" + flag; }
        initialization["fallbackFlags"] = std::move(flags);
        if (!context.read_only && !state->fallback.sources.empty()) {
            try {
                const fs::path generated = fallback_database(base, root, state->fallback, context);
                initialization["compilationDatabasePath"] = utf8(path_text(generated.parent_path()));
                status["path"] = utf8(path_text(generated));
            } catch (const std::exception& e) { status["fallback"] = e.what(); }
        }
        status["include_dirs"] = static_cast<int64_t>(state->fallback.flags.size());
    }
    status["source"] = source;
    state->cached = CompileSetup{hex(mix(kSeed, identity)), J(std::move(initialization)), J(std::move(status))};
    state->cached_ready = true;
    state->scanned = now;
    return state->cached;
}

std::optional<CompileSetup> cpp_compile_setup_cached(const fs::path& workspace,
                                                     const std::shared_ptr<std::atomic_bool>& cancelled) {
    const Budget budget{request_deadline(Clock::time_point::max()), cancelled};
#if defined(__linux__)
    const fs::path root = fs::absolute(plain(workspace)).lexically_normal();
#else
    const fs::path root = plain(workspace).lexically_normal();
#endif
    std::shared_ptr<RootState> state;
    {
        auto& roots = registry();
        std::lock_guard lock(roots.mutex);
        const auto found = roots.roots.find(path_key(root));
        if (found == roots.roots.end() || !found->second) return std::nullopt;
        state = found->second;
    }
    // Waits for a scan in progress, so a running clangd's setup is never mistaken for an unprepared one.
    std::unique_lock lock(state->mutex, std::defer_lock);
    while (!lock.try_lock_for(std::chrono::milliseconds(50))) budget.check();
    budget.check();
    if (!state->cached_ready) return std::nullopt;
    return state->cached;
}
}
