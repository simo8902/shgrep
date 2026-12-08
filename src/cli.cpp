#include "cli.hpp"
#include "files.hpp"
#include "repl.hpp"
#include "search.hpp"

#if defined(_WIN32)
#include <windows.h>
#else
#include "native_unicode.hpp"
#include <cerrno>
#include <cstdlib>
#include <signal.h>
#include <unistd.h>
#endif

#include <algorithm>
#include <atomic>
#include <cstdio>
#include <cstring>
#include <filesystem>
#include <fstream>
#include <iterator>
#include <memory>
#include <map>
#include <stdexcept>
#include <system_error>
#include <vector>
#include <string>

namespace shgrep {
namespace {
std::atomic_bool cli_cancelled = false;
#if defined(_WIN32)
BOOL WINAPI on_console_signal(DWORD signal) {
    if (signal == CTRL_C_EVENT || signal == CTRL_BREAK_EVENT) {
        cli_cancelled.store(true);
        return TRUE;
    }
    return FALSE;
}
#else
// A Ctrl+C or a termination request stops the running search and returns its partial output.
void on_console_signal(int signal) {
    if (signal == SIGINT || signal == SIGTERM) cli_cancelled.store(true);
}
#endif
struct SignalHandler {
#if defined(_WIN32)
    SignalHandler() { SetConsoleCtrlHandler(on_console_signal, TRUE); }
    ~SignalHandler() { SetConsoleCtrlHandler(on_console_signal, FALSE); }
#else
    static_assert(std::atomic_bool::is_always_lock_free);
    struct sigaction previous_interrupt{}, previous_terminate{};
    SignalHandler() {
        struct sigaction action{};
        action.sa_handler = on_console_signal;
        sigemptyset(&action.sa_mask);
        if (sigaction(SIGINT, &action, &previous_interrupt) != 0)
            throw std::system_error(errno, std::generic_category(), "cannot install SIGINT handler");
        if (sigaction(SIGTERM, &action, &previous_terminate) != 0) {
            const int code = errno;
            sigaction(SIGINT, &previous_interrupt, nullptr);
            throw std::system_error(code, std::generic_category(), "cannot install SIGTERM handler");
        }
    }
    ~SignalHandler() {
        sigaction(SIGTERM, &previous_terminate, nullptr);
        sigaction(SIGINT, &previous_interrupt, nullptr);
    }
#endif
};
std::string utf8(const std::wstring& value) {
#if defined(_WIN32)
    if (value.empty()) return {};
    int count = WideCharToMultiByte(CP_UTF8, WC_ERR_INVALID_CHARS, value.data(), static_cast<int>(value.size()), nullptr, 0, nullptr, nullptr);
    if (!count) throw std::runtime_error("invalid command-line Unicode");
    std::string out(count, '\0');
    WideCharToMultiByte(CP_UTF8, WC_ERR_INVALID_CHARS, value.data(), static_cast<int>(value.size()), out.data(), count, nullptr, nullptr);
    return out;
#else
    return unicode::utf8(value);
#endif
}

// A path as displayed text, with '/' separators on both platforms.
std::string path_display(const std::filesystem::path& path) {
#if defined(_WIN32)
    return utf8(path.generic_wstring());
#else
    return path.generic_string();
#endif
}
// A command-line path as a native path; Linux arguments arrive as UTF-8 bytes.
std::filesystem::path root_path(const std::wstring& value) {
#if defined(_WIN32)
    return std::filesystem::path(value);
#else
    return std::filesystem::path(utf8(value));
#endif
}
void print(const std::string& value) { std::fwrite(value.data(), 1, value.size(), stdout); }
std::string usage_text() {
    return std::string("shgrep: native filesystem search with Intel Hyperscan 5.4.2\n"
          "\n"
          "Usage:\n"
          "  shgrep [search] [options] PATTERN [options]   Search file contents (regex by default)\n"
          "  shgrep search -e PATTERN [-e PATTERN...] [options]\n"
          "  shgrep search_bytes --pattern HEX [--pattern HEX...] [options]\n"
          "  shgrep find_files NAME [options]  Exact filename; wildcard NAME is a glob\n"
          "  shgrep find_files [--exact-name NAME | --substring TEXT | --glob GLOB] [options]\n"
          "  shgrep investigate -q QUESTION    One ranked search and its best hunks as one evidence pack;\n"
          "                                    --view PATH:LINE reads a window, --callers SYMBOL lists call sites,\n"
          "                                    --expand PATH widens one file's hunks\n"
          "  shgrep index [--root DIR]...       Build the optional snapshot index (see --index)\n"
          "  shgrep [--root DIR]... [--no-live-index]   Start the MCP STDIO server (live index on by default)\n"
          "  --code-work-only        Linux MCP: keep semantic REPL; block worker program launches and build checks\n"
          "                          SHGREP_EDIT_DIAGNOSTICS_OPT_IN=1 makes post-edit diagnostics explicit\n"
          "  shgrep --license         Print bundled dependency licenses\n"
          "\n"
          "Output (search): path:line:text lines, like rg/ug/tgrep\n"
          "  -l, --files-with-matches Print only paths of files with a match\n"
          "  --files-without-match    Print only paths of searched files without a match\n"
          "  -c, --count              Print path:N matching lines per file\n"
          "  --relative               Use the configured root when all targets share one; otherwise absolute\n"
          "  -A/-B/-C N               Lines of context after/before/around matches (max 100)\n"
          "  --block                  Show each match inside its enclosing function (else class)\n"
          "  --max-block-lines N      Longer blocks keep line context; default unlimited\n"
          "  -N, --no-line-number     Omit line numbers\n"
          "  --output MODE            lines, files, files_without_match, count, or json\n"
          "  --json                   Structured JSON (byte offsets, pattern ids)\n"
          "  --color WHEN             auto (color in a console), always, never. `shgrep --color WHEN` alone\n"
          "                           sets it for every command; with a command it applies to that run only\n"
          "  --profile                JSON with per-worker phase timing (list, open, read, scan, close)\n"
          "\n"
          "Matching:\n"
          "  -F, --fixed-strings      Literal text (default for search: regex)\n"
          "  -E, --regex              Hyperscan regex; byte syntax for search_bytes\n"
          "  -i, --ignore-case        Case-insensitive matching\n"
          "  -w, --word-regexp        Whole-word matches\n"
          "  -v, --invert-match       Print lines that match no pattern\n"
          "  -U, --multiline          Matches may span lines\n"
          "  -e, --pattern TEXT       Add a pattern; repeat to search many in one pass\n"
          "  --index                  Use the snapshot index (shgrep index): the tree is still listed, but only\n"
          "                           candidates and files new or changed since the build are opened\n"
          "  --backend NAME           Benchmarking: auto (default), hyperscan, teddy, dfa, cuda, hip\n"
          "\n"
          "Selection:\n"
          "  --root DIR               Search only inside this root; repeat for multiple roots\n"
          "  --whole                  Search the entire current drive instead of the current folder\n"
          "  -t, --type TYPE          File type such as cpp, py, rust, cs, cmake; repeatable\n"
          "  -g, --include GLOB       Include filename/path glob (whole-name match); repeatable\n"
          "  --exclude GLOB           Exclude filename/path glob; repeatable\n"
          "  --extension EXT          Restrict file extension; repeatable\n"
          "  --path-filter TEXT       Substring filter on relative path\n"
          "  --no-ignore              Ignore .gitignore, .ignore and .shignore rules\n"
          "  --allow-text-fallback    Semantic lookups may return whole-word text matches when LSP fails\n"
          "                           Without this flag such a lookup fails; text searches read every file type\n"
          "  --hidden                 Include hidden files and directories\n"
          "  --max-file-bytes N       Text file size limit, default 268435456\n"
          "\n"
          "Limits:\n"
          "  --max-results N          Optional result limit; default unlimited\n"
          "  -m, --max-matches-per-file N  Optional per-file limit; default unlimited\n"
          "  --max-output-bytes N     Optional byte cap; default unlimited\n"
          "  --timeout-ms N           Default 30000; find_files defaults to 300000\n"
          "  --context-bytes N        JSON context bytes on each side, default 80\n"
          "\n"
          "Examples:\n"
          "  shgrep search \"TODO|FIXME\" -t txt -C 2\n"
          "  shgrep search -F \"operator<<\" --root C:\\work -l\n"
          "  shgrep search_bytes --root C:\\work --pattern 4d5a --include *.exe\n"
          "  shgrep investigate -q \"rebuild the swapchain when the window size changes\" --root C:\\work\n"
          "  shgrep find_files --root C:\\work --glob *.sln\n");
}
void append(Json::Object& args, const std::string& key, const std::string& value) {
    auto it = args.find(key);
    if (it == args.end()) it = args.emplace(key, Json::Array{}).first;
    std::get<Json::Array>(it->second.value).emplace_back(value);
}
const Json& field(const Json::Object& object, const char* key) { return object.at(key); }
std::string grouped(uint64_t number) {
    std::string value = std::to_string(number);
    for (size_t pos = value.size(); pos > 3; pos -= 3) value.insert(pos - 3, 1, ',');
    return value;
}
void print_no_match(const std::string& name, const Json::Object& args, const SearchContext& context,
                    const Json::Object& summary) {
    const std::string& status = summary.at("status").string();
    const auto found = static_cast<uint64_t>(summary.at("matches_found").integer());
    if (name == "find_files") {
        print(status == "complete" ? "No files matched the requested filename and path filters.\n"
                                    : "No files returned (search status: " + status + ").\n");
    } else {
        const auto pattern = args.find("patterns");
        bool regex = false;
        if (auto mode = args.find("mode"); mode != args.end())
            regex = std::get_if<std::string>(&mode->second.value) && std::get<std::string>(mode->second.value) == "regex";
        if (found != 0) print("Matches were found, but none were returned within the output limit for ");
        else if (status == "complete") print(regex ? "No matches found for regex pattern(s): " : "No matches found for pattern(s): ");
        else print(regex ? "No matches returned for regex pattern(s): " : "No matches returned for pattern(s): ");
        if (pattern != args.end()) {
            if (auto list = std::get_if<Json::Array>(&pattern->second.value)) {
                for (size_t i = 0; i < list->size(); ++i) {
                    if (i) print(", ");
                    print((*list)[i].dump());
                }
            } else print(pattern->second.dump());
        } else if (auto one = args.find("pattern"); one != args.end()) print(one->second.dump());
        print(".\n");
    }
    print("Searched roots:\n");
    for (const auto& root : context.allowed_roots)
        print("  " + path_display(std::filesystem::absolute(root).lexically_normal()) + "\n");
    if (name != "find_files")
        print("Scanned " + grouped(static_cast<uint64_t>(summary.at("files_scanned").integer())) +
              " files in " + std::to_string(summary.at("elapsed_ms").integer()) + " ms.\n");
    if (status != "complete") print("Search status: " + status + " (results may be incomplete).\n");
    if (summary.at("file_errors").integer() != 0)
        print(grouped(static_cast<uint64_t>(summary.at("file_errors").integer())) + " file errors.\n");
}
std::string printable_line(const std::string& source, size_t begin, size_t end) {
    constexpr char digits[] = "0123456789abcdef";
    std::string line;
    line.reserve(end - begin);
    for (size_t i = begin; i < end; ++i) {
        unsigned char c = static_cast<unsigned char>(source[i]);
        if ((c < 0x20 && c != '\t') || c == 0x7f) {
            line += "\\x";
            line.push_back(digits[c >> 4]);
            line.push_back(digits[c & 15]);
        } else line.push_back(static_cast<char>(c));
    }
    return line;
}

void print_result(const std::string& name, const Json& result, const Json& request, const SearchContext& context) {
    const auto& root = result.object();
    const auto& results = field(root, "results").array();
    const auto& summary = field(root, "summary").object();
    if (results.empty()) {
        print_no_match(name, request.object(), context, summary);
    } else {
        bool multiple = false;
        if (auto patterns = request.get("patterns")) multiple = patterns->array().size() > 1;
        for (const auto& entry : results) {
            const auto& item = entry.object();
            std::string output = item.at("path").string();
            if (name != "find_files") {
                if (auto line = entry.get("line")) output += ":" + std::to_string(line->integer());
                else output += "@" + std::to_string(item.at("byte_start").integer());
                output += ":";
                if (auto text_context = entry.get("context")) {
                    const std::string& source = text_context->string();
                    size_t position = 0;
                    if (auto match = entry.get("context_match_start"))
                        position = static_cast<size_t>(match->integer());
                    else if (auto start = entry.get("context_start")) {
                        uint64_t offset = static_cast<uint64_t>(item.at("byte_start").integer());
                        uint64_t window = static_cast<uint64_t>(start->integer());
                        position = offset >= window ? static_cast<size_t>(offset - window) : 0;
                    }
                    position = std::min(position, source.size());
                    size_t begin = position == 0 ? std::string::npos : source.rfind('\n', position - 1);
                    begin = begin == std::string::npos ? 0 : begin + 1;
                    size_t end = source.find('\n', position);
                    if (end == std::string::npos) end = source.size();
                    while (end > begin && source[end - 1] == '\r') --end;
                    output += printable_line(source, begin, end);
                } else if (auto hex_context = entry.get("context_hex")) {
                    output += " hex:" + hex_context->string();
                }
                if (multiple) output += " [pattern " + std::to_string(item.at("pattern_id").integer()) + "]";
            }
            print(output + "\n");
        }
    }
    if (results.empty()) {
        if (auto selection = result.get("selection")) {
            const auto& counts = selection->object();
            if (name == "find_files") {
                print("Examined " + grouped(static_cast<uint64_t>(counts.at("regular_files_seen").integer())) +
                      " filenames in " + std::to_string(summary.at("elapsed_ms").integer()) + " ms; " +
                      grouped(static_cast<uint64_t>(counts.at("files_filtered").integer())) + " filtered; " +
                      grouped(static_cast<uint64_t>(counts.at("files_ignored").integer())) + " ignored; " +
                      grouped(static_cast<uint64_t>(counts.at("files_hidden").integer())) + " hidden; " +
                      grouped(static_cast<uint64_t>(counts.at("directories_pruned").integer())) +
                      " directories pruned; " +
                      grouped(static_cast<uint64_t>(counts.at("reparse_points_skipped").integer())) +
                      " reparse points skipped.\n");
            } else {
                print("Selection: " + grouped(static_cast<uint64_t>(counts.at("regular_files_seen").integer())) +
                      " regular files encountered; " +
                      grouped(static_cast<uint64_t>(counts.at("files_filtered").integer())) + " filtered; " +
                      grouped(static_cast<uint64_t>(counts.at("files_ignored").integer())) + " ignored; " +
                      grouped(static_cast<uint64_t>(counts.at("files_hidden").integer())) + " hidden; " +
                      grouped(static_cast<uint64_t>(counts.at("directories_pruned").integer())) +
                      " directories pruned; " +
                      grouped(static_cast<uint64_t>(counts.at("reparse_points_skipped").integer())) +
                      " reparse points skipped.\n");
            }
        }
    }
    for (const auto& skipped : field(root, "skipped_files").array()) {
        const auto& item = skipped.object();
        print("Skipped oversized text file: " + item.at("path").string() + " (" +
              grouped(static_cast<uint64_t>(item.at("size_bytes").integer())) +
              " bytes; text search did not inspect it).\n");
    }
    if (results.empty()) return;
    if (summary.at("status").string() != "complete")
        print("Search status: " + summary.at("status").string() + " (results may be incomplete).\n");
    if (summary.at("file_errors").integer() != 0)
        print(grouped(static_cast<uint64_t>(summary.at("file_errors").integer())) + " file errors.\n");
}
}

namespace {
// True when stdout is a console that takes ANSI sequences (enabling them if needed) and NO_COLOR is unset.
bool terminal_colors() {
#if defined(_WIN32)
    if (GetEnvironmentVariableW(L"NO_COLOR", nullptr, 0) > 0) return false;
    HANDLE out = GetStdHandle(STD_OUTPUT_HANDLE);
    DWORD mode = 0;
    if (out == INVALID_HANDLE_VALUE || !GetConsoleMode(out, &mode)) return false;
    return (mode & ENABLE_VIRTUAL_TERMINAL_PROCESSING) || SetConsoleMode(out, mode | ENABLE_VIRTUAL_TERMINAL_PROCESSING);
#else
    // ANSI sequences need a terminal; NO_COLOR asks for none.
    const char* no_color = std::getenv("NO_COLOR");
    if (no_color && *no_color) return false;
    return ::isatty(STDOUT_FILENO) != 0;
#endif
}

// The saved color default (`shgrep --color WHEN` alone): %LOCALAPPDATA%\shgrep\color, or
// $XDG_CONFIG_HOME/shgrep/color (else $HOME/.config/shgrep/color) on Linux.
std::wstring color_setting_path() {
#if defined(_WIN32)
    wchar_t base[MAX_PATH] = {};
    const DWORD length = GetEnvironmentVariableW(L"LOCALAPPDATA", base, MAX_PATH);
    if (length == 0 || length >= MAX_PATH) return {};
    return std::wstring(base) + L"\\shgrep\\color";
#else
    std::filesystem::path folder;
    if (const char* xdg = std::getenv("XDG_CONFIG_HOME"); xdg && *xdg) folder = std::filesystem::path(xdg) / "shgrep";
    else if (const char* home = std::getenv("HOME"); home && *home) folder = std::filesystem::path(home) / ".config" / "shgrep";
    if (folder.empty()) return {};
    return unicode::wide((folder / "color").native());
#endif
}

std::wstring load_color_setting() {
    const std::wstring path = color_setting_path();
    if (path.empty()) return L"auto";
    std::string value;
#if defined(_WIN32)
    HANDLE file = CreateFileW(path.c_str(), GENERIC_READ, FILE_SHARE_READ, nullptr, OPEN_EXISTING, FILE_ATTRIBUTE_NORMAL,
                              nullptr);
    if (file == INVALID_HANDLE_VALUE) return L"auto";
    char text[16] = {};
    DWORD got = 0;
    ReadFile(file, text, sizeof(text) - 1, &got, nullptr);
    CloseHandle(file);
    value.assign(text, got);
#else
    std::ifstream input(root_path(path), std::ios::binary);
    if (!input) return L"auto";
    char text[16] = {};
    input.read(text, sizeof(text) - 1);
    value.assign(text, static_cast<size_t>(input.gcount()));
#endif
    if (value.rfind("always", 0) == 0) return L"always";
    if (value.rfind("never", 0) == 0) return L"never";
    return L"auto";
}

void save_color_setting(const std::wstring& mode) {
    const std::wstring path = color_setting_path();
    if (path.empty()) throw std::runtime_error(
#if defined(_WIN32)
        "LOCALAPPDATA is not set"
#else
        "XDG_CONFIG_HOME and HOME are not set"
#endif
    );
    const std::string value = mode == L"always" ? "always\n" : mode == L"never" ? "never\n" : "auto\n";
#if defined(_WIN32)
    CreateDirectoryW(path.substr(0, path.rfind(L'\\')).c_str(), nullptr);
    HANDLE file = CreateFileW(path.c_str(), GENERIC_WRITE, 0, nullptr, CREATE_ALWAYS, FILE_ATTRIBUTE_NORMAL, nullptr);
    if (file == INVALID_HANDLE_VALUE) throw std::runtime_error("cannot save the color setting");
    DWORD put = 0;
    const bool ok = WriteFile(file, value.data(), static_cast<DWORD>(value.size()), &put, nullptr) && put == value.size();
    CloseHandle(file);
    if (!ok) throw std::runtime_error("cannot save the color setting");
#else
    const std::filesystem::path file = root_path(path);
    std::error_code made;
    std::filesystem::create_directories(file.parent_path(), made);
    std::ofstream output(file, std::ios::binary | std::ios::trunc);
    output.write(value.data(), static_cast<std::streamsize>(value.size()));
    output.flush();
    if (!output) throw std::runtime_error("cannot save the color setting");
#endif
}

// CONTRACT: one color setting governs every command: the saved default or a run's --color.
bool colors_for(const std::wstring& mode) {
    return mode != L"never" && (terminal_colors() || mode == L"always");
}

bool starts_with(const std::string& text, size_t pos, const char* prefix) {
    return text.compare(pos, std::strlen(prefix), prefix) == 0;
}

// Paints note and summary lines ("[status ...]", "[index ...]", "No matches...", "Indexed ...") light yellow.
std::string paint_notes(const std::string& text) {
    std::string out;
    out.reserve(text.size() + 64);
    size_t pos = 0;
    while (pos < text.size()) {
        size_t end = text.find('\n', pos);
        end = end == std::string::npos ? text.size() : end + 1;
        if (text[pos] == '[' || starts_with(text, pos, "No matches") || starts_with(text, pos, "No files matched") ||
            starts_with(text, pos, "Selection: ") || starts_with(text, pos, "Skipped ") || starts_with(text, pos, "Hidden ") ||
            starts_with(text, pos, "Indexed ") || starts_with(text, pos, "Index: ")) {
            const size_t body = end > pos && text[end - 1] == '\n' ? end - 1 : end;
            out += "\x1b[38;2;255;215;135m";  // light yellow #FFD787
            out.append(text, pos, body - pos);
            out += "\x1b[0m";
            out.append(text, body, end - body);
        } else {
            out.append(text, pos, end - pos);
        }
        pos = end;
    }
    return out;
}

// --help: headings bold, commands light cyan, options light green.
std::string paint_usage(const std::string& text) {
    std::string out;
    size_t pos = 0;
    while (pos < text.size()) {
        size_t end = text.find('\n', pos);
        end = end == std::string::npos ? text.size() : end + 1;
        const std::string line = text.substr(pos, end - pos);
        const bool option = line.rfind("  -", 0) == 0, command = line.rfind("  shgrep", 0) == 0;
        if (!line.empty() && line[0] != ' ' && line[0] != '\n') {
            out += "\x1b[1m" + line.substr(0, line.size() - (line.back() == '\n')) + "\x1b[0m";
            if (line.back() == '\n') out += '\n';
        } else if (option || command) {
            size_t gap = line.find("  ", 2);
            if (gap == std::string::npos) gap = line.size() - (line.back() == '\n');
            out += "  ";
            out += option ? "\x1b[38;2;135;255;135m" : "\x1b[38;2;135;255;255m";  // light green / light cyan
            out += line.substr(2, gap - 2);
            out += "\x1b[0m";
            out += line.substr(gap);
        } else {
            out += line;
        }
        pos = end;
    }
    return out;
}

// CONTRACT: dependency notices ship as plain files in licenses\ beside shgrep.exe (tools/stage_repl_runtime.cmake writes
//   them), so printing them needs neither shgrep-compiler.dll nor shgrep.dat.
void print_runtime_licenses() {
    namespace fs = std::filesystem;
#if defined(_WIN32)
    constexpr const char* binary_name = "shgrep.exe";
#else
    constexpr const char* binary_name = "shgrep";
#endif
    const fs::path folder = executable_directory() / L"licenses";
    std::error_code error;
    if (!fs::is_directory(folder, error))
        throw std::runtime_error(std::string("no licenses folder beside ") + binary_name + ": " + path_display(folder));
    std::vector<fs::path> files;
    for (fs::recursive_directory_iterator it(folder, error), end; !error && it != end; it.increment(error))
        if (it->is_regular_file(error)) files.push_back(it->path());
    if (error) throw std::system_error(error, "cannot list " + path_display(folder));
    std::sort(files.begin(), files.end());
    bool first = true;
    for (const auto& file : files) {
        std::ifstream input(file, std::ios::binary);
        const std::string text((std::istreambuf_iterator<char>(input)), std::istreambuf_iterator<char>());
        if (!input && !input.eof()) throw std::runtime_error("cannot read " + path_display(file));
        print(std::string(first ? "" : "\n") + "== licenses/" + path_display(file.lexically_relative(folder)) + " ==\n");
        print(text);
        first = false;
    }
}

void print_usage() {
    const std::string text = usage_text();
    print(colors_for(load_color_setting()) ? paint_usage(text) : text);
}
}

#if defined(_WIN32)
using CliArgument = wchar_t**;
#else
using CliArgument = char**;
#endif

int run_cli(int argc, CliArgument argv) {
#if defined(_WIN32)
    SetConsoleOutputCP(CP_UTF8);
#endif
    try {
        if (argc == 1) { print_usage(); return 0; }
#if defined(_WIN32)
        const auto argument = [argv](int index) -> std::wstring { return argv[index]; };
#else
        // Linux hands over UTF-8 bytes; the CLI compares and prints wide text, so convert once at the boundary.
        std::vector<std::wstring> wide_arguments;
        wide_arguments.reserve(static_cast<size_t>(argc));
        for (int index = 0; index < argc; ++index) wide_arguments.emplace_back(unicode::wide(argv[index]));
        const auto argument = [&wide_arguments](int index) -> const std::wstring& {
            return wide_arguments[static_cast<size_t>(index)];
        };
#endif
        std::wstring command = argument(1);
        if (command == L"--help" || command == L"-h" || command == L"help") { print_usage(); return 0; }
        if (command == L"--version") { print("shgrep 0.1.0 (Intel Hyperscan 5.4.2)\n"); return 0; }
        if (command == L"--license") { print_runtime_licenses(); return 0; }
        // `shgrep --color WHEN` alone saves WHEN as the default; --color with a search overrides it for that run.
        if (argc == 3 && command == L"--color") {
            const std::wstring mode = argument(2);
            if (mode != L"auto" && mode != L"always" && mode != L"never")
                throw std::runtime_error("--color must be auto, always, or never");
            save_color_setting(mode);
            print("color default saved: " + utf8(mode) + " (override per run with --color)\n");
            return 0;
        }
        std::string name;
        int first_option = 2;
        if (command == L"search") name = "search";
        else if (command == L"investigate") name = "investigate";
        else if (command == L"search_bytes" || command == L"search-bytes") name = "search_bytes";
        else if (command == L"find_files" || command == L"find-files") name = "find_files";
        else if (command == L"index") name = "index";
        else {
            // Like rg: no command means search, and options may come before the pattern.
            name = "search";
            first_option = 1;
        }
        Json::Object args;
        SearchContext context;
        bool json = false, whole_drive = false;
        std::wstring color_mode = load_color_setting();
        for (int i = first_option; i < argc; ++i) {
            const std::wstring option = argument(i);
            if (option == L"--code-work-only") {
#if defined(__linux__)
                context.code_work_only = true;
#else
                throw std::runtime_error("--code-work-only execution restrictions require Linux");
#endif
                continue;
            }
            if (option == L"--json") { json = true; continue; }
            // Per-worker phase timing; it is part of the JSON result, so it implies --json.
            if (option == L"--profile") { args["profile"] = true; json = true; continue; }
            if (option == L"--regex" || option == L"-E") { args["mode"] = "regex"; continue; }
            if (option == L"--fixed-strings" || option == L"-F") { args["mode"] = "literal"; continue; }
            if (option == L"--ignore-case" || option == L"-i") { args["case_insensitive"] = true; continue; }
            if (option == L"--word-regexp" || option == L"-w") { args["word"] = true; continue; }
            if (option == L"--files-with-matches" || option == L"-l") { args["output"] = "files"; continue; }
            if (option == L"--files-without-match") { args["output"] = "files_without_match"; continue; }
            if (option == L"--invert-match" || option == L"-v") { args["invert"] = true; continue; }
            if (option == L"--multiline" || option == L"-U") { args["multiline"] = true; continue; }
            if (option == L"--relative") { args["paths"] = "relative"; continue; }
            if (option == L"--count" || option == L"-c") { args["output"] = "count"; continue; }
            if (option == L"--no-line-number" || option == L"-N") { args["line_numbers"] = false; continue; }
            if (option == L"--sniff-all") { args["sniff_all"] = true; continue; }
            if (option == L"--line-numbers") { args["line_numbers"] = true; continue; }
            if (option == L"--no-ignore") { args["no_ignore"] = true; continue; }
            if (option == L"--allow-text-fallback") { args["allow_text_fallback"] = true; continue; }
            if (option == L"--hidden") { args["hidden"] = true; continue; }
            if (option == L"--index") { args["index"] = true; continue; }
            if (option == L"--block") { args["block"] = true; continue; }
            if (option == L"--whole") { whole_drive = true; continue; }
            if (option == L"--find-files")
                throw std::runtime_error("use: shgrep find_files NAME [--root DIR]");
            if (!option.empty() && option.front() != L'-') {
                if (name == "find_files") {
                    if (args.find("exact_name") != args.end() || args.find("substring") != args.end() ||
                        args.find("glob") != args.end())
                        throw std::runtime_error("specify one filename query for find_files");
                    if (option.find_first_of(L"*?") != std::wstring::npos) args["glob"] = utf8(option);
                    else args["exact_name"] = utf8(option);
                } else {
                    if (args.find("patterns") != args.end())
                        throw std::runtime_error("specify one positional pattern or repeat --pattern");
                    append(args, "patterns", utf8(option));
                }
                continue;
            }
            if (i + 1 >= argc) throw std::runtime_error("missing value for " + utf8(option));
            std::wstring value = argument(++i);
            if (option == L"--root") context.allowed_roots.push_back(root_path(value));
            else if (option == L"--pattern" || option == L"-e") append(args, "patterns", utf8(value));
            else if (option == L"--include" || option == L"-g") append(args, "include", utf8(value));
            else if (option == L"--type" || option == L"-t") append(args, "types", utf8(value));
            else if (option == L"--output") args["output"] = utf8(value);
            else if (option == L"--exclude") append(args, "exclude", utf8(value));
            else if (option == L"--extension") append(args, "extensions", utf8(value));
            else if (option == L"--path-filter") args["path_filter"] = utf8(value);
            else if (option == L"--question" || option == L"-q") args["question"] = utf8(value);
            else if (option == L"--view") args["view"] = utf8(value);
            else if (option == L"--callers") args["callers"] = utf8(value);
            else if (option == L"--expand") args["expand"] = utf8(value);
            else if (option == L"--exact-name") args["exact_name"] = utf8(value);
            else if (option == L"--substring") args["substring"] = utf8(value);
            else if (option == L"--glob") args["glob"] = utf8(value);
            else if (option == L"--backend") args["backend"] = utf8(value);
            else if (option == L"--color") {
                if (value != L"auto" && value != L"always" && value != L"never")
                    throw std::runtime_error("--color must be auto, always, or never");
                color_mode = value;
            }
            else {
                std::string key;
                if (option == L"--max-results") key = "max_results";
                else if (option == L"--max-matches-per-file") key = "max_matches_per_file";
                else if (option == L"--max-output-bytes") key = "max_output_bytes";
                else if (option == L"--max-file-bytes") key = "max_file_bytes";
                else if (option == L"--timeout-ms") key = "timeout_ms";
                else if (option == L"--context-bytes") key = "context_bytes";
                else if (option == L"--context-before-bytes") key = "context_before_bytes";
                else if (option == L"--context-after-bytes") key = "context_after_bytes";
                else if (option == L"--context" || option == L"-C") key = "context_lines";
                else if (option == L"--before-context" || option == L"-B") key = "before_lines";
                else if (option == L"--after-context" || option == L"-A") key = "after_lines";
                else if (option == L"--max-count" || option == L"-m") key = "max_matches_per_file";
                else if (option == L"--max-block-lines") key = "max_block_lines";
                else throw std::runtime_error("unknown option: " + utf8(option));
                size_t consumed = 0;
                int64_t number = 0;
                try { number = std::stoll(value, &consumed, 10); }
                catch (const std::exception&) { throw std::runtime_error("invalid number for " + utf8(option)); }
                if (consumed != value.size()) throw std::runtime_error("invalid number for " + utf8(option));
                args[key] = number;
            }
        }
        if (whole_drive && !context.allowed_roots.empty())
            throw std::runtime_error("--whole cannot be combined with --root");
        if (context.allowed_roots.empty()) {
            auto current = std::filesystem::current_path();
            auto root = whole_drive ? current.root_path() : current;
            context.allowed_roots.push_back(root.empty() ? current : root);
        }
        cli_cancelled.store(false);
        SignalHandler handler;
        auto cancelled = std::shared_ptr<std::atomic_bool>(&cli_cancelled, [](std::atomic_bool*) {});
        // --output json is the documented spelling of --json: it printed rows that no JSON reader accepts
        //   (src-audit finding 72).
        if (const auto output = args.find("output");
            output != args.end() && std::holds_alternative<std::string>(output->second.value) &&
            output->second.string() == "json")
            json = true;
        if (json) args["output"] = "json";
        // Like rg: colors when printing to a console (auto), on request (always), never into JSON.
        const bool color = !json && colors_for(color_mode);
        if (color) args["color"] = true;
        if (name == "search") {
            args["operation"] = "text";
            args["exhaustive"] = true;  // CLI grep returns matches in scan order.
        }
        Json request(std::move(args));
        Json result = run_backend_tool(name, request, context, cancelled);
        if (json) print(result.dump() + "\n");
        else if (const Json* text = result.get("text")) print(color ? paint_notes(text->string()) : text->string());
        else print_result(name, result, request, context);
        // A tool that returns text only (investigate, read_file, edit_file) has no summary; its exit code is 0 unless
        // the call threw. Tools that do report one keep the cancelled/timeout codes.
        const Json* summary = result.get("summary");
        if (summary == nullptr) return 0;
        const std::string& status = summary->object().at("status").string();
        return status == "cancelled" || status == "timeout" ? 3 : 0;
    } catch (const std::exception& error) {
        std::fprintf(stderr, "shgrep: %s\n", error.what());
        return 2;
    }
}
}
