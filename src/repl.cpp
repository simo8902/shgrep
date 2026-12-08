// Serena-style facade/session/result behavior adapted to native C++; see third_party/solidlsp-LICENSE.txt.
#include "repl.hpp"
#include "banner.hpp"
#include "latency_trace.hpp"
#include "tool_contracts.generated.hpp"
#include "thread_safety.hpp"
#include "files.hpp"
#include "lsp.hpp"
#include "embed.hpp"
#include "rank.hpp"
#include "repl_ipc.hpp"
#include <thread>
#include <cerrno>
#include <cstdlib>
#if defined(_WIN32)
#include <bcrypt.h>
#else
#include "process_posix.hpp"
#include <csignal>
#include <sys/wait.h>
#include <unistd.h>
#endif

#include <algorithm>
#include <atomic>
#include <charconv>
#include <chrono>
#include <cmath>
#include <cstdio>
#include <cctype>
#include <cstring>
#include <limits>
#include <map>
#include <mutex>
#include <optional>
#include <set>
#include <stdexcept>
#include <string_view>

namespace shgrep {
namespace {
using J = Json;
using Clock = std::chrono::steady_clock;
constexpr size_t max_code = 256 * 1024, default_max_sessions = 8;
constexpr size_t max_value_bytes = 256ull << 20;
// HARDEN: bound the number of live REPL sessions; each session can hold a worker and its JIT state.
size_t repl_session_limit() {
    const char* text = std::getenv("SHGREP_REPL_MAX_SESSIONS");
    if (!text || !*text) return default_max_sessions;
    char* end = nullptr;
    errno = 0;
    const unsigned long long value = std::strtoull(text, &end, 10);
    if (errno || end == text || *end || value < 1 || value > 64) return default_max_sessions;
    return static_cast<size_t>(value);
}
[[noreturn]] void fail(const std::string& message) { throw std::runtime_error(message); }
std::string string_arg(const J& args, const char* key, const std::string& fallback = {}) {
    const J* value = args.get(key);
    return value ? value->string() : fallback;
}
// A list sent as JSON text ("[\"a\",\"b\"]"): clients quote values whose type the listed schema does not declare
// (the compact files tool lists the shared fields only; live, 2026-12-08). The parsed list, or nothing.
std::optional<J> json_array_text(const J& value) {
    if (!std::holds_alternative<std::string>(value.value)) return std::nullopt;
    const std::string& text = value.string();
    const size_t first = text.find_first_not_of(" \t\r\n");
    if (first == std::string::npos || text[first] != '[') return std::nullopt;
    try {
        J parsed = J::parse(text);
        if (std::holds_alternative<J::Array>(parsed.value)) return parsed;
    } catch (const std::exception&) {
    }
    return std::nullopt;
}
// A quoted value for a field of another declared type: "48" for an integer, "true" or "false" for a boolean, a JSON
// list or one value for an array. Returns the conversion for the reply's note, empty when none was needed.
std::string coerce_quoted_value(const std::string& key, const std::string& type, J& value) {
    if (!std::holds_alternative<std::string>(value.value) || value.string().empty()) return {};
    const std::string text = value.string();
    if (type == "array") {
        if (auto parsed = json_array_text(value)) {
            value = std::move(*parsed);
            return key + " JSON text->list";
        }
        value = J::Array{value};  // one value where the field takes a list
        return {};
    }
    if (type == "boolean" && (text == "true" || text == "false")) {
        value = text == "true";
        return key + " \"" + text + "\"->" + text;
    }
    if (type == "integer") {
        int64_t number = 0;
        const auto [end, error] = std::from_chars(text.data(), text.data() + text.size(), number);
        if (error == std::errc{} && end == text.data() + text.size()) {
            value = number;
            return key + " \"" + text + "\"->" + text;
        }
    }
    return {};
}
std::string path_text(const std::filesystem::path& path) {
    const auto text = path.generic_u8string();
    return {reinterpret_cast<const char*>(text.data()), text.size()};
}
size_t value_bytes(const J& root, size_t limit = max_value_bytes) {
    struct Pending { const J* value; unsigned depth; };
    std::vector<Pending> pending{{&root, 0}};
    size_t bytes = 0, nodes = 0;
    const auto add = [&](size_t amount) {
        if (amount > limit || bytes > limit - amount) fail("REPL value exceeds its memory limit; select smaller results");
        bytes += amount;
    };
    while (!pending.empty()) {
        const auto next = pending.back(); pending.pop_back();
        if (next.depth > 64 || ++nodes > 1000000) fail("REPL value exceeds nesting/element limits");
        const auto push = [&](const J& value) {
            if (nodes + pending.size() >= 1000000) fail("REPL value exceeds one million elements");
            pending.push_back({&value, next.depth + 1});
        };
        if (const auto* text = std::get_if<std::string>(&next.value->value)) add(J::escaped_size(*text));
        else if (const auto* array = std::get_if<J::Array>(&next.value->value)) {
            add(2 + (array->empty() ? 0 : array->size() - 1));
            for (const auto& value : *array) push(value);
        } else if (const auto* object = std::get_if<J::Object>(&next.value->value)) {
            add(2 + (object->empty() ? 0 : object->size() - 1));
            for (const auto& [key, value] : *object) { add(J::escaped_size(key) + 1); push(value); }
        } else add(next.value->dump().size());
    }
    return bytes;
}
struct Control {
    Clock::time_point deadline;
    std::shared_ptr<std::atomic_bool> cancelled;
    void check() const {
        if (cancelled && cancelled->load()) fail("REPL request cancelled");
        if (Clock::now() >= deadline) fail("REPL request timed out");
    }
};

const std::map<std::string, J>& backend_definitions() {
    static const auto definitions = [] {
        std::map<std::string, J> out;
        const J search = tool_definitions(), files = file_tool_definitions(false);
        for (const J* group : {&search, &files})
            for (const auto& tool : group->array()) out.emplace(tool.get("name")->string(), tool);
        return out;
    }();
    return definitions;
}
void erase_properties(J& definition, std::initializer_list<const char*> keys) {
    auto& schema = std::get<J::Object>(std::get<J::Object>(definition.value).at("inputSchema").value);
    auto& properties = std::get<J::Object>(schema.at("properties").value);
    for (const char* key : keys) properties.erase(key);
}
void operations(J& definition, J::Array allowed, const std::string& description) {
    auto& object = std::get<J::Object>(definition.value);
    auto& schema = std::get<J::Object>(object.at("inputSchema").value);
    auto& properties = std::get<J::Object>(schema.at("properties").value);
    properties["operation"] = J::Object{{"type", "string"}, {"enum", std::move(allowed)}};
    object["description"] = description;
}
J fallback_definition(const std::string& name) {
    const auto it = backend_definitions().find(name);
    if (it == backend_definitions().end()) fail("unknown fallback tool: " + name);
    J definition = it->second;
    if (name == "search") {
        erase_properties(definition, {"name_path", "include_body", "full_lines", "include_info", "depth", "include_kinds", "exclude_kinds",
            "substring_matching", "line", "column", "include_declaration", "allow_text_fallback"});
        if (embed_built())
            operations(definition, {"text", "meaning"}, "Code lookups require intent by default. With intent (the task in words) the matches are ranked by meaning (90% GPU model, 10% BM25) and the best 10 hunks return, at most 3 per file; use exhaustive=true for scan order or output=count for counts. operation=meaning with intent and no pattern returns the best-matching symbols. Not for a symbol's definition, every use or a rename: lsp. Example: {\"pattern\":\"Swapchain\",\"intent\":\"where the swapchain is rebuilt after a resize\"}");
        else
            operations(definition, {"text"}, "Code lookups require intent by default. With intent (the task in words) the matches are ranked by BM25 and the best 10 hunks return (max_results up to 100 returns more), at most 3 per file; use exhaustive=true for scan order or output=count for counts. Not for a symbol's definition, every use or a rename: lsp. Example: {\"pattern\":\"Swapchain\",\"intent\":\"where the swapchain is rebuilt after a resize\"}");
        auto& props = std::get<J::Object>(std::get<J::Object>(std::get<J::Object>(definition.value).at("inputSchema").value).at("properties").value);
        props["pattern"] = J::Object{{"type", "string"}, {"description", "One literal or regex pattern."}};
        props["patterns"] = J::Object{{"type", "array"}, {"items", J::Object{{"type", "string"}}},
                                      {"description", "Up to 1000 text patterns in one filesystem pass."}};
        props["intent"] = J::Object{{"type", "string"}, {"description", "Required by default for code lookups. Describe the task to rank matches. Counts and exhaustive scans need no intent."}};
    } else if (name == "search_bytes") {
        std::get<J::Object>(definition.value)["description"] =
            "Search raw bytes in any file by hex literal or byte regex, with exact offsets. Not for text: use search.";
    } else if (name == "find_files") {
        erase_properties(definition, {"allow_text_fallback", "path", "name_path", "pattern", "substring_matching", "include_kinds", "exclude_kinds"});
        operations(definition, {"filesystem"}, "Find files by name, glob, path substring, type or extension without reading them. Not for symbols: lsp method=lsp.find_symbol.");
    } else if (name == "read_file") {
        erase_properties(definition, {"name_path", "full_lines", "include_kinds", "exclude_kinds", "depth", "format"});
        operations(definition, {"text"}, "Read exact 1-based line ranges with offset and limit; windows batches up to 16 different ranges. Without a range, text reads default to 100 lines. Use intent for ranked lines or lsp.read_symbol for one symbol.");
    } else if (name == "list_dir") {
        erase_properties(definition, {"format"});
        operations(definition, {"filesystem"}, "List a folder's files and subfolders, depth 1 by default; links are not followed. Not for a code outline: lsp method=lsp.list_symbols.");
    } else if (name == "file_info") {
        erase_properties(definition, {"name_path", "severity", "start_line", "end_line", "group_by_symbol", "detail", "check"});
        operations(definition, {"metadata", "availability"}, "File metadata (size, mtime, sha256), or operation=availability with one code file to check whether its language server works (may start it). Links are not followed.");
    } else if (name == "edit_file") {
        erase_properties(definition, {"name_path", "new_name", "rename_text_occurrences", "column", "diagnostics", "on_new_errors", "indent"});
        operations(definition, {"text", "replace_content", "replace_in_files", "insert_at_line", "replace_lines", "delete_lines"},
            "Edit non-code text: exact replacements (edits), literal or regex replace_content/replace_in_files (needle, repl), or 1-based line edits. dry_run previews a diff. Code files are refused while their language server works, except delete_lines of lines outside every symbol. Not for code: lsp method=edit.replace_in_symbol, or edit.replace_outside_symbols for imports.");
        auto& props = std::get<J::Object>(std::get<J::Object>(std::get<J::Object>(definition.value).at("inputSchema").value).at("properties").value);
        props["new_text"] = J::Object{{"type", "string"}, {"description", "Line insertion/replacement content."}};
        props["line"] = J::Object{{"type", "integer"}, {"description", "insert_at_line: 1-based insertion line; EOF allowed."}};
    } else if (name == "move_file") {
        operations(definition, {"filesystem"}, "Move a file or folder within the configured roots; imports are not rewritten. dry_run previews. Moves that update imports: lsp method=lsp.move_file.");
    }
    if (name == "write_file")
        std::get<J::Object>(definition.value)["description"] =
            "Create a file atomically, with missing parent folders. Replacing a file needs overwrite=true; a code file also "
            "needs expected_sha256, or allow_text_fallback while its language server fails. Encoding and line endings follow the replaced file, or the folder's EditorConfig, Git "
            "attributes and sibling files. Not for changing code inside a file: lsp method=edit.replace_in_symbol.";
    else if (name == "create_directory")
        std::get<J::Object>(definition.value)["description"] =
            "Create a folder and its missing parents within the configured roots; an existing folder is accepted.";
    erase_properties(definition, {"diagnostics"});
    auto& props = std::get<J::Object>(std::get<J::Object>(std::get<J::Object>(definition.value).at("inputSchema").value).at("properties").value);
    auto describe = [&](const char* key, const char* description) {
        std::get<J::Object>(props.at(key).value)["description"] = description;
    };
    if (name == "search") {
        describe("path", "File or directory scope for text search, in any configured root; omit for the workspace (first root).");
        describe("mode", "Text pattern syntax; default regex. multiline controls whether matches may span lines.");
        describe("intent", "Required by default for code lookups. Describe the task to rank matches. Counts and exhaustive scans need no intent.");
    } else if (name == "search_bytes") {
        describe("pattern", "One hex literal or byte regex, according to mode.");
        describe("patterns", "Up to 1000 byte patterns in one pass, using the same mode.");
        describe("line_numbers", "Include line numbers in JSON results; default false.");
    } else if (name == "list_dir") {
        describe("depth", "Directory traversal depth, 1-32; default 1.");
    } else if (name == "edit_file") {
        describe("timeout_ms", "Semantic LSP edits default to 180000 ms; text and line edits default to 30000 ms (range 1-300000).");
    } else if (name == "read_file" || name == "file_info" || name == "move_file" || name == "write_file") {
        describe("timeout_ms", "Whole request deadline, 1-300000 ms; semantic LSP operations default to 180000 ms and text/filesystem operations to 30000 ms.");
    }
    return definition;
}

// tools/list shows each tool's core fields only; every other field of its definition stays accepted (fallback_arguments
// and run_lsp_tool validate against the full definitions) and lsp method=help, arguments.topic=<tool> lists all of them.
// The tool list is resent on every agent step: shgrep's cost Claude agents about 15,000 tokens per step against 3,700
// for rg (#103). Lazy schema loading keeps tool choice while cutting per-step schema tokens (arXiv 2604.21816).
// A non-null description replaces a long contract text in the listing only; help keeps the full text.
struct ListedField {
    const char* name;
    const char* description;
};
// Schema diet (2026-11): tools/list sits in every request's cached prefix, so each listed token is paid on every agent
// turn (at the cache-read rate once warm). Listed descriptions keep parameter names, enums, requiredness and units and
// drop prose the help topics repeat; fields left out stay accepted, and lsp method=help, arguments.topic=<tool> lists
// all of them with their full contract text. Each tool description carries one minimal example call.
const std::map<std::string, std::vector<ListedField>>& listed_fields() {
    static const std::map<std::string, std::vector<ListedField>> fields{
        {"search", {{"operation", nullptr}, {"pattern", "Regex, or literal with mode=literal."},
            {"queries", "1-8 separate text searches, each an object of this tool's fields (pattern, intent, path, "
                        "include, exhaustive, max_results, context_lines...); a field a query leaves out uses the "
                        "top-level value. Use instead of pattern."},
            {"intent", "Required for code lookups by default. Shared across queries. On compound-name misses, inspect related spellings."},
            {"exhaustive", "Scan in file order. Beside queries it applies to every query; inside one query, to that query."},
            {"path", "File or folder; default the workspace."}, {"include", "Globs: \"*.cpp\", \"src/*\"."},
            {"mode", nullptr}, {"case_insensitive", nullptr}, {"word", "Whole words."},
            {"output", "Default lines."}, {"max_results", "1-10000."}}},
        {"search_bytes", {{"pattern", "Hex, or a byte regex with mode=regex."}, {"mode", nullptr},
            {"roots", "Absolute folders."}}},
        {"find_files", {{"glob", nullptr}, {"substring", nullptr}, {"roots", "Absolute folders."},
            {"max_results", "1-10000."}}},
        {"read_file", {{"path", "Relative to the first root, or absolute."}, {"paths", "Up to 32 paths."},
            {"offset", "First line, from 1."}, {"limit", "Line count; default 100 for text, unlimited for symbols."},
            {"windows", "Up to 16 {offset, limit} ranges; add path per range to read another file."},
            {"intent", "The task in words, without offset/limit: the best lines, at most 72."},
            {"metadata", "Adds size, mtime and sha256."}}},
        {"list_dir", {{"path", "Default the first root."}, {"depth", "1-32; default 1."}, {"max_results", "1-10000."}}},
        {"file_info", {{"path", "Relative to the first root, or absolute."}, {"paths", "Up to 32."}, {"operation", nullptr}}},
        // Line edits (start_line, end_line, line, new_text) are left to help: 4 edit_file calls in the 2026-11 runs.
        {"edit_file", {{"path", "Relative to the first root, or absolute."}, {"operation", nullptr},
            {"edits", "operation=text: 1-256 exact replacements."},
            {"files", "Up to eight {path, edits} groups instead of path and edits."},
            {"needle", "replace_content/replace_in_files: literal or regex."},
            {"repl", "Replacement; regex captures are $!1, $!2."},
            {"dry_run", "Diff only."}}},
        {"write_file", {{"path", "Relative to the first root, or absolute."}, {"content", nullptr},
            {"overwrite", nullptr}, {"expected_sha256", "SHA-256 of the file being replaced."}}},
        {"delete_file", {{"path", "Relative to the first root, or absolute."}, {"dry_run", "Check only."}}},
        {"move_file", {{"source", "Relative to the first root, or absolute."}, {"destination", "Same form as source."},
            {"dry_run", "Check only."}, {"overwrite", "Replace an existing file."}}},
        {"create_directory", {{"path", "Relative to the first root, or absolute."}}},
        {"lsp", {{"method", nullptr}, {"arguments", "The method's other fields; method=help with arguments.topic=<method> lists them."}}},
        {"repl", {{"calls", "1-32 named calls; 1-8 when one writes. With code, the cell reads their results using s.batch()."},
            {"preview_bytes", "Optional byte budget for successful structured read results; see help."},
            {"code", "C++26 cell. With calls, return or print only selected results."}, {"session_id", "At most 8 sessions by default (SHGREP_REPL_MAX_SESSIONS, 1-64)."},
            {"timeout_ms", "Whole request deadline in milliseconds."}}},
    };
    return fields;
}
// Listing descriptions, shorter than the contract text that help shows.
const char* listed_description(const std::string& name) {
    static const std::map<std::string, const char*> descriptions{
        {"lsp", "Language-server navigation and symbol edits: a definition and every use, one symbol's code, renames, reference-checked deletes, symbol edits. Not for where something happens (search). method=help lists methods and fields. Example: {\"method\":\"lsp.read_symbol\",\"arguments\":{\"name_path\":\"Foo/Run\",\"relative_path\":\"src/Foo.cs\"}}"},
        {"repl", "Use calls for reads, searches and edits. A successful batch returns every result in order. "
                 "Add code to filter batch results via s.batch(). "
                 "Search: fs.search with pattern, intent and output=lines for source excerpts; read: fs.read_file with path, offset, limit. "
                 "Symbols: lsp.read_symbol with name_path and path. Help: method=help; topic=discover:<task> finds methods. "
                 "Example: {\"calls\":[{\"method\":\"fs.search\",\"arguments\":{\"pattern\":\"Foo\",\"intent\":\"where Foo is created\"}},{\"method\":\"fs.search\",\"arguments\":{\"pattern\":\"Bar\",\"intent\":\"where Bar is created\"}}]}"},
        {"search_bytes", "Search raw bytes by hex literal or byte regex, with offsets. Text: use search. "
                         "Example: {\"pattern\":\"4d5a\"}"},
        {"find_files", "Find files by glob, name substring, exact name or type without reading them. Symbols: lsp. "
                       "Example: {\"glob\":\"**/*Controller.cs\"}"},
        {"read_file", "Read exact 1-based ranges with offset and limit, or batch up to 16 ranges with windows. "
                      "Without a range, text reads default to 100 lines. Use lsp.get_symbols_overview for an outline."},
        {"list_dir", "List a folder's files and subfolders, depth 1 by default. Example: {\"path\":\"src\"}"},
        {"file_info", "File size, mtime and sha256; operation=availability checks one code file's language server. "
                      "Example: {\"path\":\"src/app.cs\"}"},
        {"edit_file", "Edit text files: exact replacements in one file (edits) or several (files), replace_content/replace_in_files (needle, repl) or "
                      "1-based line edits; dry_run previews. Code inside a symbol: lsp edit.replace_in_symbol. "
                      "Example: {\"path\":\"README.md\",\"edits\":[{\"old_text\":\"v1\",\"new_text\":\"v2\"}]}"},
        {"write_file", "Create a file, with missing folders; replacing one needs overwrite=true, and a code file also "
                       "expected_sha256. Encoding and line endings follow the replaced file or the folder. "
                       "Example: {\"path\":\"docs/notes.md\",\"content\":\"# Notes\\n\"}"},
        {"delete_file", "Delete one file, not a folder; read it or dry_run first. Code with references: lsp "
                        "lsp.safe_delete_symbol. Example: {\"path\":\"old.txt\",\"dry_run\":true}"},
        {"move_file", "Move a file or folder; imports are not rewritten (lsp lsp.move_file does). "
                      "Example: {\"source\":\"a.txt\",\"destination\":\"docs/a.txt\"}"},
        {"create_directory", "Create a folder and its missing parents. Example: {\"path\":\"docs/api\"}"},
    };
    // Research 11 policy (SHGREP_SEARCH_LSP_POLICY): the descriptions say what the running policy does.
    static const std::map<std::string, const char*> upgraded{
        {"read_file", "Read exact 1-based ranges with offset and limit, or batch up to 16 ranges with windows. "
                      "Without a range, text reads default to 100 lines. Use lsp.get_symbols_overview for an outline."},
    };
    if (search_lsp_policy_upgrade())
        if (const auto found = upgraded.find(name); found != upgraded.end()) return found->second;
    const auto found = descriptions.find(name);
    return found == descriptions.end() ? nullptr : found->second;
}
// SHGREP_TOOLSET=compact (SearchContext::compact_toolset): six listed tools and fewer listed fields. The number of
// model requests per task costs more than the listing (handoff 2026-11-12: Codex re-sends 20-30k tokens on every
// request and the 13-tool listing is about 3k of that), so this listing keeps what a navigation or edit task uses and
// one example per tool. Fields left out stay accepted, and lsp method=help, arguments.topic=<tool> lists them.
// CONTRACT: every statement here must match the implementation, as for the full listing.
const std::map<std::string, std::vector<ListedField>>& compact_listed_fields() {
    static const std::map<std::string, std::vector<ListedField>> fields{
        {"investigate", {{"question", "The task in words; its words become the search terms."},
            {"view", "path:line, or path: 60 lines around that line instead of a search."},
            {"callers", "A symbol name path from the pack: also its reference sites."},
            {"expand", "A path already in the pack: that file's hunks."}, {"max_results", "Hunks in the pack; default 8."}}},
        {"search", {{"pattern", "Regex; literal with mode=literal."},
            {"queries", "1-8 separate text searches, each an object of this tool's fields (pattern, intent, path, "
                        "include, exhaustive, max_results, context_lines...); a field a query leaves out uses the "
                        "top-level value. Use instead of pattern."},
            {"intent", "Required for code lookups by default. Shared across queries. On compound-name misses, inspect related spellings."},
            {"exhaustive", "Scan in file order. Beside queries it applies to every query; inside one query, to that query."},
            {"path", "File or folder; default the workspace."}, {"include", "Globs: \"*.cs\", \"src/*\"."},
            {"mode", "Default regex."}, {"case_insensitive", nullptr}, {"context_lines", "0-100."},
            {"output", "Default lines."}, {"max_results", "1-10000."}}},
        {"read_file", {{"path", "Relative to the first root, or absolute."}, {"paths", "Up to 32 files in one call."},
            {"offset", "First line, from 1."}, {"limit", "Line count; default 100."},
            {"windows", "Up to 16 {offset, limit} ranges; add path per range to read another file."},
            {"intent", "The task in words: the best lines of the file."}}},
        {"edit_file", {{"path", "Relative to the first root, or absolute."},
            {"edits", "1-256 exact replacements. One edit with empty old_text creates a new file from new_text."},
            {"files", "Up to eight {path, edits} groups instead of path and edits."},
            {"dry_run", "Diff only."}}},
        {"lsp", {{"method", nullptr}, {"arguments", "The method's fields; method=help, arguments.topic=<method> lists them."}}},
        {"repl", {{"calls", "1-32 named calls; 1-8 when one writes. With code, the cell reads their results using s.batch()."},
            {"code", "C++26 cell. With calls, return or print only selected results."},
            {"preview_bytes", "Optional byte budget for structured read previews."},
            {"rerank_query", "Task in words for Loom to rerank read evidence; low scores are dropped."},
            {"session_id", "Keeps declarations between cells."}, {"timeout_ms", "Request deadline in milliseconds."}}},
    };
    return fields;
}
const char* compact_listed_description(const std::string& name) {
    if (name == "repl") return listed_description(name);
    static const std::map<std::string, const char*> descriptions{
        {"investigate", "Find evidence for a question in words in one call: one ranked search, its best hunks, "
                        "and the enclosing block of each. Use search for a known pattern. "
                        "Example: {\"question\":\"where the swapchain is rebuilt after a resize\"}"},
        {"search", "Search file text by regex or literal pattern. With intent (the task in words) the best 10 hunks "
                   "return, each led by its enclosing function or class; the first 3 functions of 120 lines or fewer "
                   "are shown whole, also with exhaustive=true (no read_file needed); max_results up to 100 returns "
                   "more, exhaustive=true gives scan order. "
                   "Example: {\"pattern\":\"Swapchain\",\"intent\":\"where the swapchain is rebuilt after a resize\"}"},
        {"read_file", "Read exact line ranges with offset and limit. Use windows for different ranges in one call. "
                      "Use lsp.read_symbol for a named body."},
        {"edit_file", "Exact replacements in one file (path, edits) or several (files). In code, give each edit a unique "
                      "old_text that does not span two symbols. A new file: one edit with old_text \"\" and the whole file "
                      "as new_text, in the same batch as the edits that use it. Renames: lsp. "
                      "Example: {\"path\":\"src/a.py\",\"edits\":[{\"old_text\":\"v1\",\"new_text\":\"v2\"}]}"},
        {"lsp", "Language-server navigation and symbol edits: a definition and every use (lsp.navigate, body and "
                "references in one call), one symbol's code, renames, symbol edits (edit.replace_in_symbol). name_path "
                "is Class/Method; method=help with arguments.topic=<method> lists a method's fields. "
                "Example: {\"method\":\"lsp.read_symbol\",\"arguments\":{\"name_path\":\"Foo/Run\",\"relative_path\":\"src/Foo.cs\"}}"},
    };
    // Research 11 policy (SHGREP_SEARCH_LSP_POLICY): the description says what the running policy does.
    if (name == "read_file" && search_lsp_policy_upgrade())
        return "Read exact line ranges with offset and limit. Use windows for different ranges in one call. "
               "Without a range, text reads default to 100 lines. Use lsp.get_symbols_overview for an outline.";
    const auto found = descriptions.find(name);
    return found == descriptions.end() ? nullptr : found->second;
}
// Nested schemas (array items and their own properties, at any depth) lose descriptions and additionalProperties:
// the listed field's own description names what they hold, and help keeps the full text. edit_file files kept the
// descriptions of edits[].old_text/new_text/replace_all two levels down, resent on every request.
void strip_nested_descriptions(J& schema) {
    auto* object = std::get_if<J::Object>(&schema.value);
    if (!object) return;
    object->erase("description");
    object->erase("additionalProperties");
    if (const auto items = object->find("items"); items != object->end()) strip_nested_descriptions(items->second);
    if (const auto nested = object->find("properties"); nested != object->end())
        if (auto* fields = std::get_if<J::Object>(&nested->second.value))
            for (auto& [field_name, field] : *fields) { (void)field_name; strip_nested_descriptions(field); }
}
// Reduces a tool definition to its listed fields. Required fields are always kept. additionalProperties is dropped so
// a client does not refuse an unlisted field before shgrep validates it. An operation enum with one value is left
// out (it is the default), and nested item fields lose their descriptions (help keeps them). The server
// instructions say once how to list the other fields (tool_manual), instead of a sentence on every tool.
// compact uses the compact toolset's tables (compact_listed_fields).
J listed_definition(J definition, bool compact = false) {
    auto& object = std::get<J::Object>(definition.value);
    const std::string name = object.at("name").string();
    const auto& tables = compact ? compact_listed_fields() : listed_fields();
    const auto table = tables.find(name);
    if (table == tables.end()) return definition;
    if (const char* description = compact ? compact_listed_description(name) : listed_description(name))
        object["description"] = description;
    auto& schema = std::get<J::Object>(object.at("inputSchema").value);
    auto& properties = std::get<J::Object>(schema.at("properties").value);
    J::Object kept;
    for (const auto& field : table->second) {
        const auto it = properties.find(field.name);
        if (it == properties.end()) continue;
        J value = it->second;
        if (auto* fields = std::get_if<J::Object>(&value.value)) {
            if (field.description) (*fields)["description"] = field.description;
            // The 30 method names cost more than they guide: method=help lists them with their fields.
            if (name == "lsp" && std::string_view(field.name) == "method") fields->erase("enum");
            if (const J* values = value.get("enum"); std::string_view(field.name) == "operation" && values &&
                std::holds_alternative<J::Array>(values->value) && values->array().size() == 1) continue;
            if (const auto items = fields->find("items"); items != fields->end()) {
                // search queries repeat the tool's own fields (13 typed properties with two enums): the description
                // names them, and a query is validated against the full contract when it arrives.
                if (name == "search" && std::string_view(field.name) == "queries")
                    items->second = J::Object{{"type", "object"}};
                else
                    strip_nested_descriptions(items->second);
            }
        }
        kept.emplace(field.name, std::move(value));
    }
    if (const auto required = schema.find("required"); required != schema.end())
        for (const auto& field : required->second.array())
            if (!kept.contains(field.string()) && properties.contains(field.string()))
                kept.emplace(field.string(), properties.at(field.string()));
    properties = std::move(kept);
    schema.erase("additionalProperties");
    return definition;
}
// Help for a whole tool: every field the tool accepts, with its full description (the listing shows core fields only).
std::string type_text(const J& schema) {
    if (const J* values = schema.get("enum")) {
        std::string text;
        for (const auto& value : values->array()) text += (text.empty() ? "" : "|") + value.string();
        return text;
    }
    const J* type = schema.get("type");
    if (!type || !std::holds_alternative<std::string>(type->value)) return "any";
    if (type->string() == "array")
        if (const J* items = schema.get("items")) return "array of " + type_text(*items);
    return type->string();
}
J tool_fields_help(const J& definition, const std::string& format) {
    if (format == "json") return J::Object{{"tool", *definition.get("name")}, {"inputSchema", *definition.get("inputSchema")}};
    std::string text = definition.get("name")->string() + ": " + definition.get("description")->string() + "\nFields:\n";
    const J* schema = definition.get("inputSchema");
    std::set<std::string> required;
    if (const J* names = schema->get("required"))
        for (const auto& field : names->array()) required.insert(field.string());
    for (const auto& [field, value] : schema->get("properties")->object()) {
        text += "  " + field + " (" + type_text(value) + (required.contains(field) ? ", required" : "") + ")";
        if (const J* description = value.get("description"); description && std::holds_alternative<std::string>(description->value))
            text += ": " + description->string();
        text += "\n";
    }
    text += "Every tool also takes max_output_bytes (512-1048576; longer output continues with continue) and offload_output "
            "(default true: text over 32000 bytes is saved to a file with a preview; false returns it inline; lsp saves "
            "only above 65536 bytes).\n";
    return text;
}
struct Method {
    std::string name, tool, operation;
    std::vector<std::string> positional;
    J::Object defaults;
    std::map<std::string, std::string> aliases;
    bool writes = false;
};
const std::vector<Method>& methods() {
    static const auto list = [] {
        std::vector<Method> out;
        auto add = [&](std::string name, std::string tool, std::string operation,
                       std::vector<std::string> positional, bool writes = false) -> Method& {
            out.push_back({std::move(name), std::move(tool), std::move(operation), std::move(positional), {},
                {{"relative_path", "path"}, {"name_path_pattern", "name_path"}, {"min_severity", "severity"}}, writes});
            return out.back();
        };
        add("lsp.get_symbols_overview", "read_file", "overview", {"relative_path", "depth"}).defaults = {{"format", "json"}};
        add("lsp.find_symbol", "search", "symbols", {"name_path_pattern", "depth", "relative_path", "include_body", "include_info"});
        add("lsp.search_by_meaning", "search", "meaning", {"intent", "relative_path", "max_results"}).aliases["query"] = "intent";
        add("lsp.find_referencing_symbols", "search", "references", {"name_path", "relative_path"});
        add("lsp.find_implementations", "search", "implementation", {"name_path", "relative_path"});
        add("lsp.find_declaration", "search", "declaration", {"relative_path", "name_path"});
        add("lsp.find_definition", "search", "definition", {"relative_path", "name_path"});
        add("lsp.find_type_definition", "search", "type_definition", {"relative_path", "name_path"});
        add("lsp.hover", "search", "hover", {"relative_path", "name_path"});
        add("lsp.read_symbol", "read_file", "symbol", {"name_path", "relative_path"});
        // Composite: definition body plus references in one call (navigate_symbol).
        add("lsp.navigate", "search", "", {"name_path", "relative_path"});
        // Call hierarchy and flow: who calls this, what it calls, and the chain between them. All three come from the
        // server's semantic model (see lsp.cpp), so a serious repo gets compiler-grade edges, not name guesses.
        add("lsp.find_callers", "search", "incoming_calls", {"name_path", "relative_path"});
        add("lsp.find_callees", "search", "outgoing_calls", {"name_path", "relative_path"});
        add("lsp.trace_flow", "search", "trace_flow", {"name_path", "relative_path", "direction", "depth", "target"});
        add("lsp.list_symbols", "list_dir", "overview", {"relative_path", "depth"}).defaults = {{"format", "json"}};
        add("lsp.find_files", "find_files", "lsp", {"relative_path"});
        add("lsp.get_diagnostics_for_file", "file_info", "diagnostics", {"relative_path", "start_line", "end_line", "min_severity"});
        auto& diagnostics = add("lsp.get_diagnostics_for_symbol", "file_info", "diagnostics", {"name_path", "relative_path"});
        diagnostics.defaults = {{"group_by_symbol", true}};
        diagnostics.aliases["reference_file"] = "path";
        add("lsp.restart_language_server", "file_info", "restart", {"relative_path"});
        add("lsp.status", "file_info", "lsp", {"relative_path"});
        add("lsp.availability", "file_info", "availability", {"relative_path"});
        add("lsp.rename_symbol", "edit_file", "rename", {"name_path", "relative_path", "new_name"}, true);
        add("lsp.safe_delete_symbol", "edit_file", "safe_delete", {"name_path_pattern", "relative_path"}, true);
        add("lsp.move_file", "move_file", "refactor", {"source", "destination"}, true);
        for (const auto& [name, operation] : std::vector<std::pair<std::string, std::string>>{
                {"replace_symbol_body", "symbol"}, {"insert_before_symbol", "insert_before"}, {"insert_after_symbol", "insert_after"}}) {
            auto& method = add("edit." + name, "edit_file", operation, {"name_path", "relative_path", "body"}, true);
            method.aliases["body"] = "new_text";
        }
        auto& partial = add("edit.replace_in_symbol", "edit_file", "replace_in_symbol",
                            {"name_path", "relative_path", "needle", "repl"}, true);
        partial.aliases["old_text"] = "needle";
        partial.aliases["new_text"] = "repl";
        auto& insertion = add("edit.insert_in_symbol", "edit_file", "insert_in_symbol",
                              {"name_path", "relative_path", "line", "new_text"}, true);
        insertion.aliases["body"] = "new_text";
        insertion.aliases["content"] = "new_text";
        auto& outside_replace = add("edit.replace_outside_symbols", "edit_file", "replace_outside_symbols",
                                    {"relative_path", "needle", "repl"}, true);
        outside_replace.aliases["old_text"] = "needle";
        outside_replace.aliases["new_text"] = "repl";
        auto& outside_insert = add("edit.insert_outside_symbols", "edit_file", "insert_outside_symbols",
                                   {"relative_path", "line", "new_text"}, true);
        outside_insert.aliases["body"] = "new_text";
        outside_insert.aliases["content"] = "new_text";
        add("edit.replace_content", "edit_file", "replace_content", {"relative_path", "needle", "repl", "mode", "allow_multiple_occurrences"}, true);
        add("edit.replace_in_files", "edit_file", "replace_in_files", {"needle", "repl", "mode", "relative_path"}, true).defaults = {{"path", "."}};
        add("edit.delete_lines", "edit_file", "delete_lines", {"relative_path", "start_line", "end_line"}, true);
        add("edit.replace_lines", "edit_file", "replace_lines", {"relative_path", "start_line", "end_line", "content"}, true).aliases["content"] = "new_text";
        add("edit.insert_at_line", "edit_file", "insert_at_line", {"relative_path", "line", "content"}, true).aliases["content"] = "new_text";
        add("edit.edit_file", "edit_file", "text", {"relative_path", "edits"}, true);
        auto& read = add("fs.read_file", "read_file", "text", {"relative_path", "start_line", "end_line"});
        read.aliases["start_line"] = "offset";
        add("fs.list_dir", "list_dir", "filesystem", {"relative_path", "depth"}).defaults = {{"path", "."}};
        auto& find = add("fs.find_file", "find_files", "filesystem", {"file_mask", "relative_path"});
        find.aliases["file_mask"] = "glob";
        find.defaults = {{"output", "json"}};
        auto& find_many = add("fs.find_files", "find_files", "filesystem", {});
        find_many.defaults = {{"output", "json"}};
        find_many.aliases["relative_path"] = "path";
        find_many.aliases["pattern"] = "glob";
        auto& search = add("fs.search_for_pattern", "search", "text", {"substring_pattern", "relative_path"});
        search.aliases["substring_pattern"] = "pattern";
        search.aliases["query"] = "pattern";
        search.aliases["context_lines_before"] = "before_lines";
        search.aliases["context_lines_after"] = "after_lines";
        search.aliases["paths_include_glob"] = "include";
        search.aliases["paths_exclude_glob"] = "exclude";
        search.defaults = {{"multiline", true}, {"output", "json"}};
        add("fs.search_bytes", "search_bytes", "", {"pattern"}).defaults = {{"output", "json"}};
        // One named call answers a question in words: the REPL batch reaches the same evidence pack as the tool.
        add("investigate", "investigate", "", {"question"}).aliases["query"] = "question";
        add("fs.file_info", "file_info", "metadata", {"relative_path"});
        add("fs.create_text_file", "write_file", "", {"relative_path", "content"}, true).defaults = {{"overwrite", true}};
        add("fs.write_file", "write_file", "", {"relative_path", "content"}, true);
        add("fs.delete_file", "delete_file", "", {"relative_path"}, true);
        add("fs.move_file", "move_file", "filesystem", {"source", "destination"}, true);
        add("fs.create_directory", "create_directory", "", {"relative_path"}, true);
        return out;
    }();
    return list;
}
const Method* find_method(const std::string& name, bool direct = false) {
    const auto& list = methods();
    const auto lookup = [&](std::string_view key) -> const Method* {
        const auto found = std::find_if(list.begin(), list.end(),
            [&](const auto& method) { return method.name == key; });
        return found == list.end() ? nullptr : &*found;
    };
    // Models write the facade prefix they see in help ("s.fs.search"); strip it instead of spending a turn on the refusal.
    const std::string bare = name.starts_with("s.") ? name.substr(2) : name;
    if (!direct && (bare == "search" || bare == "fs.search")) return lookup("fs.search_for_pattern");
    // The facade namespace names the tool after the dot, as fs.search does for search.
    if (!direct && bare == "fs.investigate") return lookup("investigate");
    const auto* exact = lookup(bare);
    if (exact || !direct) return exact;
    // The direct MCP entry point is named lsp; clients may qualify edit methods with it.
    if (bare.starts_with("lsp.edit.")) return lookup(std::string_view(bare).substr(4));
    if (bare.starts_with("lsp.")) return lookup("edit." + bare.substr(4));
    return nullptr;
}
// A wrong method name is an agent-fixable call, not a failure the user must hear about: the message lists the accepted
// methods and one corrected call, and run_repl throws it as a UsageError so no failure banner is added (#103).
std::string unknown_repl_method(const std::string& name) {
    // A wrong method name is fixed by the next call, so the message stays short: a dozen names plus where the rest
    // are costs far fewer tokens than all fifty on every refusal (#114).
    constexpr size_t shown_methods = 12;
    std::string message = "unknown repl method: " + name + ". Methods:";
    size_t shown = 0;
    for (const auto& method : methods()) {
        if (shown++ == shown_methods) {
            message += " and " + std::to_string(methods().size() - shown_methods) + " more";
            break;
        }
        message += " " + method.name;
    }
    message += "; call method=help for the full list. Example: {\"calls\":[{\"method\":\"investigate\",\"arguments\":"
               "{\"question\":\"where the swapchain is rebuilt\"}}]}";
    return message;
}
bool semantic_method(const Method& method);
// Navigation methods whose results are source locations (references, implementations, definitions).
bool location_method(const Method& method) {
    return method.name == "lsp.find_referencing_symbols" || method.name == "lsp.find_implementations" ||
           method.name == "lsp.find_definition" || method.name == "lsp.find_declaration" ||
           method.name == "lsp.find_type_definition";
}
// Location results as grep-style rows grouped by file in first-seen order: line number, the line's code and the
// enclosing symbol. Agents read results like grep output and rarely page past the first part (arXiv 2405.15793,
// 2608.13568, 2608.26130); format=json keeps every field.
std::string render_locations(const J& value) {
    const J* items = value.get("results");
    if (!items || !std::holds_alternative<J::Array>(items->value)) return value.dump() + "\n";
    const auto field = [](const J& item, const char* key) -> std::string {
        const J* found = item.get(key);
        return found && std::holds_alternative<std::string>(found->value) ? found->string() : std::string();
    };
    std::vector<std::string> order;
    std::map<std::string, std::string> rows;
    for (const auto& item : items->array()) {
        const std::string path = field(item, "path");
        if (!rows.contains(path)) order.push_back(path);
        std::string& row = rows[path];
        const J* line = item.get("line");
        row += "  " + (line && std::holds_alternative<int64_t>(line->value) ? std::to_string(line->integer()) : std::string("?")) + ": ";
        row += field(item, "line_text");
        if (const std::string symbol = field(item, "symbol"); !symbol.empty()) row += "    [in " + symbol + "]";
        row += "\n";
    }
    const size_t count = items->array().size();
    // Partial first: agents act on what they read first and rarely question a tool's answer (arXiv 2606.14476).
    std::string out;
    if (const J* partial = value.get("partial"); partial && std::holds_alternative<bool>(partial->value) && partial->boolean())
        out += partial_results_note("");
    out += "[" + std::to_string(count) + " location" + (count == 1 ? "" : "s") + " in " +
           std::to_string(order.size()) + " file" + (order.size() == 1 ? "" : "s") + " | source: lsp]\n";
    for (const auto& path : order) out += path + "\n" + rows[path];
    if (!count) out += "(no locations)\n";
    std::string notes;
    for (const char* key : {"outside_roots", "stale_locations", "ignored_locations", "symbols_omitted"})
        if (const J* number = value.get(key); number && std::holds_alternative<int64_t>(number->value) && number->integer())
            notes += std::string(notes.empty() ? "" : ", ") + key + "=" + std::to_string(number->integer());
    if (!notes.empty()) out += "[lsp result notes: " + notes + "]\n";
    return out;
}

// Hover as text: a header with the file and the hovered position, then the server's own text (markdown or plain,
// code blocks kept). format=json keeps the raw LSP Hover object.
std::string render_hover(const J& value) {
    const J* hover = value.get("hover");
    std::string header = "[hover";
    if (const J* path = value.get("path"); path && std::holds_alternative<std::string>(path->value)) header += " " + path->string();
    if (hover && std::holds_alternative<J::Object>(hover->value))
        if (const J* range = hover->get("range"))
            if (const J* start = range->get("start"))
                if (const J* line = start->get("line"); line && std::holds_alternative<int64_t>(line->value)) {
                    header += ":" + std::to_string(line->integer() + 1);
                    if (const J* column = start->get("character"); column && std::holds_alternative<int64_t>(column->value))
                        header += ":" + std::to_string(column->integer() + 1);
                }
    header += " | source: lsp]\n";
    if (!hover || !std::holds_alternative<J::Object>(hover->value)) return header + "(no information at this position)\n";
    std::string text;
    // contents: MarkupContent {kind, value}, a MarkedString (string or {language, value}), or an array of those.
    const auto append = [&](const J& part) {
        if (std::holds_alternative<std::string>(part.value)) text += part.string();
        else if (const J* body = part.get("value"); body && std::holds_alternative<std::string>(body->value)) {
            const J* language = part.get("language");
            if (language && std::holds_alternative<std::string>(language->value))
                text += "```" + language->string() + "\n" + body->string() + "\n```";
            else text += body->string();
        }
        text += "\n";
    };
    if (const J* contents = hover->get("contents")) {
        if (std::holds_alternative<J::Array>(contents->value)) for (const auto& part : contents->array()) append(part);
        else append(*contents);
    }
    const size_t first = text.find_first_not_of("\r\n");
    if (first == std::string::npos) return header + "(no information at this position)\n";
    const size_t last = text.find_last_not_of("\r\n");
    return header + text.substr(first, last - first + 1) + "\n";
}
J::Object method_properties(const Method& method) {
    if (method.name == "lsp.find_callers" || method.name == "lsp.find_callees" || method.name == "lsp.trace_flow") {
        J::Object properties{
            {"path", J::Object{{"type", "string"}, {"description", "File holding the entry symbol; default the workspace."}}},
            {"name_path", J::Object{{"type", "string"}, {"description", "Class/Method, Class::Method or a plain name of a function or method."}}}};
        if (method.name == "lsp.trace_flow") {
            properties["direction"] = J::Object{{"type", "string"}, {"enum", J::Array{"incoming", "outgoing"}},
                {"description", "incoming: who calls the entry (default). outgoing: what the entry calls. "
                                "callers/backward/up/upstream and callees/forward/down/downstream are folded onto them."}};
            properties["depth"] = J::Object{{"type", "integer"}, {"minimum", 1}, {"maximum", 8}, {"default", 4},
                {"description", "Hops to follow, default 4."}};
            properties["target"] = J::Object{{"type", "string"},
                {"description", "The symbol the chain has to reach, such as VulkanSwapchain::Recreate. The reply is then "
                                "the one verified path from the entry to it, every step with the call site that proves the "
                                "edge; found=false reports how far the walk got instead."}};
        }
        properties["format"] = J::Object{{"type", "string"}, {"enum", J::Array{"text", "json"}},
            {"description", "Default text."}};
        return properties;
    }
    if (method.name == "lsp.navigate")
        return J::Object{
            {"path", J::Object{{"type", "string"}, {"description", "File or folder holding the symbol; default the workspace."}}},
            {"name_path", J::Object{{"type", "string"}, {"description", "Class/Method, Class::Method or a plain name."}}},
            {"body_lines", J::Object{{"type", "integer"}, {"minimum", 1}, {"maximum", 2000},
                {"description", "Body lines shown, default 120; the rest continues with lsp.read_symbol offset."}}},
            {"max_references", J::Object{{"type", "integer"}, {"minimum", 0}, {"maximum", 500},
                {"description", "References listed, default 20; 0 skips them."}}},
            {"include_body", J::Object{{"type", "boolean"}, {"description", "Default true."}}},
            {"format", J::Object{{"type", "string"}, {"enum", J::Array{"text", "json"}}, {"description", "Default text."}}}};
    const auto& original = backend_definitions().at(method.tool).get("inputSchema")->get("properties")->object();
    J::Object properties = original;
    properties.erase("operation");
    if (method.tool == "search" && method.operation == "meaning") {
        const std::set<std::string> allowed{"intent", "path", "max_results", "timeout_ms", "max_output_bytes"};
        for (auto it = properties.begin(); it != properties.end();)
            if (!allowed.contains(it->first)) it = properties.erase(it); else ++it;
        properties["max_results"] = J::Object{{"type", "integer"}, {"minimum", 1}, {"maximum", 1000}, {"default", 10}};
    } else if (method.tool == "search" && method.operation != "text") {
        const std::set<std::string> allowed{"path", "name_path", "pattern", "patterns", "include_body", "full_lines", "substring_matching",
            "line", "column", "include_declaration", "timeout_ms", "include_info", "include_kinds", "exclude_kinds", "depth",
            "direction", "target", "allow_text_fallback"};
        for (auto it = properties.begin(); it != properties.end();)
            if (!allowed.contains(it->first)) it = properties.erase(it); else ++it;
        const bool hierarchy = method.operation == "incoming_calls" || method.operation == "outgoing_calls" ||
                               method.operation == "trace_flow";
        if (method.operation == "symbols") { properties.erase("line"); properties.erase("column"); }
        else if (hierarchy) {
            // Direction and depth are this operation's own fields; the text-search filters it inherits do not apply.
            for (const char* key : {"include_info", "include_kinds", "exclude_kinds", "substring_matching", "patterns",
                                    "include_body", "full_lines", "include_declaration", "line", "column", "pattern"})
                properties.erase(key);
        } else for (const char* key : {"depth", "direction", "include_info", "include_kinds", "exclude_kinds", "substring_matching", "patterns"})
            properties.erase(key);
        if (!hierarchy) properties.erase("direction");
        // A target belongs to the flow walk alone: the call-hierarchy lists answer about one symbol, not a path.
        if (method.operation != "trace_flow") properties.erase("target");
        if (method.operation != "references") properties.erase("include_declaration");
        if (method.operation != "symbols" && method.operation != "references") properties.erase("full_lines");
        if (method.operation == "hover") properties.erase("include_body");
    } else if (method.tool == "file_info" && method.operation != "metadata") {
        for (auto it = properties.begin(); it != properties.end();) {
            const bool keep = it->first == "path" || it->first == "paths" || it->first == "timeout_ms" ||
                (method.operation == "diagnostics" && (it->first == "name_path" || it->first == "severity" ||
                 it->first == "start_line" || it->first == "end_line" || it->first == "group_by_symbol" || it->first == "check"));
            if (!keep) it = properties.erase(it); else ++it;
        }
        if (method.operation == "availability") properties.erase("paths");
    } else if (method.tool == "read_file" && method.operation != "text") {
        properties.erase("outline_first");
        properties.erase("windows");
        if (method.operation == "overview") {
            properties.erase("line_numbers");
            properties.erase("name_path"); properties.erase("offset"); properties.erase("limit"); properties.erase("full_lines");
        } else {
            for (const char* key : {"depth", "include_kinds", "exclude_kinds"}) properties.erase(key);
            properties["offset"] = J::Object{{"type", "integer"}, {"minimum", 1},
                {"description", "First line relative to the selected symbol, starting at 1. Requires successful symbol resolution; output labels use absolute source lines."}};
            properties["limit"] = J::Object{{"type", "integer"}, {"minimum", 1},
                {"description", "Maximum symbol body lines; omit to read the remaining body. next_offset continues a partial read."}};
        }
    } else if (method.tool == "edit_file" && (method.operation == "symbol" || method.operation == "insert_before" ||
                method.operation == "insert_after" || method.operation == "rename" || method.operation == "safe_delete" ||
                method.operation == "replace_in_symbol" || method.operation == "insert_in_symbol" ||
                method.operation == "replace_outside_symbols" || method.operation == "insert_outside_symbols")) {
        const std::set<std::string> allowed{"path", "name_path", "new_name", "rename_text_occurrences", "new_text", "line", "column",
            "needle", "repl", "mode", "allow_multiple_occurrences", "indent",
            "diagnostics", "on_new_errors", "timeout_ms", "dry_run", "expected_sha256", "expected_mtime", "max_output_bytes"};
        for (auto it = properties.begin(); it != properties.end();)
            if (!allowed.contains(it->first)) it = properties.erase(it); else ++it;
        if (method.operation != "rename") {
            properties.erase("new_name"); properties.erase("column"); properties.erase("rename_text_occurrences");
            if (method.operation != "insert_in_symbol" && method.operation != "insert_outside_symbols") properties.erase("line");
        } else { properties.erase("new_text"); properties.erase("on_new_errors"); }
        if (method.operation == "safe_delete" || method.operation == "replace_in_symbol" || method.operation == "replace_outside_symbols") properties.erase("new_text");
        if (method.operation != "insert_in_symbol") properties.erase("indent");
        if (method.operation != "replace_in_symbol" && method.operation != "replace_outside_symbols")
            for (const char* key : {"needle", "repl", "mode", "allow_multiple_occurrences"}) properties.erase(key);
        if (method.operation == "replace_outside_symbols" || method.operation == "insert_outside_symbols") {
            properties.erase("name_path");
            if (method.operation == "replace_outside_symbols")
                std::get<J::Object>(properties.at("needle").value)["description"] =
                    "Literal or PCRE2 regex matched outside protected LSP symbol ranges, including namespace and module gaps. Matches crossing protected ranges fail; matches entirely inside them are ignored. Protection depends on server symbol coverage.";
            else std::get<J::Object>(properties.at("line").value)["description"] =
                    "Absolute 1-based insertion line outside protected LSP symbol ranges.";
        }
        if (method.operation == "replace_in_symbol") {
            std::get<J::Object>(properties.at("needle").value)["description"] =
                "Literal or PCRE2 regex matched only inside the selected symbol. Requires one unambiguous match unless allow_multiple_occurrences=true.";
            std::get<J::Object>(properties.at("repl").value)["description"] =
                "Replacement text; regex captures use $!1 etc. Unchanged lines keep their endings; new lines inherit the nearby style. Content outside matched spans is preserved.";
        }
        if (method.operation == "insert_in_symbol")
            std::get<J::Object>(properties.at("line").value)["description"] =
                "Absolute 1-based source line at which to insert. Its start must lie inside the selected symbol. "
                "Indentation is supplied verbatim by default; indent=match prefixes the target line whitespace to each nonblank inserted line.";
        if (properties.contains("max_output_bytes"))
            std::get<J::Object>(properties.at("max_output_bytes").value)["description"] =
                "Final MCP response byte limit, 512-1048576. Text responses paginate losslessly using top-level continue; structured JSON must fit. "
                "Inside a REPL cell the smallest requested limit applies to the final response; facade Values remain complete.";
        if (properties.contains("new_text"))
            std::get<J::Object>(properties.at("new_text").value)["description"] =
                "Replacement or inserted code. Unchanged lines keep their endings; new lines inherit the nearby style; "
                "before/after insertion preserves supplied leading and trailing newlines and code indentation.";
    } else if (method.name.starts_with("fs.") || method.name == "edit.edit_file" ||
               method.operation == "replace_content" || method.operation == "replace_in_files" ||
               method.operation == "delete_lines" || method.operation == "replace_lines" || method.operation == "insert_at_line") {
        properties = fallback_definition(method.tool).get("inputSchema")->get("properties")->object();
        properties.erase("operation");
        if (method.tool == "search") properties.erase("queries");
        if (method.tool == "edit_file") {
            properties.erase("files");
            if (method.operation == "replace_content") properties.emplace("diagnostics", original.at("diagnostics"));
        }
    }
    if (method.tool == "list_dir" && method.operation == "overview")
        for (const char* key : {"hidden", "no_ignore", "max_results", "max_output_bytes"}) properties.erase(key);
    if (method.tool == "find_files" && method.operation == "lsp") {
        const std::set<std::string> allowed{"path", "timeout_ms"};
        for (auto it = properties.begin(); it != properties.end();)
            if (!allowed.contains(it->first)) it = properties.erase(it); else ++it;
    }
    if (method.name == "lsp.get_diagnostics_for_symbol") properties.erase("check");
    if (method.name == "fs.read_file") properties["end_line"] = J::Object{{"type", "integer"}, {"description", "Optional last 1-based line, inclusive; omit for the default 100-line window or use -1 for all remaining lines."}};
    if (method.name == "lsp.read_symbol")
        properties["depth"] = J::Object{{"type", "integer"}, {"enum", J::Array{0}},
            {"description", "Accepted as 0 for compatibility; the selected symbol body is returned."}};
    if (method.name == "fs.search_for_pattern")
        properties["case_sensitive"] = J::Object{{"type", "boolean"}, {"description", "Inverse of case_insensitive; supply only one."}};
    if (method.name == "fs.find_file" || method.name == "fs.find_files") {
        if (method.name == "fs.find_file") properties.erase("roots");
        properties["path"] = J::Object{{"type", "string"}, {"description", "Directory scope; mutually exclusive with roots."}};
    }
    if (method.aliases.contains("relative_path") && properties.contains("path")) {
        auto& path = std::get<J::Object>(properties.at("path").value);
        const auto description = path.find("description");
        const std::string existing = description == path.end() ? std::string{} : description->second.string();
        path["description"] = existing + (existing.empty() ? "" : " ") +
            "Accepts a path relative to the first configured root, or a full absolute path within any configured root.";
    }
    if (method.name == "lsp.rename_symbol")
        std::get<J::Object>(properties.at("new_name").value)["description"] =
            "New name passed to the language server. Proposed target files are synchronized and replanned before snapshot-checked writes.";
    if (method.name == "lsp.status" || method.name == "lsp.restart_language_server")
        properties["detail"] = J::Object{{"type", "string"}, {"enum", J::Array{"summary", "full"}}, {"default", "summary"},
            {"description", "Summary reports server identity, document count, indexing state, available failure reason, process_id, memory in bytes, idle_timeout_ms and uptime_seconds (null when not running). full also includes capabilities and configuration details. Direct status defaults to text; format=json returns structured data."}};
    if (semantic_method(method)) {
        const bool overview = method.operation == "overview";
        const bool compact_symbols = method.name == "lsp.find_symbol" || location_method(method);
        properties["format"] = J::Object{{"type", "string"},
            {"enum", overview ? J::Array{"json", "text", "outline", "compact"} :
                compact_symbols ? J::Array{"json", "text", "compact"} : J::Array{"json", "text"}},
            {"description", "Presentation only. json preserves structured/rowpack results. Direct bodies/diffs and lsp.status default to readable text; "
                            "direct find_symbol without bodies, overviews, references, implementations and definitions default to compact. "
                            "REPL values default to structured data. outline/compact render named symbol kinds, names and line ranges "
                            "(find_symbol also shows line_text); for locations, compact and text group rows by file with line number, "
                            "the line's code and the enclosing symbol. compact does not include bodies."}};
    }
    return properties;
}
std::string accepted_arguments(const Method& method, const J::Object& properties) {
    std::set<std::string> keys;
    for (const auto& [key, value] : properties) { (void)value; keys.insert(key); }
    for (const auto& [alias, canonical] : method.aliases)
        if (properties.contains(canonical)) keys.insert(alias);
    std::string message = "; accepted arguments: ";
    bool first = true;
    for (const auto& key : keys) { message += (first ? "" : ", ") + key; first = false; }
    if (method.name == "lsp.find_files")
        message += ". For filename glob or substring filters, use the find_files tool or s.fs.find_files";
    return message;
}
J semantic_arguments_schema(const Method& method);

std::set<std::string> discovery_words(std::string_view text) {
    std::set<std::string> words;
    std::string word;
    const auto flush = [&] {
        if (!word.empty()) words.insert(std::move(word));
        word.clear();
    };
    bool previous_lower = false;
    for (const unsigned char ch : text) {
        const bool upper = ch >= 'A' && ch <= 'Z';
        const bool lower = ch >= 'a' && ch <= 'z';
        if (upper && previous_lower) flush();
        if (upper || lower || (ch >= '0' && ch <= '9'))
            word.push_back(static_cast<char>(upper ? ch + ('a' - 'A') : ch));
        else flush();
        previous_lower = lower;
    }
    flush();
    return words;
}

bool discovery_topic(std::string_view topic) {
    return topic == "discover" || topic.starts_with("discover:");
}

J::Array discover_methods(std::string_view topic, const SearchContext& context, bool direct) {
    std::string_view query = topic == "discover" ? std::string_view{} : topic.substr(9);
    if (query.size() > 256) throw UsageError("discovery query must be at most 256 bytes");
    const auto first = query.find_first_not_of(" \t\r\n");
    if (first == std::string_view::npos) query = {};
    else query = query.substr(first, query.find_last_not_of(" \t\r\n") - first + 1);
    auto terms = discovery_words(query);
    for (const auto* stop : {"a", "an", "and", "for", "in", "of", "the", "to", "with"})
        terms.erase(stop);
    const Method* exact = query.empty() ? nullptr : find_method(std::string(query), direct);
    struct Match {
        const Method* method;
        int score;
    };
    std::vector<Match> ranked;
    for (const auto& method : methods()) {
        if ((direct && !semantic_method(method)) || (context.read_only && method.writes)) continue;
        if (exact == &method) {
            ranked = {{&method, 0}};
            break;
        }
        const auto name = discovery_words(method.name + " " + method.operation);
        const auto backend = backend_definitions().find(method.tool);
        const J* description = backend == backend_definitions().end() ? nullptr : backend->second.get("description");
        const auto description_words = description ? discovery_words(description->string()) : std::set<std::string>{};
        int score = 0;
        for (const auto& term : terms) {
            if (name.contains(term)) score += 8;
            else if (term.size() >= 3 && std::any_of(name.begin(), name.end(), [&](const auto& word) {
                return word.starts_with(term) || (word.size() >= 4 && term.starts_with(word));
            })) score += 3;
            else if (description_words.contains(term)) ++score;
        }
        if (score || query.empty()) ranked.push_back({&method, score});
    }
    std::sort(ranked.begin(), ranked.end(), [](const Match& left, const Match& right) {
        if (left.score != right.score) return left.score > right.score;
        return left.method->name < right.method->name;
    });
    J::Array hits;
    for (size_t i = 0; i < std::min<size_t>(5, ranked.size()); ++i) {
        const auto& method = *ranked[i].method;
        J::Array keys;
        for (const auto& key : method.positional) keys.emplace_back(key);
        J::Object hit{{"method", method.name}, {"backend", method.tool}, {"writes", method.writes},
                      {"common_arguments", std::move(keys)}};
        if (!method.operation.empty()) hit["operation"] = method.operation;
        hits.emplace_back(std::move(hit));
    }
    return hits;
}

std::string discovery_help(const J::Array& hits) {
    std::string text = hits.empty() ? "No matching methods.\n" : "Matching methods (up to five):\n";
    for (const auto& hit : hits) {
        text += "  " + hit.get("method")->string() + " (";
        bool first = true;
        for (const auto& key : hit.get("common_arguments")->array()) {
            if (!first) text += ", ";
            text += key.string();
            first = false;
        }
        text += hit.get("writes")->boolean() ? ") [writes]\n" : ")\n";
    }
    return text + "Use help with topic set to a method name for all its fields.\n";
}

std::string help(const std::string& topic, const SearchContext& context, bool direct = false) {
    if (discovery_topic(topic)) return discovery_help(discover_methods(topic, context, direct));
    if (context.code_mode && (topic.empty() || topic == "quick" || topic == "s"))
        return tool_manual(context, true);
    if (topic == "quick") {
        return "Use calls for known arguments, even for one operation. No compilation.\n"
            "  {\"calls\":[{\"method\":\"fs.search_for_pattern\",\"arguments\":{\"path\":\"src\",\"pattern\":\"Foo\",\"intent\":\"where Foo is created\",\"mode\":\"literal\",\"output\":\"lines\",\"max_results\":20}},\n"
            "            {\"method\":\"fs.read_file\",\"arguments\":{\"path\":\"src/Foo.cpp\",\"offset\":1,\"limit\":40}}]}\n"
            "Send 1-32 named calls (1-8 when one writes). Read-only batches return per-call errors; batches with writes stop on error. Earlier writes remain applied.\n"
            "Scope searches to relevant paths or file globs. Use output=lines and a small max_results for inspection.\n"
            "For a symbol body, use lsp.read_symbol with name_path and relative_path. For a code edit, use "
            "edit.replace_in_symbol with the exact name_path, relative_path, needle and repl.\n"
            "Discover methods with {\"calls\":[{\"method\":\"help\",\"arguments\":{\"topic\":\"discover:find callers\"}}]}.\n"
            "Set topic to the selected method for its fields, or use s.help(\"edit.replace_in_symbol\") in C++.\n"
            "Use preview_bytes on the outer call to cap successful structured read previews. "
            "Pass the returned continue value as the only argument to read the full JSON; join pages without status markers.\n"
            "Large structured replies show a preview and a continuation. Set offload_output=false for full inline JSON.\n"
            "Add code to filter this batch locally using s.batch(). For cell syntax, see s.info(\"s\").\n";
    }
    if (topic == "manual") return tool_manual(context, false);
    if (topic.empty() || topic == "s") {
        return "C++26 REPL powered by Cling (CERN ROOT 6.42, LLVM 22). Use s.info(\"manual\") for tool routing, then s.info(\"lsp\"), s.info(\"edit\") or s.info(\"fs\").\n"
            "Pass one named argument object: auto hits = s.lsp.find_symbol({{\"name_path_pattern\", \"Foo\"}, {\"relative_path\", \"src\"}});\n"
            "Same call in shgrep syntax: auto hits = s::<3::lsp~>find_symbol({{\"name_path_pattern\", \"Foo\"}, {\"relative_path\", \"src\"}}); (<3 is decoration; group~>operation).\n"
            "Read fields with hits[\"results\"][size_t{0}][\"name_path\"].string(); iterate with for (auto hit : hits[\"results\"].array()).\n"
            "Text search: s.fs.search({{\"pattern\", \"Foo\"}, {\"intent\", \"where Foo is created\"}}). An empty search shows its fields. Print a result with std::cout << hits or s.info(hits).\n"
            "Standard headers are already included (<vector>, <map>, <unordered_map>, <regex>, <filesystem>, <fstream>, <sstream>, <format>, <print>, <ranges>, <chrono> and more); fs is std::filesystem and std::literals are in scope. A missing standard header is added and the cell compiled again.\n"
            "C++ variables, functions, classes, lambdas, loops and headers persist in this session; a later cell can define a name again, and the new definition wins.\n"
            "Omit the final expression's semicolon to return its value; std::cout/printf output and compiler diagnostics are captured.\n"
            "Use s::<3::info(\"quick\") for compiler-free named batches.\n"
            "s.vars() lists user C++ declarations; s.clear() resets the worker after the current cell finishes.\n"
            "Facade calls read current filesystem data through shgrep's native backends. Stored results are snapshots.\n"
            "All facade positions are 1-based; columns are UTF-16. Completed file edits are not rolled back if a later operation fails.\n"
            "Each session has a separate worker (SHGREP_REPL_MAX_SESSIONS, default 8, up to 64), with a 1 GiB job memory limit. Cells are limited to 256 KiB; captured output to 128 MiB.\n"
            "A cell that fails to compile is undone and the session keeps every earlier cell; compiler errors are reported without warnings, at most three. Timeout, cancellation and a worker crash reset that session and discard its declarations; successful cells are not replayed. Normal reset attempts cleanup; forced termination cannot guarantee destructors. The server and other sessions remain available.\n"
            "A C++ exception that escapes a cell statement is that cell's error; the session and its declarations stay, and the cell's later statements do not run.\n"
            "C++ cells are trusted native code with OS access, not sandboxed by facade root checks. --read-only disables native execution.\n"
            "Keep shgrep.exe, shgrep-compiler.dll, shgrep.dat and, on Windows, orc_rt-x86_64.lib from the same build together for this REPL. The REPL, including semantic navigation, requires installed MSVC C++ Build Tools with a matching major.minor toolset, a Windows 10/11 SDK and a compatible x64 VC++ Redistributable. Windows cells run in the worker through Cling on LLVM's ORC JIT (JITLink, COFFPlatform) with the shared MSVC runtime.\n"
            "Language servers are downloaded separately using tools/fetch_lsp.py; project dependencies and compiler flags must be available locally.\n"
            "The direct lsp MCP tool exposes semantic navigation and symbol edits without a C++ worker; s.lsp and s.edit also expose them in cells.\n"
            "Code lookups require intent by default (hunks ranked by built-in BM25, plus meaning in the GPU build; best 10, at most 3 per file); use exhaustive=true for an unranked scan.\n"
            "Returned structured values may use shgrep-rowpack v1. The same response includes $format layouts/tables and data; no earlier call is needed to decode it.\n"
            "Inside the cell, Values retain ordinary fields and arrays. Captured output is separate from a returned structured value.";
    }
    if (topic == "Json" || topic == "Symbol" || topic == "Result" || topic == "Value") {
        return "Facade methods accept const shgrep::Json::Object& and return shgrep::cpp::Value.\n"
            "Value supports [\"field\"], [size_t{index}], get(key, fallback), contains(key), array(), string(), integer(), number() (double), boolean(), size(), dump() and dump(indent).\n"
            "Type tests: is_null(), is_boolean(), is_number(), is_number_integer(), is_number_float(), is_string(), is_array(), is_object().\n"
            "array() returns a vector of Value copies. data exposes the underlying shgrep::Json. Use nullptr for JSON null.\n"
            "A final std::vector<shgrep::cpp::Value> is returned as a JSON array.\n"
            "Native LSP collections use [\"results\"]; diagnostics use [\"items\"] and optional [\"grouped\"].\n"
            "Symbol fields include name, name_path, kind, path, line/column and ranges; include_body adds body. Plain tool output remains a string.\n"
            "Transport packing does not change Values inside the cell. When $format.name is shgrep-rowpack, decode data with that response's tables.\n"
            "J nodes contain raw JSON; A nodes contain child nodes; O nodes map keys to child nodes; S nodes use a zero-based schema index followed by field cells.\n"
            "Each schema descriptor lists field name(s) and type. $format.types defines raw/nested values, coordinates, file tuples and prefix/suffix names.\n"
            "Use zero-based table indices, concatenate prefixes exactly, and preserve all present values and array order. Otherwise read the response as ordinary JSON.";
    }
    if (const Method* method = find_method(topic, direct)) {
        if (context.read_only && method->writes) fail("editing is disabled by --read-only");
        std::string text = direct ? "lsp method=" + method->name + "\nNative backend: " + method->tool
                                  : "s." + method->name + "(const shgrep::Json::Object& arguments = {})\nNative backend: " + method->tool;
        if (!method->operation.empty()) text += " operation=" + method->operation;
        if (direct) text += "\nPass the keys below in arguments; timeout_ms may be top-level or inside arguments.";
        text += "\nNamed object keys (canonical names and the aliases below are accepted):\n";
        const J::Object properties = direct ? semantic_arguments_schema(*method).get("properties")->object()
                                            : method_properties(*method);
        for (const auto& [name, schema] : properties) {
            const J* description = schema.get("description");
            text += "  " + name + ": " + (description ? description->string() : schema.dump()) + "\n";
        }
        if (!direct) for (const auto& [alias, key] : method->aliases)
            if (properties.contains(key)) text += "  alias " + alias + " -> " + key + "\n";
        if (!method->defaults.empty()) text += "Defaults: " + J(method->defaults).dump() + "\n";
        if (method->name == "fs.read_file")
            text += "Example: s.fs.read_file({{\"path\",\"src/Foo.cpp\"},{\"offset\",1},{\"limit\",80}})\n"
                    "For up to 16 ranges: s.fs.read_file({{\"windows\",shgrep::Json::Array{"
                    "shgrep::Json::Object{{\"path\",\"src/Foo.cpp\"},{\"offset\",1},{\"limit\",20}}}}})\n";
        if (method->name == "edit.replace_content")
            text += "For imports or other code outside symbols, use s.edit.replace_outside_symbols.\n";
        if (method->name == "lsp.find_declaration")
            text += "Selection uses name_path or 1-based line/column.\n";
        if (method->name == "lsp.rename_symbol")
            text += "Rename synchronizes proposed target files and requests up to three rename plans. Unreadable or unsynchronized targets abort before writing.\n"
                    "Version and snapshot checks still apply; matching the old spelling alone does not authorize an indexed edit. dry_run previews without writing.\n";
        return text;
    }
    std::string text;
    for (const auto& method : methods())
        if (method.name.starts_with(topic + ".") && !(context.read_only && method.writes))
            text += "s." + method.name + "({ ... })\n";
    if (topic == "fs") text += "s.fs.search({{\"pattern\", \"Foo\"}, {\"intent\", \"where Foo is created\"}}); batch aliases: fs.search, search\n";
    if (text.empty()) fail("unknown or unavailable REPL facade/type: " + topic);
    return text;
}

std::string repl_help_call(const J::Object& options, const SearchContext& context) {
    for (const auto& [key, value] : options) {
        (void)value;
        if (key != "topic") fail("REPL help accepts only topic");
    }
    return help(string_arg(J(options), "topic"), context);
}

#if defined(_WIN32)
// A worker that outlives its reap keeps mapped code in its directory, so removal has to wait until the process
// exits. shgrep-repl-* folders otherwise accumulate in %TEMP% run after run.
std::mutex leftover_mutex;
std::vector<std::filesystem::path> leftover_directories;
void remove_leftover_directories() {
    std::lock_guard lock(leftover_mutex);
    for (const auto& directory : leftover_directories) {
        std::error_code ec;
        std::filesystem::remove_all(directory, ec);
    }
    leftover_directories.clear();
}
void defer_directory_removal(std::filesystem::path directory) {
    static const bool registered = [] { std::atexit(remove_leftover_directories); return true; }();
    (void)registered;
    std::lock_guard lock(leftover_mutex);
    leftover_directories.push_back(std::move(directory));
}
#endif

class SessionFiles {
#if defined(_WIN32)
    // Declared before WorkerProcess handles so cleanup runs after job closure
    // even if the worker constructor fails.
    repl_ipc::Handle process_;
public:
    std::filesystem::path directory;
    SessionFiles() {
        std::wstring temporary(32768, L'\0');
        const DWORD length = GetTempPathW(static_cast<DWORD>(temporary.size()), temporary.data());
        if (!length || length >= temporary.size()) fail("cannot locate C++ session temporary directory");
        temporary.resize(length);
        for (unsigned attempt = 0; attempt != 16; ++attempt) {
            unsigned char random[16];
            if (BCryptGenRandom(nullptr, random, sizeof(random), BCRYPT_USE_SYSTEM_PREFERRED_RNG) < 0)
                fail("cannot generate a private C++ session directory name");
            std::wstring name = L"shgrep-repl-";
            for (auto byte : random) {
                name += L"0123456789abcdef"[byte >> 4];
                name += L"0123456789abcdef"[byte & 15];
            }
            auto candidate = std::filesystem::absolute(std::filesystem::path(temporary) / name).lexically_normal();
            if (CreateDirectoryW(candidate.c_str(), nullptr)) {
                directory = std::move(candidate);
                return;
            }
            if (GetLastError() != ERROR_ALREADY_EXISTS)
                fail("cannot create private C++ session directory (Windows error " +
                     std::to_string(GetLastError()) + ")");
        }
        fail("cannot reserve a unique C++ session directory");
    }
    void attach(HANDLE process) { process_ = repl_ipc::duplicate(process); }
    ~SessionFiles() {
        // Termination is asynchronous. Never remove mapped code while the
        // worker is alive, including after a timeout or a constructor failure.
        const bool removable = !directory.empty() && directory.is_absolute() &&
                               directory.filename().wstring().starts_with(L"shgrep-repl-");
        if (process_.value && WaitForSingleObject(process_.value, 5000) != WAIT_OBJECT_0) {
            // The worker still holds its mapped code. Remove the directory once every session is gone.
            if (removable) defer_directory_removal(directory);
            return;
        }
        if (!removable) return;
        std::error_code ec;
        std::filesystem::remove_all(directory, ec);
    }
#else
public:
    std::filesystem::path directory;
    SessionFiles() {
        auto pattern = (std::filesystem::temp_directory_path() / "shgrep-repl-XXXXXX").native();
        if (!::mkdtemp(pattern.data()))
            fail("cannot create private C++ session directory: " + std::string(std::strerror(errno)));
        directory = std::filesystem::absolute(pattern).lexically_normal();
    }
    ~SessionFiles() {
        // WorkerProcess destroys and reaps its process before this member dies.
        if (directory.empty() || !directory.is_absolute() ||
            !directory.filename().native().starts_with("shgrep-repl-")) return;
        std::error_code error;
        std::filesystem::remove_all(directory, error);
    }
#endif
};

class WorkerProcess {
    LatencyTrace latency_{"REPL worker"};
    std::string phase_ = "starting worker process";
    void change_phase(const std::string& next) {
        latency_.mark(phase_);
        phase_ = next;
    }
    bool receive_phase(J& message) {
        const auto kind = string_arg(message, "kind");
        if (kind == "startup" || kind == "cell_phase") {
            if (ready != (kind == "cell_phase")) fail("unexpected C++ worker phase message");
            const auto phase = string_arg(message, "phase");
            if (phase.empty() || phase.size() > 256) fail("invalid C++ worker phase");
            change_phase(phase);
            return true;
        }
        if (kind == "call") change_phase("handling facade call");
        if (kind == "ready" || kind == "pch_ready" || kind == "result" || kind == "fatal") latency_.finish(phase_);
        if (kind == "fatal") {
            auto& error = std::get<J::Object>(message.value)["error"];
            error = "C++ worker failed during " + phase_ + ": " +
                    (std::holds_alternative<std::string>(error.value) ? error.string() : "unknown worker error");
        }
        return false;
    }
    void send_phase(const J& value) {
        if (value.get("code")) {
            latency_.reset();
            phase_ = "sending C++ cell";
        } else if (string_arg(value, "kind") == "reply") change_phase("sending facade reply and executing C++ cell");
    }
#if defined(_WIN32)
    SessionFiles files_;
    repl_ipc::Handle process_, job_, input_, output_;
    repl_ipc::Reader reader_;
    [[noreturn]] void connection_failure(const repl_ipc::ConnectionFailure& error) const {
        std::string detail = std::string(error.what()) + "\nWorker phase: " + phase_;
        // Pipe closure may precede process signalling by a few instructions.
        const DWORD waited = WaitForSingleObject(process_.value, 50);
        DWORD exit_code = 0;
        if (waited == WAIT_OBJECT_0 && GetExitCodeProcess(process_.value, &exit_code)) {
            char code[11]{};
            std::snprintf(code, sizeof(code), "0x%08lX", static_cast<unsigned long>(exit_code));
            detail += "\nWorker exit code: " + std::string(code) + " (" + std::to_string(exit_code) + ")";
        } else if (waited == WAIT_TIMEOUT) {
            detail += "\nWorker has not exited; its IPC connection closed.";
        } else {
            detail += "\nCannot query worker exit status (Windows error " + std::to_string(GetLastError()) + ")";
        }
        JOBOBJECT_EXTENDED_LIMIT_INFORMATION limits{};
        if (job_.value && QueryInformationJobObject(job_.value, JobObjectExtendedLimitInformation,
                                                   &limits, sizeof(limits), nullptr))
            detail += "\nWorker job peak memory: " + std::to_string(limits.PeakJobMemoryUsed) +
                      " bytes; limit: " + std::to_string(limits.JobMemoryLimit) + " bytes";
        fail(detail);
    }
public:
    bool ready = false;
    explicit WorkerProcess(const SearchContext& context) {
        using repl_ipc::Handle;
        SECURITY_ATTRIBUTES security{sizeof(SECURITY_ATTRIBUTES), nullptr, TRUE};
        HANDLE child_read = nullptr, parent_write = nullptr, parent_read = nullptr, child_write = nullptr;
        if (!CreatePipe(&child_read, &parent_write, &security, 65536))
            fail("cannot create C++ worker input pipe");
        Handle child_input(child_read); input_.reset(parent_write);
        if (!CreatePipe(&parent_read, &child_write, &security, 65536))
            fail("cannot create C++ worker output pipe");
        output_.reset(parent_read); Handle child_output(child_write);
        if (!SetHandleInformation(input_.value, HANDLE_FLAG_INHERIT, 0) ||
            !SetHandleInformation(output_.value, HANDLE_FLAG_INHERIT, 0))
            fail("cannot isolate C++ worker pipe handles");
        job_.reset(CreateJobObjectW(nullptr, nullptr));
        if (!job_.value) fail("cannot create C++ worker job");
        JOBOBJECT_EXTENDED_LIMIT_INFORMATION limits{};
        limits.BasicLimitInformation.LimitFlags = JOB_OBJECT_LIMIT_KILL_ON_JOB_CLOSE | JOB_OBJECT_LIMIT_JOB_MEMORY;
        limits.JobMemoryLimit = size_t{1} << 30;
        if (!SetInformationJobObject(job_.value, JobObjectExtendedLimitInformation, &limits, sizeof(limits)))
            fail("cannot set C++ worker memory limit");
        wchar_t executable[32768];
        const DWORD length = GetModuleFileNameW(nullptr, executable, static_cast<DWORD>(std::size(executable)));
        if (!length || length == std::size(executable)) fail("cannot resolve C++ worker executable");
        const auto path = std::filesystem::path(std::wstring(executable, length));
        std::wstring command = L"\"" + path.wstring() + L"\" --repl-worker";
        STARTUPINFOEXW startup{};
        startup.StartupInfo.cb = sizeof(startup);
        startup.StartupInfo.dwFlags = STARTF_USESTDHANDLES;
        startup.StartupInfo.hStdInput = child_input.value;
        startup.StartupInfo.hStdOutput = startup.StartupInfo.hStdError = child_output.value;
        SIZE_T bytes = 0;
        InitializeProcThreadAttributeList(nullptr, 1, 0, &bytes);
        std::vector<unsigned char> attributes(bytes);
        startup.lpAttributeList = reinterpret_cast<LPPROC_THREAD_ATTRIBUTE_LIST>(attributes.data());
        if (!InitializeProcThreadAttributeList(startup.lpAttributeList, 1, 0, &bytes))
            fail("cannot initialize C++ worker handle list");
        struct Attributes {
            LPPROC_THREAD_ATTRIBUTE_LIST value;
            ~Attributes() { DeleteProcThreadAttributeList(value); }
        } cleanup{startup.lpAttributeList};
        HANDLE inherited[]{child_input.value, child_output.value};
        if (!UpdateProcThreadAttribute(startup.lpAttributeList, 0, PROC_THREAD_ATTRIBUTE_HANDLE_LIST,
                                       inherited, sizeof(inherited), nullptr, nullptr))
            fail("cannot restrict C++ worker inherited handles");
        PROCESS_INFORMATION information{};
        const std::wstring directory = context.allowed_roots.empty() ? std::wstring() : context.allowed_roots.front().wstring();
        if (!CreateProcessW(path.c_str(), command.data(), nullptr, nullptr, TRUE,
                            CREATE_NO_WINDOW | CREATE_SUSPENDED | EXTENDED_STARTUPINFO_PRESENT, nullptr,
                            directory.empty() ? nullptr : directory.c_str(), &startup.StartupInfo, &information))
            fail("cannot start shgrep.exe --repl-worker (Windows error " +
                 std::to_string(GetLastError()) + ")");
        process_.reset(information.hProcess); Handle thread(information.hThread);
        if (!AssignProcessToJobObject(job_.value, process_.value)) {
            TerminateProcess(process_.value, 1);
            fail("cannot attach C++ worker to its lifetime/memory job");
        }
        files_.attach(process_.value);
        if (ResumeThread(thread.value) == static_cast<DWORD>(-1)) {
            TerminateJobObject(job_.value, 1);
            fail("cannot start C++ worker thread");
        }
        write(J::Object{{"kind", "initialize"}, {"directory", path_text(files_.directory)},
                        {"code_work_only", context.code_work_only}, {"code_mode", context.code_mode}});
    }
    ~WorkerProcess() {
        if (!process_.value || WaitForSingleObject(process_.value, 0) == WAIT_OBJECT_0) return;
        if (ready) {
            try { write(J::Object{{"kind", "shutdown"}}); } catch (...) {}
            if (WaitForSingleObject(process_.value, 1000) == WAIT_OBJECT_0) return;
        }
        if (job_.value) TerminateJobObject(job_.value, 0);
    }
    HANDLE job() const { return job_.value; }
    J read() {
        try {
            for (;;) {
                J message = reader_.read(output_.value);
                if (receive_phase(message)) continue;
                return message;
            }
        } catch (const repl_ipc::ConnectionFailure& error) { connection_failure(error); }
        catch (const std::exception& error) {
            fail(std::string(error.what()) + "\nWorker phase: " + phase_);
        }
    }
    void write(const J& value) {
        send_phase(value);
        try { repl_ipc::write(input_.value, value); }
        catch (const repl_ipc::ConnectionFailure& error) { connection_failure(error); }
    }
#else
    SessionFiles files_;
    std::unique_ptr<PosixProcess> process_;
    repl_ipc::Reader reader_;
    [[noreturn]] void connection_failure(const repl_ipc::ConnectionFailure& error) {
        std::string detail = std::string(error.what()) + "\nWorker phase: " + phase_;
        // Pipe closure can precede exit status. Leave the child waitable while the watchdog holds its group ID.
        const auto deadline = Clock::now() + std::chrono::milliseconds(50);
        for (;;) {
            siginfo_t status{};
            if (::waitid(P_PID, static_cast<id_t>(process_->pid()), &status, WEXITED | WNOHANG | WNOWAIT) < 0) {
                const int error_code = errno;
                if (error_code != EINTR) {
                    detail += "\nCannot query worker exit status (Linux error " + std::to_string(error_code) + ")";
                    break;
                }
            } else if (status.si_pid) {
                detail += "\nWorker " + std::string(status.si_code == CLD_EXITED ? "exit code: " : "signal: ") +
                    std::to_string(status.si_status);
                break;
            }
            if (Clock::now() >= deadline) {
                detail += "\nWorker exit status was unavailable after its IPC connection closed.";
                break;
            }
            std::this_thread::sleep_for(std::chrono::milliseconds(1));
        }
        fail(detail);
    }
public:
    bool ready = false;
    explicit WorkerProcess(const SearchContext& context, bool prepare_pch = false) {
        const auto path = std::filesystem::read_symlink("/proc/self/exe");
        const auto directory = context.allowed_roots.empty() ?
            std::filesystem::current_path() : context.allowed_roots.front();
        process_ = std::make_unique<PosixProcess>(
            std::vector<std::string>{path.native(), "--repl-worker"}, directory);
        J::Object initialize{{"kind", "initialize"}, {"directory", path_text(files_.directory)},
                             {"code_work_only", context.code_work_only}, {"code_mode", context.code_mode}};
        if (prepare_pch) initialize.emplace("prepare_pch", true);
        write(std::move(initialize));
    }
    ~WorkerProcess() {
        if (!process_) return;
        try {
            if (ready && !process_->poll()) {
                write(J::Object{{"kind", "shutdown"}});
                const auto deadline = Clock::now() + std::chrono::seconds(1);
                while (!process_->poll() && Clock::now() < deadline)
                    std::this_thread::sleep_for(std::chrono::milliseconds(10));
            }
        } catch (...) {} // Forced group termination below is the shutdown fallback.
        process_.reset(); // Reap before SessionFiles removes the temporary directory.
    }
    pid_t job() const { return process_->pid(); }
    J read() {
        try {
            for (;;) {
                J message = reader_.read(process_->output.value);
                if (receive_phase(message)) continue;
                return message;
            }
        } catch (const repl_ipc::ConnectionFailure& error) { connection_failure(error); }
        catch (const std::exception& error) {
            fail(std::string(error.what()) + "\nWorker phase: " + phase_);
        }
    }
    void write(const J& value) {
        send_phase(value);
        try { repl_ipc::write(process_->input.value, value); }
        catch (const repl_ipc::ConnectionFailure& error) { connection_failure(error); }
    }
#endif
    const std::string& phase() const { return phase_; }
};

std::jthread watch_worker(const WorkerProcess& worker, const Control& control, std::atomic_bool& terminated) {
    return std::jthread([&control, &terminated, job = worker.job()](std::stop_token stop) {
        while (!stop.stop_requested()) {
            if ((control.cancelled && control.cancelled->load()) || Clock::now() >= control.deadline) {
                terminated.store(true);
#if defined(_WIN32)
                TerminateJobObject(job, 1);
#else
                if (job > 0) ::kill(-job, SIGKILL);
#endif
                return;
            }
            std::this_thread::sleep_for(std::chrono::milliseconds(10));
        }
    });
}

struct Session {
    std::timed_mutex mutex;
    std::unique_ptr<WorkerProcess> worker;
    std::shared_ptr<ReadSnapshots> read_snapshots = std::make_shared<ReadSnapshots>();
    int64_t idle_reset_ms = 0;
    Clock::time_point idle_since = Clock::now();
    bool reset_while_idle = false;
    // Requests that already resolved to this session and are about to take its lock; eviction
    // skips them so one id never ends up with two live workers.
    std::atomic<int> pending{0};
    // Declared last so the thread stops before the worker and mutex are destroyed.
    std::jthread idle_reaper;

    void configure_idle_reset(int64_t milliseconds) {
        idle_reset_ms = milliseconds;
        if (!milliseconds) {
            if (idle_reaper.joinable()) { idle_reaper.request_stop(); idle_reaper.join(); }
            return;
        }
        if (idle_reaper.joinable()) return;
        idle_reaper = std::jthread([this](std::stop_token stop) {
            while (!stop.stop_requested()) {
                std::this_thread::sleep_for(std::chrono::milliseconds(100));
                if (stop.stop_requested()) break;
                std::unique_lock lock(mutex, std::try_to_lock);
                if (!lock || !worker || !idle_reset_ms) continue;
                if (Clock::now() - idle_since < std::chrono::milliseconds(idle_reset_ms)) continue;
                worker.reset();
                reset_while_idle = true;
            }
        });
    }
};
} // namespace

#if defined(__linux__)
int prepare_repl_pch() {
    try {
        SearchContext context;
        context.allowed_roots.push_back(std::filesystem::read_symlink("/proc/self/exe").parent_path());
        const Control control{Clock::now() + std::chrono::minutes(2), {}};
        WorkerProcess worker(context, true);
        std::atomic_bool terminated = false;
        auto watchdog = watch_worker(worker, control, terminated);
        const J reply = worker.read();
        watchdog.request_stop();
        watchdog.join();
        control.check();
        if (terminated.load()) fail("REPL header build timed out");
        if (string_arg(reply, "kind") != "pch_ready")
            fail(string_arg(reply, "error", "invalid REPL header build response"));
        return 0;
    } catch (const std::exception& error) {
        std::fprintf(stderr, "shgrep: %s\n", error.what());
        return 1;
    }
}
#endif

struct ReplState {
    sync::Mutex mutex;
    std::map<std::string, std::shared_ptr<Session>> sessions SHGREP_GUARDED_BY(mutex);
    // Ids whose session was closed to admit a new one; their next call says the saved declarations are gone.
    std::set<std::string> closed SHGREP_GUARDED_BY(mutex);
};
std::shared_ptr<ReplState> make_repl_state() { return std::make_shared<ReplState>(); }

namespace {
std::string render_status_text(const J& value, const Control& control) {
    std::vector<J> statuses, capability_sets;
    std::map<std::string, size_t> known_capabilities;
    std::string other;
    const auto append_value = [&](const J& item) {
        const J* table = item.get("capability_sets");
        const auto append_status = [&](const J& status) {
            J row = status;
            const J* capability = row.get("capabilities");
            if (!capability && table && std::holds_alternative<J::Array>(table->value)) {
                if (const J* reference = row.get("capability_set")) {
                    const int64_t index = reference->integer();
                    if (index >= 0 && static_cast<uint64_t>(index) < table->array().size())
                        capability = &table->array()[static_cast<size_t>(index)];
                }
            }
            if (capability) {
                const std::string key = capability->dump();
                auto [entry, inserted] = known_capabilities.emplace(key, capability_sets.size());
                if (inserted) capability_sets.push_back(*capability);
                auto& object = std::get<J::Object>(row.value);
                object.erase("capabilities");
                object["capability_set"] = static_cast<uint64_t>(entry->second);
            }
            statuses.push_back(std::move(row));
        };
        if (const J* results = item.get("results"); results && std::holds_alternative<J::Array>(results->value)) {
            for (const auto& status : results->array()) append_status(status);
        } else if (item.get("language_id") && item.get("root")) append_status(item);
        else other += item.dump() + "\n";
    };
    if (const auto* text = std::get_if<std::string>(&value.value)) {
        size_t start = 0;
        while (start < text->size()) {
            control.check();
            const size_t end = text->find('\n', start);
            const std::string line = text->substr(start, end == std::string::npos ? end : end - start);
            if (!line.empty()) {
                try { append_value(J::parse(line)); }
                catch (const std::exception&) { other += line + "\n"; }
            }
            if (end == std::string::npos) break;
            start = end + 1;
        }
    } else append_value(value);
    const auto cell = [](std::string text) {
        std::string out;
        for (char c : text) {
            if (c == '\n') out += "\\n";
            else if (c == '\r') out += "\\r";
            else if (c == '|') out += "\\|";
            else out += c;
        }
        return out;
    };
    std::string out = "language | root | state | open docs | last error | uptime | pid | private bytes | working set bytes\n";
    for (const auto& status : statuses) {
        control.check();
        const auto field = [&](const char* key, const std::string& fallback = "-") {
            const J* item = status.get(key);
            return item && std::holds_alternative<std::string>(item->value) ? cell(item->string()) : fallback;
        };
        const J* documents = status.get("open_documents");
        const J* uptime = status.get("uptime_seconds");
        const J* pid = status.get("process_id");
        const J* memory = status.get("memory");
        const J* private_bytes = memory ? memory->get("private_bytes") : nullptr;
        const J* working_set = memory ? memory->get("working_set_bytes") : nullptr;
        std::string error = field("failure_reason", "");
        if (error.empty()) error = field("stuck_reason", "-");
        out += field("language_id") + " | " + field("root") + " | " + field("indexing_state") + " | " +
            (documents ? documents->dump() : "-") + " | " + error + " | " +
            (uptime && !std::holds_alternative<std::nullptr_t>(uptime->value) ? uptime->dump() + "s" : "-") + " | " +
            (pid ? pid->dump() : "-") + " | " + (private_bytes ? private_bytes->dump() : "-") + " | " +
            (working_set ? working_set->dump() : "-") + "\n";
    }
    if (statuses.empty()) out += "(no language servers)\n";
    for (const auto& status : statuses) {
        control.check();
        if (status.get("capability_set") || status.get("dynamic_methods"))
            out += "\nServer details: " + status.dump() + "\n";
    }
    for (size_t i = 0; i < capability_sets.size(); ++i) {
        control.check();
        out += "\nCapability set " + std::to_string(i) + ": " + capability_sets[i].dump() + "\n";
    }
    return out + other;
}

class Dispatcher;
J navigate_symbol(Dispatcher& dispatcher, const J::Object& arguments);
class Dispatcher {
    const SearchContext& context_;
    const Control& control_;
public:
    const SearchContext& context() const { return context_; }
    size_t calls = 0, writes = 0;
    std::vector<std::string> warnings;
    std::optional<uint32_t> response_budget;
    Dispatcher(const SearchContext& context, const Control& control) : context_(context), control_(control) {}
    J invoke(const Method& method, const std::vector<J>& positional, const J::Object& keywords) {
        if (context_.read_only && method.writes) fail("editing is disabled by --read-only");
        if (positional.size() > method.positional.size()) fail("too many positional arguments for s." + method.name);
        if (method.name == "fs.search_for_pattern" && positional.empty() && keywords.empty())
            return help(method.name, context_);
        J::Object arguments = method.defaults;
        std::set<std::string> supplied;
        const auto put = [&](std::string key, const J& value) {
            if (const auto alias = method.aliases.find(key); alias != method.aliases.end()) key = alias->second;
            if (!supplied.insert(key).second) fail("duplicate argument after alias normalization: " + key);
            arguments[key] = value;
        };
        for (size_t i = 0; i < positional.size(); ++i) put(method.positional[i], positional[i]);
        for (const auto& [key, value] : keywords) put(key, value);
        if (method.name == "lsp.read_symbol" && arguments.contains("depth")) {
            if (arguments.at("depth").integer() != 0) fail("lsp.read_symbol accepts depth=0 only");
            arguments.erase("depth");
        }
        if (method.name == "lsp.navigate") return navigate_symbol(*this, arguments);
        if (!method.operation.empty()) {
            if (const auto operation = arguments.find("operation"); operation != arguments.end() && operation->second.string() != method.operation)
                fail("s." + method.name + " fixes operation=" + method.operation);
            arguments["operation"] = method.operation;
        }
        if (method.name == "fs.find_file" || (method.name == "fs.find_files" && arguments.contains("path"))) {
            if (arguments.contains("roots")) fail("use path or roots, not both");
            const std::string scope = arguments.contains("path") ? arguments.at("path").string() : ".";
            bool directory = false;
            const auto descriptor = source_descriptor(context_, scope, &directory);
            if (!directory) fail("s." + method.name + " path must be a directory");
            arguments.erase("path");
            arguments["roots"] = J::Array{path_text(descriptor.path)};
        }
        if (method.name == "fs.read_file" && arguments.contains("end_line")) {
            const int64_t last = arguments.at("end_line").integer();
            arguments.erase("end_line");
            if (arguments.contains("limit")) fail("use end_line or limit, not both");
            if (last == -1) arguments["limit"] = std::numeric_limits<int64_t>::max();
            else {
                const int64_t first = arguments.contains("offset") ? arguments.at("offset").integer() : 1;
                if (first < 1 || last < first) fail("invalid 1-based fs.read_file line range");
                arguments["limit"] = last - first + 1;
            }
        }
        if (method.name == "fs.search_for_pattern") {
            if (const auto flag = arguments.find("case_sensitive"); flag != arguments.end()) {
                if (arguments.contains("case_insensitive")) fail("use case_sensitive or case_insensitive, not both");
                arguments["case_insensitive"] = !flag->second.boolean();
                arguments.erase(flag);
            }
            for (const char* key : {"include", "exclude"})
                if (auto value = arguments.find(key); value != arguments.end() && std::holds_alternative<std::string>(value->second.value)) {
                    const std::string glob = value->second.string();
                    if (glob.empty()) arguments.erase(value);
                    else value->second = J::Array{glob};
                }
            // paths is the absolute|relative display choice; a list of files or folders is the scope, as on the plain
            //   search tool (normalize_plain_arguments): one entry is path, more are roots (absolute, a relative one read
            //   against the workspace). The backend's "paths: JSON value is array" cost two searches in Harbor
            //   turns-fix-3 (code-mode-002).
            if (auto value = arguments.find("paths"); value != arguments.end() && std::holds_alternative<J::Array>(value->second.value)) {
                const J::Array items = value->second.array();
                arguments.erase(value);
                for (const auto& item : items)
                    if (!std::holds_alternative<std::string>(item.value) || item.string().empty())
                        fail("paths takes file or folder names; use path for one scope");
                if (items.empty()) fail("paths is empty; use path for one scope");
                if (items.size() == 1) {
                    if (arguments.contains("path")) fail("use path or paths, not both");
                    arguments["path"] = items.front();
                } else {
                    if (arguments.contains("path") || arguments.contains("roots")) fail("use one of path, roots or paths");
                    J::Array roots;
                    for (const auto& item : items) roots.emplace_back(path_text(source_descriptor(context_, item.string()).path));
                    arguments["roots"] = J(std::move(roots));
                }
            }
        }
        const auto properties = method_properties(method);
        // MCP clients sometimes send numbers, flags and lists as strings.
        for (auto& [key, value] : arguments) {
            const auto property = properties.find(key);
            if (property == properties.end()) continue;
            const J* type = property->second.get("type");
            if (type && std::holds_alternative<std::string>(type->value)) (void)coerce_quoted_value(key, type->string(), value);
        }
        // Native aliases/special parameters are resolved above; backend validation remains authoritative.
        // Keys the dispatcher owns, not the method: the direct lsp tool injects timeout_ms for every method it runs, and
        // max_output_bytes is the response budget. A method's property list describes its own fields, so gating these here
        // refused lsp.trace_flow with "unknown argument timeout_ms" in every 2026-11 run.
        static const std::set<std::string> transport_keys{"timeout_ms", "max_output_bytes"};
        // One refusal names every unknown field, as fallback_arguments does for the plain tools (#110): refusing the
        //   first and hiding the rest cost a round trip per field.
        std::string unknown;
        for (const auto& [key, value] : arguments) {
            (void)value;
            if (context_.code_mode && key == "preview_bytes")
                throw UsageError("preview_bytes belongs beside code on the outer repl request.");
            if (method.name == "fs.search_for_pattern") {
                if (key == "regex") throw UsageError("Use pattern with mode=regex (the default) or mode=literal.");
                if (key == "per_file_cap") throw UsageError("Use max_matches_per_file for the per-file limit.");
            }
            if (key != "operation" && !properties.contains(key) && !transport_keys.contains(key) &&
                !(method.name == "fs.find_file" && key == "roots")) unknown += (unknown.empty() ? "" : ", ") + key;
        }
        if (!unknown.empty())
            fail(std::string(unknown.find(',') == std::string::npos ? "unknown argument " : "unknown arguments ") + unknown +
                 " for s." + method.name + accepted_arguments(method, properties));
        std::string presentation_format = "json";
        const bool symbol_line_numbers = method.name != "lsp.read_symbol" ||
            (arguments.contains("line_numbers") && arguments.at("line_numbers").boolean());
        if (semantic_method(method)) {
            if (auto limit = arguments.find("max_output_bytes"); limit != arguments.end()) {
                const int64_t requested = limit->second.integer();
                if (requested < 512 || requested > 1048576) fail("max_output_bytes must be 512-1048576");
                const auto budget = static_cast<uint32_t>(requested);
                response_budget = response_budget ? std::min(*response_budget, budget) : budget;
                arguments.erase(limit);
            }
            if (auto format = arguments.find("format"); format != arguments.end())
                presentation_format = format->second.string();
            if (presentation_format != "json" && presentation_format != "text" &&
                presentation_format != "outline" && presentation_format != "compact")
                fail("format must be json or text (overview also accepts outline/compact)");
            if (presentation_format == "outline" && method.operation != "overview")
                fail("format=outline is only for symbol overviews");
            if (presentation_format == "compact" && method.operation != "overview" && method.name != "lsp.find_symbol" &&
                !location_method(method))
                fail("format=compact is only for symbol searches, overviews and location results");
            if (presentation_format == "compact" && arguments.contains("include_body") && arguments.at("include_body").boolean())
                fail("format=compact cannot include symbol bodies");
            arguments.erase("format");
            // Always keep native semantic values structured until the chosen
            // presentation is applied below.
            if ((method.tool == "read_file" || method.tool == "list_dir") && method.operation != "text")
                arguments["format"] = "json";
        }
        if (method.operation == "meaning")
            arguments["output"] = presentation_format == "json" ? "json" : "lines";
        const auto finish = [&](J value) -> J {
            value_bytes(value);
            if (method.operation == "meaning") return value;
            if (presentation_format != "json") {
                J rendered = method.name == "lsp.status"
                    ? render_status_text(value, control_)
                    : method.name == "lsp.availability" ? J(value.dump() + "\n")
                    : method.name == "lsp.hover" ? J(render_hover(value))
                    : location_method(method) && !(arguments.contains("include_body") && arguments.at("include_body").boolean())
                        ? J(render_locations(value))
                    : render_semantic_text(value, method.operation == "overview" || presentation_format == "compact", control_.cancelled, symbol_line_numbers,
                                           method.name == "lsp.find_symbol");
                value_bytes(rendered);
                return rendered;
            }
            return value;
        };
        SearchContext call_context = context_;
        call_context.require_intent = false;
        if (method.name == "fs.read_file" && arguments.contains("windows"))
            call_context.direct_file_tools = true;
        control_.check();
        // Text search in cells follows the plain search tool's rule (gate_plain_text_search); its note joins the warnings.
        std::string gate_note;
        J call_arguments = method.tool == "search" ? gate_plain_text_search(J(arguments), context_, &gate_note) : J(arguments);
        if (!gate_note.empty()) warnings.push_back(gate_note);
        ++calls;
        J result;
        try {
            result = run_backend_tool(method.tool, call_arguments, call_context, control_.cancelled);
        } catch (const RegexCompileFailure&) {
            // Any spelling of the pattern (substring_pattern, pattern, query or positional) is retried as text unless
            //   the call chose a mode: "Recreate(" sent as pattern cost a call in Harbor turns-fix-3 (code-mode-002).
            if (method.name != "fs.search_for_pattern" || supplied.contains("mode")) throw;
            auto retry = call_arguments.object();
            retry["mode"] = "literal";
            result = run_backend_tool(method.tool, J(std::move(retry)), call_context, control_.cancelled);
            warnings.push_back("Invalid regex: searched the pattern as literal text instead.");
        }
        if (method.writes && (!arguments.contains("dry_run") || !arguments.at("dry_run").boolean())) ++writes;
        for (const char* key : {"access_note", "warning"}) if (const J* warning = result.get(key)) {
            if (!warning->string().empty()) warnings.push_back(warning->string());
        }
        if (const J* structured = result.get("structured_result")) return finish(*structured);
        const J* text = result.get("text");
        if (!text) return finish(std::move(result));
        const std::string& output = text->string();
        std::optional<J> parsed;
        if (!output.empty() && (output.front() == '{' || output.front() == '[')) {
            try { parsed = J::parse(output); } catch (const std::runtime_error&) {}
        }
        if (parsed) return finish(std::move(*parsed));
        return finish(*text);
    }
};
bool semantic_method(const Method& method) {
    return method.name.starts_with("lsp.") || method.name == "edit.replace_symbol_body" ||
           method.name == "edit.insert_before_symbol" || method.name == "edit.insert_after_symbol" ||
           method.name == "edit.replace_in_symbol" || method.name == "edit.insert_in_symbol" ||
           method.name == "edit.replace_outside_symbols" || method.name == "edit.insert_outside_symbols";
}
// Direct calls (the lsp tool and one-call repl cells) default to one readable shape: text for bodies, diffs and
// status; compact rows with named kinds (and line_text for searches) for symbol searches, overviews and locations.
void apply_direct_format(const Method& method, const std::vector<J>& positional, J::Object& keywords) {
    if (!semantic_method(method) || keywords.contains("format")) return;
    bool with_body = false;
    if (const auto found = keywords.find("include_body"); found != keywords.end()) with_body = found->second.boolean();
    for (size_t i = 0; i < positional.size() && i < method.positional.size(); ++i) {
        if (method.positional[i] == "format") return;
        if (method.positional[i] == "include_body") with_body = positional[i].boolean();
    }
    if (method.writes || method.name == "lsp.read_symbol" || method.name == "lsp.status" || method.name == "lsp.hover" ||
        with_body)
        keywords["format"] = "text";
    else if (method.name == "lsp.find_symbol" || method.operation == "overview" || location_method(method))
        keywords["format"] = "compact";
}
// Text results already carry the warnings the backend appended; returns only the lines not shown yet.
std::string unshown_warnings(const std::vector<std::string>& warnings, const J& result) {
    const std::string* shown = std::holds_alternative<std::string>(result.value) ? &result.string() : nullptr;
    std::string out;
    for (const auto& warning : warnings)
        for (size_t at = 0; at < warning.size();) {
            const size_t end = std::min(warning.find('\n', at), warning.size());
            const std::string line = warning.substr(at, end - at);
            if (!line.empty() && (!shown || shown->find(line) == std::string::npos)) out += line + "\n";
            at = end + 1;
        }
    return out;
}
J semantic_arguments_schema(const Method& method) {
    auto properties = method_properties(method);
    if (method.name == "lsp.read_symbol") {
        // Serena's read_symbol takes comment controls; accept them so a habit carried from Serena costs no turn.
        for (const char* key : {"include_leading_comments", "include_trailing_comments"})
            properties[key] = J::Object{{"type", "boolean"},
                {"description", "Accepted for compatibility; shgrep always returns the symbol body alone."}};
    }
    properties["timeout_ms"] = J::Object{{"type", "integer"}, {"minimum", 1}, {"maximum", 300000},
        {"description", "Whole request deadline in milliseconds. May instead be top-level; both values must agree."}};
    for (const auto& [alias, canonical] : method.aliases) {
        if (const auto found = properties.find(canonical); found != properties.end()) {
            J definition = found->second;
            auto& fields = std::get<J::Object>(definition.value);
            std::string description = "Alias for " + canonical + ".";
            if (alias == "relative_path" && canonical == "path") {
                if (const auto it = fields.find("description"); it != fields.end())
                    description += " " + it->second.string();
            }
            fields["description"] = std::move(description);
            properties.emplace(alias, std::move(definition));
        }
    }
    return J::Object{{"type", "object"}, {"additionalProperties", false}, {"properties", std::move(properties)}};
}
J files_help(const std::string& format);  // defined beside files_ops
J semantic_help(const J& options, const SearchContext& context) {
    for (const auto& [key, value] : options.object()) {
        (void)value;
        if (key != "topic" && key != "format") fail("lsp help accepts only arguments.topic and arguments.format");
    }
    const std::string format = string_arg(options, "format", "text");
    if (format != "text" && format != "json") fail("help format must be text or json");
    const auto topic = string_arg(options, "topic");
    if (discovery_topic(topic)) {
        auto hits = discover_methods(topic, context, true);
        if (format == "text") return discovery_help(hits);
        return J::Object{{"matches", std::move(hits)}, {"help", "Set topic to a method name for its schema."}};
    }
    if (topic == "manual") {
        std::string manual = tool_manual(context, false);
        if (format == "text") return manual;
        return J::Object{{"topic", "manual"}, {"text", std::move(manual)}};
    }
    if (!topic.empty()) {
        // A tool name lists every field that tool accepts; tools/list shows only its core fields.
        static const std::set<std::string> plain_tools{"investigate", "search", "search_bytes", "find_files",
            "read_file", "list_dir", "file_info", "edit_file", "write_file", "delete_file", "move_file",
            "create_directory"};
        if (plain_tools.contains(topic)) return tool_fields_help(fallback_definition(topic), format);
        if (topic == "files") return files_help(format);
        if (topic == "lsp" || topic == "repl") return tool_fields_help(contracts::tool_definition(topic), format);
        const auto* method = find_method(topic, true);
        if (!method || !semantic_method(*method))
            throw UsageError("unknown help topic: " + topic + "; use method=help without a topic for the method list, a "
                             "method name, a tool name such as search, or manual");
        if (format == "text") return help(method->name, context, true);
        return J::Object{{"method", method->name}, {"inputSchema", semantic_arguments_schema(*method)},
            {"defaults", method->defaults}};
    }
    if (format == "text") {
        std::string text = "Direct LSP navigation and editing; no C++ worker is used.\n"
            "Pass named fields in arguments. timeout_ms may be top-level or inside arguments; both values must agree. Positions are 1-based UTF-16.\n"
            "Tool manual: method=help, arguments={\"topic\":\"manual\"}.\nMethods:\n";
        for (const auto& method : methods())
            if (semantic_method(method)) text += "  " + method.name + "\n";
        text += "Read one reference: method=help, arguments={\"topic\":\"edit.replace_in_symbol\"}. "
                "A tool name as topic (search, read_file, edit_file, ...) lists every field that tool accepts.\n"
                "Use arguments.format=json for machine-readable schemas without a duplicate reference.\n";
        return text;
    }
    J::Array available;
    for (const auto& method : methods()) if (semantic_method(method)) available.emplace_back(method.name);
    return J::Object{{"methods", std::move(available)}, {"manual_topic", "manual"},
        {"usage", "Call lsp with method and an arguments object. Use method=help and arguments.topic=<method> for its schema. Set timeout_ms at the top level or inside arguments. If both are set, they must agree. No C++ worker is used."},
        {"example", J::Object{{"method", "lsp.find_symbol"},
            {"arguments", J::Object{{"name_path_pattern", "Foo"}, {"relative_path", "src"}}}}},
        {"coordinate_base", 1}, {"position_encoding", "utf-16"}};
}
} // namespace

std::string tool_manual(const SearchContext& context, bool brief) {
    // The compact profile (the default, and SHGREP_TOOLSET=compact): one line per listed tool and no repeated rule,
    // about 600 characters against 1,695. The instructions are resent with every model request; the full manual below
    // stays behind help topic manual.
    // CONTRACT: every toolset's instructions carry the call-cost rule (batch independent calls, read the needed ranges,
    //   never re-read shown lines), worded for its tools. Why: turn count explained 84% of the variance in agent cost
    //   against 4% for observation size (arXiv 2610.15093); hand-written rules against re-reads and repeated work cut
    //   task cost by 8-42% (arXiv 2609.30725); FastContext's agent prompt uses these three rules (arXiv 2606.14066).
    if (context.code_mode)
        return "Use repl.code. With calls, select results via s.batch()[size_t{0}][\"result\"] (or inspect \"error\"). "
               "For a question spanning files, s.investigate({{\"question\",\"where Foo is created\"}}) returns ranked evidence. "
               "For source excerpts: s.fs.search({{\"pattern\",\"Foo\"},{\"intent\",\"where Foo is created\"},"
               "{\"output\",\"lines\"}}). Patterns are regex by default; max_matches_per_file limits hits per file. "
               "For a focused read: s.fs.read_file({{\"path\",\"src/Foo.cpp\"},{\"offset\",20},{\"limit\",10}}). "
               "Combine reads in one cell. A final expression without a semicolon returns its value. "
               "For temporary variables and printed text: { auto v=s.fs.read_file({{\"path\",\"src/Foo.cpp\"},"
               "{\"offset\",20},{\"limit\",10}}); std::cout << v.string(); } "
               "Use s.info(\"fs.read_file\") for fields. preview_bytes belongs on the outer repl request. "
               "Each repl request resends the whole conversation: do every independent read and search in one cell, "
               "read the ranges you need (about 30-80 lines each) rather than whole files, and do not re-read lines "
               "an earlier result showed.";
    if (context.repl_only)
        return "Use mcp__shgrep__repl first for workspace search and reads. Use built-in search or file reads only "
               "when REPL cannot supply the evidence. Read the returned text in content. "
               "Batch known operations in calls. For a question in words, use investigate with question. "
               "For a known pattern, use fs.search with pattern, intent and output=lines. "
               "Use fs.read_file with path, offset and limit. Add code only when it combines dependent operations "
               "or filters the batch via s.batch(). Return the final expression without a semicolon, or print it. "
               "Loom reranks batches by their first intent; low scores are dropped. Set rerank_query to name the task explicitly. "
               "With code, return a Value holding an "
               "array of excerpts, or a vector of Values, as the final expression. "
               "For exact fields, use a named help call with arguments.topic set to the method. "
               "Each repl request resends the whole conversation: put every independent call in one batch, read the "
               "ranges you need (about 30-80 lines each) rather than whole files, and do not re-read lines an earlier "
               "result showed.";
    // CONTRACT (compact instructions): the first line names every listed tool with its key fields and says where a
    //   result's text is; the rest is the path rule, the call-cost rule and the continue/banner rule.
    //   Why the first line carries the tools: Codex (code mode, 2026-11) puts only the first line of a server's
    //   instructions into its prompt and defers the MCP tools, so the model's first step was a listing of every shgrep
    //   tool, and that listing repeats the whole instructions in each tool's description (Harbor boost-2 rollouts: one
    //   extra request, plus about 2.6k tokens resent by every later request; on 3-request Nebula tasks that is the
    //   whole gap to builtin). Naming the calls up front lets the first step be the search itself, and the shorter text
    //   costs less each time it is repeated. "content[0].text": the model printed the whole result object, so the
    //   text reached it JSON-escaped; the first content block is always the result (main.cpp content()).
    if (brief && context.compact_toolset) {
        std::string compact = context.read_only
            ? "shgrep tools (mcp__shgrep__<name>; a result's text is content[0].text): search for a known name or "
              "pattern (pattern with intent; queries batches searches; exhaustive=true lists every match), investigate "
              "for a question in words (question), read_file for exact lines (path with offset and limit, windows, or "
              "paths), files for list, find, info and bytes (op). This server is read-only.\n"
            : "shgrep tools (mcp__shgrep__<name>; a result's text is content[0].text): search for a known name or "
              "pattern (pattern with intent; queries batches searches; exhaustive=true lists every match), investigate "
              "for a question in words (question), read_file for exact lines (path with offset and limit, windows, or "
              "paths), lsp for a symbol's definition, every use, renames and symbol edits (method, name_path; "
              "method=help lists fields), edit_file for exact text replacements (path, edits), files for list, find, "
              "info, write, move, delete, mkdir and bytes (op), repl to batch calls or filter them with C++ (calls).\n";
        compact += "Paths are relative to the first root; other roots need absolute paths.\n";
        compact += "Each call resends the whole conversation: send independent searches together (queries) and reads "
                   "together (windows or paths), read the ranges you need (about 30-80 lines each) rather than whole "
                   "files, and do not re-read lines a reply already showed.\n";
        return compact + "A reply that names continue: pass it back as continue. Report 'tell the user' banners.\n";
    }
    std::string text = context.read_only
        ? "shgrep runs with --read-only: use filesystem search/read tools; semantic navigation, edits and native C++ execution are unavailable. "
          "Programming/XML files can be searched and read as text in this mode. "
        : "shgrep searches, reads and edits this workspace's code and text; lsp works through language servers. "
          "Tools list their core fields only; lsp method=help with arguments.topic set to a tool or method name lists "
          "every field, and topic manual gives the guide. Common field names from other tools (query, file_path, "
          "limit, old_string) are accepted and mapped; the reply's first line names the mapping. ";
    // Routing by task, placed last in the server instructions: optional advice is ignored in most runs, a checklist
    // at the end of the prompt raised tool use to every run (arXiv 2602.20048). Forcing the language server on every
    // lookup lowered success; agents choose it for references and lexically ambiguous names (2608.13568).
    const std::string routing = context.read_only ? std::string() :
        "Pick the tool by task:\n"
        "1. Where something happens, or a distinctive name: search with intent (the task in words); read_file with intent returns the best lines of one file.\n"
        "2. A symbol's definition and every use, or a name that also matches comments and other symbols: lsp method=lsp.navigate (body and references in one call), or lsp.find_symbol then lsp.find_referencing_symbols.\n"
        "3. Rename or delete a symbol: lsp.rename_symbol or lsp.safe_delete_symbol. Every text match, comments and strings included: search with exhaustive=true.\n"
        "4. One symbol's code: lsp.read_symbol; source text: read_file; outline: lsp.get_symbols_overview.\n"
        "5. Edit code: edit.replace_in_symbol, or edit.replace_outside_symbols for imports; other text: edit_file; new files: write_file. Batches and computation across results: repl.\n"
        "Results marked partial are incomplete: repeat the call before relying on them.\n";
    // The instructions are resent on every agent step (#103): the brief form keeps only what changes tool choice.
    text += "The first configured root is the default scope; use an absolute path for another root. "
            ".shignore overrides .gitignore. A split response names continue: pass it back as the continue field. "
            "Each call resends the whole conversation: send independent searches together (search queries) and reads "
            "together (read_file windows or paths), read the ranges you need (about 30-80 lines each) rather than "
            "whole files, and do not re-read lines a reply already showed. ";
    if (brief) {
        if (!context.read_only)
            text += "Read a file or symbol before editing it; an exact old_text/needle match needs no read. ";
        text += "Report the cause and impact of 'tell the user' banners; a notice alone does not make a successful call fail.\n";
        return text + routing;
    }
    text += "\n" + routing;
    if (context.compact_toolset)
        text += "\nThis server lists the compact toolset (SHGREP_TOOLSET=compact): the files tool runs list_dir, "
                "find_files, file_info, write_file, move_file, delete_file, create_directory and search_bytes by op "
                "(help topic files), and those names stay callable. A ranked search (search with intent) leads each "
                "hunk with its enclosing block and shows the best small blocks whole.\n";
    text += "\nThis manual comes from the running binary; it stores no project memories or onboarding files.\n";
    if (!context.read_only) {
        text += "Examples (lsp tool arguments):\n"
                "  Find: {\"method\":\"lsp.find_symbol\",\"arguments\":{\"name_path_pattern\":\"Foo\",\"relative_path\":\"src\"}}\n"
                "  Read: {\"method\":\"lsp.read_symbol\",\"arguments\":{\"name_path\":\"Foo/Run\",\"path\":\"src/Foo.cs\"}}\n"
                "  Rename: {\"method\":\"lsp.rename_symbol\",\"arguments\":{\"name_path\":\"Foo/Run\",\"path\":\"src/Foo.cs\",\"new_name\":\"Execute\"}}\n"
                "Search another root with search arguments {\"path\":\"C:/another-configured-root/src\",\"pattern\":\"TODO\"}. "
                "Replace that example path with an allowed root; path accepts a file or folder.\n"
                "Before changing existing files, read the target or selected symbol. An explicit expected_sha256 "
                "pins the exact version; otherwise the session's latest read/preview is checked. "
                "On a stale snapshot, reread and replan. Use dry_run to review a diff. "
                "diagnostics=true requests checks; on_new_errors=rollback restores a single-file edit when new errors are found. "
                "Unavailable diagnostics do not certify a clean edit; completed edits survive later errors.\n"
                "Do not use text fallback just to bypass a working language server. Where supported, "
                "allow_text_fallback=true requires an unavailable or failing server. "
                "Use lsp.availability for coverage, lsp.status for load state; index_warming means loading is incomplete.\n"
                "Positions are 1-based, columns use UTF-16. Pass named arguments; timeout_ms belongs at the top level "
                "or inside arguments; both values must agree when both are supplied. "
                "Use format=json for structured output and a method help topic for current fields/defaults.\n"
                "In repl, s::<3::info(\"quick\") gives examples; s::<3::info(\"lsp.read_symbol\") gives method help. "
                "Facade calls also accept s::<3::group~>operation(...); <3 is decoration. "
                "Omit the final expression's semicolon to return a value; session_id keeps declarations. "
                "Native cells have OS access. Corrected cells can reuse earlier declarations unless the reply reports a worker reset. "
                "After a reset, resend the needed declarations. On Windows, keep paths as std::filesystem::path for I/O and use u8string() for display. "
                "Keep shgrep.exe, shgrep-compiler.dll, shgrep.dat and (Windows) orc_rt-x86_64.lib from one build together. "
                "Direct lsp does not need the compiler DLL; language servers and project dependencies must be installed locally.\n";
    }
    text += "A banner saying 'tell the user' reports a notice or failure: report its stated cause and impact. "
            "A successful tool call with a notice is still successful. Do not make failing calls to unlock other tools. "
            "Use continue when you need more of a response. offload_output controls previews for large replies. "
            "Decode row-packed data with the $format tables in that same response.\n"
            "\nTools available in this mode (generated from tools/list):\n";
    const J definitions = tool_list(context);
    for (const auto& tool : definitions.array()) {
        const std::string& name = tool.get("name")->string();
        const std::string& description = tool.get("description")->string();
        const size_t sentence = description.find(". ");
        text += "  " + name + ": " + description.substr(0, sentence == std::string::npos ? description.size() : sentence + 1) + "\n";
        const J* schema = tool.get("inputSchema");
        if (const J* required = schema ? schema->get("required") : nullptr) {
            text += "    required:";
            for (const auto& field : required->array()) text += " " + field.string();
            text += "\n";
        }
    }
    if (!context.read_only) {
        text += "\nDirect methods (generated from the native registry):\n";
        for (const auto& method : methods())
            if (semantic_method(method)) text += "  " + method.name + "\n";
        text += "Get fields and defaults: lsp {\"method\":\"help\",\"arguments\":{\"topic\":\"<method>\",\"format\":\"json\"}}.\n";
    }
    return text;
}

J lsp_tool_definition(bool compact) {
    // Only the method names are listed (#103): the per-method argument schemas (oneOf) cost about 17,600 tokens on
    // every agent step. run_lsp_tool checks argument names against semantic_arguments_schema and lists the accepted
    // ones on a mismatch; method=help with arguments.topic=<method> returns one method's schema on demand.
    J::Array names{"help"};
    for (const auto& method : methods())
        if (semantic_method(method)) names.emplace_back(method.name);
    J definition = contracts::tool_definition("lsp");
    auto& schema = std::get<J::Object>(std::get<J::Object>(definition.value).at("inputSchema").value);
    auto& properties = std::get<J::Object>(schema.at("properties").value);
    std::get<J::Object>(properties.at("method").value)["enum"] = std::move(names);
    J listed = listed_definition(std::move(definition), compact);
    // The two fields almost every method takes are also listed flat, beside method: models choose flat top-level
    // fields over one nested object in 93-100% of trials (arXiv 2610.14334), and agents put them there unasked
    // (refused calls in the 2026-11 runs). run_lsp_tool moves top-level method fields into arguments.
    auto& listed_properties = std::get<J::Object>(std::get<J::Object>(
        std::get<J::Object>(listed.value).at("inputSchema").value).at("properties").value);
    listed_properties["name_path"] = J::Object{{"type", "string"},
        {"description", compact ? "Symbol path: Class/Method."
                                : "Symbol path: Class/Method or Class::Method; may also go inside arguments."}};
    listed_properties["relative_path"] = J::Object{{"type", "string"},
        {"description", compact ? "File or folder, relative to the first root."
                                : "File or folder, relative to the first root; may also go inside arguments."}};
    return listed;
}

namespace {
// Agents prefix the workspace folder's own name ("warehouse-demo-main/src/a.cs" for "src/a.cs"): 4 "not found" calls
// in the 2026-11 agent runs. A relative path that does not exist under the first root, but does once that leading
// folder is dropped, is used without it.
bool strip_root_folder(const SearchContext& context, std::string& path) {
    namespace fs = std::filesystem;
    if (context.allowed_roots.empty() || path.empty()) return false;
    const auto as_path = [](std::string_view text) {
        return fs::path(std::u8string(reinterpret_cast<const char8_t*>(text.data()), text.size()));
    };
    const fs::path given = as_path(path);
    if (given.has_root_name() || given.has_root_directory()) return false;
    const fs::path& root = context.allowed_roots.front();
    const std::string folder = path_text(root.has_filename() ? root.filename() : root.parent_path().filename());
    const size_t slash = path.find_first_of("/\\");
    if (folder.empty() || slash != folder.size()) return false;
    for (size_t i = 0; i < folder.size(); ++i)
        if (std::tolower(static_cast<unsigned char>(folder[i])) != std::tolower(static_cast<unsigned char>(path[i])))
            return false;
    std::error_code error;
    if (fs::exists(root / given, error)) return false;
    const std::string rest = path.substr(slash + 1);
    if (rest.empty() || !fs::exists(root / as_path(rest), error)) return false;
    path = rest;
    return true;
}
// True when path names a folder (relative to the first root, or absolute).
bool is_folder(const SearchContext& context, const std::string& path) {
    namespace fs = std::filesystem;
    if (context.allowed_roots.empty() || path.empty()) return false;
    const fs::path given(std::u8string(reinterpret_cast<const char8_t*>(path.data()), path.size()));
    std::error_code error;
    return fs::is_directory(given.is_absolute() ? given : context.allowed_roots.front() / given, error);
}
// lsp.navigate (research 06/07): a symbol's definition body and its references in one call, where agents chained
// find_symbol, read_symbol and find_referencing_symbols (42 same-symbol pairs in the 2026-11 runs). A folder or no
// path is resolved with find_symbol first: one symbol is used, several are listed for the agent to pick. The body
// is capped at body_lines and the references at max_references; the rest is named, not dropped silently.
J navigate_symbol(Dispatcher& dispatcher, const J::Object& arguments) {
    static const std::set<std::string> fields{"path", "name_path", "body_lines", "max_references", "include_body",
                                              "format", "timeout_ms"};
    for (const auto& [key, value] : arguments) {
        (void)value;
        if (!fields.contains(key))
            throw UsageError("unknown argument " + key + " for lsp.navigate; accepted: name_path, relative_path, "
                             "body_lines, max_references, include_body, format");
    }
    const auto text_of = [&](const char* key, const std::string& fallback) {
        const auto it = arguments.find(key);
        return it != arguments.end() && std::holds_alternative<std::string>(it->second.value) ? it->second.string() : fallback;
    };
    const auto number_of = [&](const char* key, int64_t fallback, int64_t low, int64_t high) {
        const auto it = arguments.find(key);
        const int64_t value = it != arguments.end() && std::holds_alternative<int64_t>(it->second.value) ? it->second.integer() : fallback;
        return std::clamp(value, low, high);
    };
    const std::string wanted = text_of("name_path", "");
    if (wanted.empty())
        throw UsageError("lsp.navigate needs name_path, for example {\"method\":\"lsp.navigate\",\"arguments\":"
                         "{\"name_path\":\"OrdersController/GetOrders\"}}");
    std::string path = text_of("path", ".");
    std::string name_path = wanted;
    const int64_t body_lines = number_of("body_lines", 120, 1, 2000);
    const int64_t max_references = number_of("max_references", 20, 0, 500);
    const auto body_flag = arguments.find("include_body");
    const bool include_body = body_flag == arguments.end() || !std::holds_alternative<bool>(body_flag->second.value) ||
                              body_flag->second.boolean();
    const bool json = text_of("format", "text") == "json";
    const auto with_timeout = [&](J::Object call) {
        if (const auto it = arguments.find("timeout_ms"); it != arguments.end()) call["timeout_ms"] = it->second;
        return call;
    };
    const auto field = [](const J& item, const char* key) {
        const J* value = item.get(key);
        return value && std::holds_alternative<std::string>(value->value) ? value->string() : std::string();
    };
    if (path == "." || is_folder(dispatcher.context(), path)) {
        const J found = dispatcher.invoke(*find_method("lsp.find_symbol"), {},
                                          with_timeout(J::Object{{"name_path", wanted}, {"path", path}}));
        const J* items = found.get("results");
        if (!items || !std::holds_alternative<J::Array>(items->value) || items->array().empty())
            throw UsageError("no symbol matches " + wanted + " under " + path + "; search with intent finds where it "
                             "is done, or pass the file as relative_path");
        const auto& hits = items->array();
        const bool one = std::all_of(hits.begin(), hits.end(), [&](const J& hit) {
            return field(hit, "name_path") == field(hits.front(), "name_path");
        });
        if (!one) {
            if (json) return J::Object{{"ambiguous", true}, {"candidates", *items}};
            std::string text = "[lsp.navigate: " + std::to_string(hits.size()) + " symbols match " + wanted +
                               "; call it again with one name_path and relative_path]\n";
            for (size_t i = 0; i < std::min<size_t>(10, hits.size()); ++i) {
                const J* line = hits[i].get("line");
                text += "  " + field(hits[i], "path") + ":" +
                        (line && std::holds_alternative<int64_t>(line->value) ? std::to_string(line->integer()) : "?") +
                        "  " + field(hits[i], "kind_name") + " " + field(hits[i], "name_path") + "\n";
            }
            if (hits.size() > 10) text += "  ... " + std::to_string(hits.size() - 10) + " more\n";
            return J(std::move(text));
        }
        path = field(hits.front(), "path");
        name_path = field(hits.front(), "name_path");
    }
    J body;
    if (include_body)
        body = dispatcher.invoke(*find_method("lsp.read_symbol"), {},
            with_timeout(J::Object{{"path", path}, {"name_path", name_path}, {"limit", body_lines},
                                   {"line_numbers", true}, {"format", json ? "json" : "text"}}));
    J references;
    std::string references_failed;
    if (max_references > 0) {
        try {
            references = dispatcher.invoke(*find_method("lsp.find_referencing_symbols"), {},
                with_timeout(J::Object{{"path", path}, {"name_path", name_path}}));
        } catch (const SymbolLookupFailure&) {
            throw;
        } catch (const std::exception& error) {
            references_failed = error.what();  // the body is still worth returning
        }
    }
    J::Array kept;
    size_t total = 0;
    if (const J* items = references.get("results"); items && std::holds_alternative<J::Array>(items->value)) {
        total = items->array().size();
        for (size_t i = 0; i < std::min<size_t>(total, static_cast<size_t>(max_references)); ++i)
            kept.push_back(items->array()[i]);
    }
    if (json)
        return J::Object{{"path", path}, {"name_path", name_path}, {"definition", std::move(body)},
                         {"references", J(std::move(kept))}, {"references_total", static_cast<int64_t>(total)},
                         {"references_error", references_failed}};
    std::string text = "[lsp.navigate " + name_path + " in " + path + "]\n";
    if (include_body && std::holds_alternative<std::string>(body.value)) {
        text += body.string();
        if (!text.ends_with('\n')) text += '\n';
    }
    if (!references_failed.empty()) text += "[references unavailable: " + references_failed + "]\n";
    else if (max_references > 0) {
        J shown = references;
        if (auto* object = std::get_if<J::Object>(&shown.value)) (*object)["results"] = J(std::move(kept));
        text += render_locations(shown);
        if (total > static_cast<size_t>(max_references))
            text += "[" + std::to_string(total - static_cast<size_t>(max_references)) +
                    " more references; lsp.find_referencing_symbols lists all]\n";
    }
    return J(std::move(text));
}
// Applies strip_root_folder to the path fields of a tool's or method's arguments.
void strip_root_folders(const SearchContext& context, J::Object& args, std::vector<std::string>& accepted) {
    for (const char* key : {"path", "relative_path", "source", "destination"}) {
        const auto it = args.find(key);
        if (it == args.end() || !std::holds_alternative<std::string>(it->second.value)) continue;
        std::string path = it->second.string();
        if (strip_root_folder(context, path)) {
            accepted.push_back(std::string(key) + "=" + path + " (workspace folder name dropped)");
            it->second = path;
        }
    }
}
// lsp counterpart of plain_aliases: names agents carry over (Serena, generic search APIs) mapped onto the method's
// fields, the first candidate the method has. Flags with a safe default (line numbers, body inclusion of a read, a
// search mode) are dropped when the method has no such field. Every mapping and drop is named in the reply.
struct LspAlias { const char* alias; const char* canonical[2]; };
const LspAlias lsp_aliases[] = {
    {"query", {"intent", "name_path"}}, {"q", {"intent", "name_path"}}, {"question", {"intent"}},
    {"symbol", {"name_path"}}, {"symbol_name", {"name_path"}}, {"name", {"name_path"}},
    {"file", {"path"}}, {"file_path", {"path"}}, {"filepath", {"path"}}, {"filename", {"path"}},
    {"limit", {"max_results"}}, {"top_k", {"max_results"}}, {"k", {"max_results"}}, {"max_count", {"max_results"}},
    {"new_body", {"new_text"}}, {"content", {"new_text"}}, {"code", {"new_text"}},
    {"old_string", {"needle"}}, {"new_string", {"repl", "new_text"}}, {"line_number", {"line"}},
};
constexpr const char* lsp_droppable[] = {"include_body", "line_numbers", "mode", "max_results", "limit", "recursive",
                                         "depth", "include_info", "context_lines", "include_comments", "name_path",
                                         "intent"};
void normalize_lsp_arguments(const Method& method, const J::Object& properties, J::Object& options,
                             std::vector<std::string>& accepted, std::vector<std::string>& ignored) {
    // A field wrapped in an object of its own name ({"relative_path": {"relative_path": "a.cs"}}) is unwrapped.
    for (auto& [key, value] : options)
        if (const auto* inner = std::get_if<J::Object>(&value.value))
            if (const auto same = inner->find(key); same != inner->end() && std::holds_alternative<std::string>(same->second.value)) {
                J unwrapped = same->second;
                value = std::move(unwrapped);
                accepted.push_back(key + " unwrapped");
            }
    for (const auto& alias : lsp_aliases) {
        if (properties.contains(alias.alias)) continue;
        const auto it = options.find(alias.alias);
        if (it == options.end()) continue;
        const char* target = nullptr;
        for (const char* candidate : alias.canonical)
            if (candidate && properties.contains(candidate)) { target = candidate; break; }
        if (!target) continue;
        J value = it->second;
        options.erase(it);
        // An alias of name_path given as name_path_pattern counts as name_path (Method::aliases).
        bool given = options.contains(target);
        for (const auto& [other, canonical] : method.aliases)
            if (canonical == target && options.contains(other)) given = true;
        if (given) { ignored.push_back(std::string(alias.alias) + " (" + target + " given)"); continue; }
        options.emplace(target, std::move(value));
        accepted.push_back(std::string(alias.alias) + "->" + target);
    }
    if (!properties.contains("intent") && options.contains("question") &&
        (options.contains("name_path") || options.contains("name_path_pattern") ||
         options.contains("path") || options.contains("relative_path"))) {
        options.erase("question");
        ignored.push_back("question (symbol or path given)");
    }
    for (const char* key : lsp_droppable)
        if (!properties.contains(key) && options.erase(key)) ignored.push_back(std::string(key) + " (not a field of " + method.name + ")");
    // full_lines shapes symbol bodies; without include_body there is none to shape.
    if (const auto lines = options.find("full_lines"); lines != options.end() && method.name != "lsp.read_symbol") {
        const auto body = options.find("include_body");
        if (body == options.end() || !std::holds_alternative<bool>(body->second.value) || !body->second.boolean()) {
            options.erase(lines);
            ignored.push_back("full_lines (no include_body)");
        }
    }
    if (method.name == "lsp.read_symbol") {
        // intent reads a whole file's best lines; with a name_path the agent wants the symbol.
        const bool named = options.contains("name_path") || options.contains("name_path_pattern");
        if (named && options.erase("intent")) ignored.push_back("intent (name_path given: the symbol is read)");
        if (const auto offset = options.find("offset"); offset != options.end() &&
            std::holds_alternative<int64_t>(offset->second.value) && offset->second.integer() == 0) {
            offset->second = int64_t{1};
            accepted.push_back("offset=0->1 (offsets start at 1)");
        }
    }
}
std::string normalization_note(const std::vector<std::string>& accepted, const std::vector<std::string>& ignored) {
    if (accepted.empty() && ignored.empty()) return {};
    std::string line = "[arguments";
    if (!accepted.empty()) {
        line += " accepted:";
        for (const auto& item : accepted) line += " " + item;
    }
    if (!ignored.empty()) {
        line += std::string(accepted.empty() ? "" : ";") + " ignored:";
        for (const auto& item : ignored) line += " " + item;
    }
    return line + "]\n";
}
}  // namespace

J run_lsp_tool(const J& arguments, const SearchContext& context,
               const std::shared_ptr<std::atomic_bool>& cancelled) {
    if (context.read_only) fail("direct semantic operations are disabled by --read-only");
    const auto name = string_arg(arguments, "method");
    if (name.empty())
        throw UsageError("lsp requires method. Example: {\"method\":\"lsp.find_symbol\",\"arguments\":"
                         "{\"name_path_pattern\":\"Foo\",\"relative_path\":\"src\"}}; method=help lists the methods");
    require_loom(request_deadline(Clock::time_point::max()), cancelled);
    const int64_t timeout = lsp_request_timeout_ms(arguments, context, cancelled);
    const Control control{request_deadline(Clock::now() + std::chrono::milliseconds(timeout)), cancelled};
    const RequestDeadline deadline(control.deadline);
    control.check();
    J options = arguments.get("arguments") ? *arguments.get("arguments") : J::Object{};
    if (!std::holds_alternative<J::Object>(options.value))
        throw UsageError("lsp arguments must be an object of the method's fields, for example "
                         "{\"method\":\"lsp.read_symbol\",\"arguments\":{\"name_path\":\"Foo/Run\",\"relative_path\":\"src/Foo.cs\"}}");
    std::get<J::Object>(options.value).erase("timeout_ms");
    std::vector<std::string> accepted, ignored;
    // Method fields put beside method instead of inside arguments (3 refused calls in the 2026-11 agent runs) are
    // moved into arguments; arguments wins when both have one.
    for (const auto& [key, value] : arguments.object()) {
        if (key == "method" || key == "arguments" || key == "timeout_ms") continue;
        auto& fields = std::get<J::Object>(options.value);
        if (fields.contains(key)) { ignored.push_back(key + " (also inside arguments)"); continue; }
        fields.emplace(key, value);
        accepted.push_back(key + "->arguments." + key);
    }
    if (name == "help") {
        J reference = semantic_help(contracts::to_json(contracts::from_json<contracts::LspHelpArgs>(options)), context);
        if (std::holds_alternative<std::string>(reference.value)) return J::Object{{"text", std::move(reference)}};
        return J::Object{{"structured_result", std::move(reference)}};
    }
    if (name == "lsp.find_files" && options.get("file_mask")) {
        auto keywords = options.object();
        const std::string mask = keywords.at("file_mask").string();
        keywords.erase("file_mask");
        const char* filter = mask.find_first_of("*?") == std::string::npos ? "substring" : "glob";
        if (keywords.contains(filter)) fail("file_mask conflicts with the supplied file filter");
        keywords[filter] = mask;
        keywords.erase("question");
        keywords["timeout_ms"] = timeout;
        Dispatcher dispatcher(context, control);
        J result = dispatcher.invoke(*find_method("fs.find_files"), {}, keywords);
        return J::Object{{"structured_result", std::move(result)},
                         {"text", "[file_mask searched in the filesystem]\n"},
                         {"completed_writes", 0},
                         {"response_max_output_bytes", static_cast<uint64_t>(dispatcher.response_budget.value_or(0))}};
    }
    if (name == "lsp.availability" && (options.object().empty() ||
        (options.object().size() == 1 && options.get("question")))) {
        Dispatcher dispatcher(context, control);
        J result = dispatcher.invoke(*find_method("lsp.status"), {}, J::Object{{"timeout_ms", timeout}});
        return J::Object{{"structured_result", std::move(result)},
                         {"text", "[No file supplied; reporting language server status. File availability requires a path.]\n"},
                         {"completed_writes", 0},
                         {"response_max_output_bytes", static_cast<uint64_t>(dispatcher.response_budget.value_or(0))}};
    }
    const Method* method = find_method(name, true);
    if (!method || !semantic_method(*method))
        throw UsageError("unknown lsp method: " + name + "; method=help lists the methods");
    const J argument_schema = semantic_arguments_schema(*method);
    const auto& properties = argument_schema.get("properties")->object();
    normalize_lsp_arguments(*method, properties, std::get<J::Object>(options.value), accepted, ignored);
    strip_root_folders(context, std::get<J::Object>(options.value), accepted);
    for (const auto& [key, value] : options.object()) {
        (void)value;
        if (properties.contains(key)) continue;
        // The refusal ends with the same call minus the unknown fields, so the next call can be that one.
        J::Object corrected;
        for (const auto& [field, field_value] : options.object())
            if (properties.contains(field)) corrected.emplace(field, field_value);
        std::string call = J(J::Object{{"method", name}, {"arguments", J(std::move(corrected))}}).dump();
        if (call.size() > 400) call = call.substr(0, 400) + "...";
        throw UsageError("unknown argument " + key + " for direct semantic method " + name +
                         accepted_arguments(*method, properties) + ". Corrected call: " + call);
    }
    auto keywords = options.object();
    if (name == "lsp.read_symbol") {
        keywords.erase("include_leading_comments");
        keywords.erase("include_trailing_comments");
    }
    apply_direct_format(*method, {}, keywords);  // format=json keeps structured results
    keywords["timeout_ms"] = timeout;
    std::string note = normalization_note(accepted, ignored);
    Dispatcher dispatcher(context, control);
    try {
        // One symbol in one file: when a folder was given, or the file does not hold the symbol, find_symbol searches
        // that folder or the workspace and a single hit is used, with a note; several hits are listed. Wrong-file and
        // folder lookups were 6 refused calls in the 2026-11 agent runs, each followed by a search for the file.
        const bool selects_symbol = location_method(*method) || name == "lsp.read_symbol" || name == "lsp.hover" ||
                                    name == "lsp.navigate";
        const auto text_field = [&](const char* first, const char* second) {
            for (const char* key : {first, second})
                if (const auto it = keywords.find(key); it != keywords.end() && std::holds_alternative<std::string>(it->second.value))
                    return it->second.string();
            return std::string();
        };
        const std::string wanted = selects_symbol ? text_field("name_path", "name_path_pattern") : std::string();
        const auto relocate = [&](const std::string& scope, std::string& listed) {
            J found;
            try {
                found = dispatcher.invoke(*find_method("lsp.find_symbol"), {},
                    J::Object{{"name_path", wanted}, {"path", scope}, {"timeout_ms", timeout}});
            } catch (const std::exception&) {
                return false;
            }
            const J* items = found.get("results");
            if (!items || !std::holds_alternative<J::Array>(items->value) || items->array().empty()) return false;
            const auto field = [](const J& item, const char* key) {
                const J* value = item.get(key);
                return value && std::holds_alternative<std::string>(value->value) ? value->string() : std::string();
            };
            // A declaration and its definition (header and source) share one name_path and are one symbol for
            // navigation: the first is used.
            const bool one_symbol = std::all_of(items->array().begin(), items->array().end(), [&](const J& item) {
                return field(item, "name_path") == field(items->array().front(), "name_path");
            });
            if (items->array().size() > 1 && !one_symbol) {
                for (size_t i = 0; i < std::min<size_t>(5, items->array().size()); ++i)
                    listed += "\n  " + field(items->array()[i], "path") + "  " + field(items->array()[i], "name_path");
                return false;
            }
            const J& hit = items->array().front();
            for (const char* key : {"path", "relative_path", "name_path", "name_path_pattern"}) keywords.erase(key);
            keywords["path"] = field(hit, "path");
            keywords["name_path"] = field(hit, "name_path");
            note += "[" + wanted + " was found in " + field(hit, "path") + " as " + field(hit, "name_path") + "]\n";
            return true;
        };
        if (!wanted.empty() && is_folder(context, text_field("path", "relative_path"))) {
            std::string listed;
            const std::string folder = text_field("path", "relative_path");
            if (!relocate(folder, listed) && !listed.empty())
                throw UsageError(wanted + " matches several symbols under " + folder + "; pass one file as relative_path:" +
                                 listed);
        }
        J result;
        try {
            result = dispatcher.invoke(*method, {}, keywords);
        } catch (const SymbolLookupFailure& error) {
            const J* reason = error.details.get("reason");
            std::string listed;
            const bool missing = reason && std::holds_alternative<std::string>(reason->value) && reason->string() == "no_match";
            if (wanted.empty() || !missing || !relocate(".", listed)) {
                if (!listed.empty())
                    throw SymbolLookupFailure(std::string(error.what()) + "\nMatches in other files:" + listed, error.details);
                // Research 11: a name no symbol carries can still be text (a string, a route, a comment, a member the
                // server did not index); its text matches come in the same reply instead of costing another call.
                if (missing && !wanted.empty() && search_lsp_policy_upgrade()) {
                    std::string name = wanted;
                    for (const char* separator : {"/", ".", "::", "#", "->"})
                        if (const size_t at = name.rfind(separator); at != std::string::npos) name = name.substr(at + std::strlen(separator));
                    if (const size_t paren = name.find('('); paren != std::string::npos) name.resize(paren);
                    const bool identifier = name.size() >= 2 && std::all_of(name.begin(), name.end(), [](char c) {
                        return std::isalnum(static_cast<unsigned char>(c)) || c == '_' || static_cast<unsigned char>(c) >= 0x80;
                    });
                    // The root that holds the requested file, so another root's workspace is searched, not the first.
                    std::string scope = ".";
                    const std::filesystem::path requested(std::u8string(
                        reinterpret_cast<const char8_t*>(text_field("path", "relative_path").c_str())));
                    if (requested.is_absolute())
                        for (const auto& root : context.allowed_roots) {
                            const auto relative = requested.lexically_normal().lexically_relative(root.lexically_normal());
                            if (relative.empty() || relative.native().starts_with(std::filesystem::path("..").native())) continue;
                            const auto bytes = root.u8string();
                            scope.assign(bytes.begin(), bytes.end());
                            break;
                        }
                    std::string matches;
                    if (identifier) {
                        try {
                            const J found = dispatcher.invoke(*find_method("fs.search_for_pattern"), {},
                                J::Object{{"substring_pattern", name}, {"mode", "literal"}, {"word", true}, {"relative_path", scope},
                                          {"max_results", 8}, {"output", "lines"}, {"timeout_ms", timeout}, {"exhaustive", true}});
                            if (std::holds_alternative<std::string>(found.value)) matches = found.string();
                        } catch (const std::exception&) {
                            control.check();  // no text matches either: the lookup failure stands alone
                        }
                    }
                    if (matches.starts_with("No matches")) matches.clear();
                    if (matches.size() > 2000) matches = matches.substr(0, 2000) + "\n[text matches cut]";
                    if (!matches.empty() && matches.find_first_not_of(" \t\r\n") != std::string::npos)
                        throw SymbolLookupFailure(std::string(error.what()) + "\n[policy: no symbol " + wanted +
                            "; text matches for " + name + ", not resolved symbols:]\n" + matches, error.details);
                }
                throw;
            }
            result = dispatcher.invoke(*method, {}, keywords);
        }
        const std::string warnings = unshown_warnings(dispatcher.warnings, result);
        if (std::holds_alternative<std::string>(result.value) && string_arg(options, "format") != "json")
            return J::Object{{"text", note + result.string() + warnings},
                {"completed_writes", static_cast<uint64_t>(dispatcher.writes)},
                {"response_max_output_bytes", static_cast<uint64_t>(dispatcher.response_budget.value_or(0))}};
        return J::Object{{"structured_result", std::move(result)}, {"text", note + warnings},
            {"completed_writes", static_cast<uint64_t>(dispatcher.writes)},
                {"response_max_output_bytes", static_cast<uint64_t>(dispatcher.response_budget.value_or(0))}};
    } catch (const UsageError&) {
        throw;  // names the next call; no failure banner
    } catch (const IndexWarmingFailure& error) {
        std::string message = note + error.what();
        if (dispatcher.writes) message += "\nThe write operation completed; applied changes remain in place.";
        throw IndexWarmingFailure(std::move(message), error.details);
    } catch (const SymbolLookupFailure& error) {
        std::string message = note + error.what();
        if (dispatcher.writes) message += "\nThe write operation completed; applied changes remain in place.";
        throw SymbolLookupFailure(std::move(message), error.details);
    } catch (const std::exception& error) {
        fail(note + error.what() +
             (dispatcher.writes ? "\nThe write operation completed; applied changes remain in place." : ""));
    }
}

J repl_tool_definition(const SearchContext& context) {
    J definition = listed_definition(contracts::tool_definition("repl"), context.compact_toolset);
    if (!context.repl_only) return definition;
    auto& tool = std::get<J::Object>(definition.value);
    if (context.code_mode)
        tool["description"] = "Run a C++26 cell locally. Return selected evidence as a final expression or printed text.";
    else
        // The call shape stays spelled out with an example: the one-line description that replaced it here cost 16
        // refused calls in 4 Harbor trials (calls[].name/tool/op, fields beside method, top-level method or help),
        // against none in 8 trials with the example (repl-integrated-19331-6376 against compiled-fix-23926-31851).
        tool["description"] =
            "First tool for workspace search and reads. Batch named operations in calls; each call is "
            "{\"method\":...,\"arguments\":{...}}. Set rerank_query to rerank read evidence with Loom; low scores are dropped. "
            "A question in words: investigate with question. A known pattern: fs.search with pattern, "
            "intent and output=lines. Read: fs.read_file with path, offset, limit. A symbol: lsp.read_symbol with "
            "name_path and path. A method's fields: {\"method\":\"help\",\"arguments\":{\"topic\":\"fs.search\"}}. "
            "Example: {\"calls\":[{\"method\":\"investigate\",\"arguments\":{\"question\":\"where the swapchain is "
            "rebuilt\"}},{\"method\":\"fs.search\",\"arguments\":{\"pattern\":\"Recreate\",\"intent\":\"where the "
            "swapchain is rebuilt\",\"output\":\"lines\"}}]}";
    auto& schema = std::get<J::Object>(tool.at("inputSchema").value);
    auto& properties = std::get<J::Object>(schema.at("properties").value);
    std::get<J::Object>(properties.at("code").value)["description"] =
        "C++ source, not JavaScript: run dependent operations or filter the ordered results of calls via s.batch(). "
        "Arguments are {key, value} pairs: s.fs.search({{\"pattern\",\"Foo\"},{\"intent\",\"where Foo is created\"}}).";
    std::get<J::Object>(properties.at("preview_bytes").value)["description"] =
        "Optional wire budget for read output. Use instead of truncate for saved pages and continue.";
    std::get<J::Object>(properties.at("rerank_query").value)["description"] =
        "Task in words. Loom reorders 2-32 successful read results. For code, return a Value array or a vector of Values.";
    properties["truncate"] = J::Object{{"type", "boolean"},
        {"description", "Default true. Use Cloudflare's result cap of roughly 6,000 tokens. False keeps full output."}};
    properties["continue"] = J::Object{{"type", "string"}, {"description", "Retrieve a saved page without executing code."}};
    J cell = J::Object{{"required", J::Array{"code"}}};
    if (!context.code_mode) {
        J batch = J::Object{{"required", J::Array{"calls"}}};
        cell = J::Object{{"anyOf", J::Array{std::move(cell), std::move(batch)}}};
    }
    schema["oneOf"] = J::Array{std::move(cell), J::Object{{"required", J::Array{"continue"}}}};
    return definition;
}

namespace {
// The compact toolset's files tool: each op is one flat tool, which stays callable by its own name.
struct FilesOp { const char* op; const char* tool; };
constexpr FilesOp files_ops[] = {{"list", "list_dir"}, {"find", "find_files"}, {"info", "file_info"},
    {"write", "write_file"}, {"move", "move_file"}, {"delete", "delete_file"}, {"mkdir", "create_directory"},
    {"bytes", "search_bytes"}};
// Help topic files: the flat tool behind each op, whose own help topic lists that op's fields.
J files_help(const std::string& format) {
    if (format == "json") {
        J::Object ops;
        for (const auto& entry : files_ops) ops.emplace(entry.op, entry.tool);
        return J::Object{{"tool", "files"}, {"ops", std::move(ops)}};
    }
    std::string text = "files: one tool for the file operations. op picks the flat tool below, and every field of that "
                       "tool is accepted beside op:\n";
    for (const auto& entry : files_ops) text += std::string("  ") + entry.op + " -> " + entry.tool + "\n";
    return text + "Fields of one op: lsp method=help with arguments.topic set to its flat tool, for example "
                  "find_files. The flat tools stay callable by their own names, and a flat tool's name works as op.\n";
}
// The call a client of this session can send for a flat tool: under the compact toolset a tool behind files is
// called as files with its op, because a host offers the model the listed tools only.
std::pair<std::string, J::Object> listed_call(const SearchContext& context, const std::string& name, J::Object arguments) {
    if (context.compact_toolset)
        for (const auto& entry : files_ops)
            if (name == entry.tool) {
                arguments["op"] = entry.op;
                return {"files", std::move(arguments)};
            }
    return {name, std::move(arguments)};
}
}  // namespace

// CONTRACT: the listed fields are the ones the ops share or need; every other field of the flat tool an op names
//   stays accepted (resolve_files_tool passes the arguments on unchanged) and lsp method=help, arguments.topic=files
//   names the flat tool of each op. A read-only context lists the read ops and their fields only.
J files_tool_definition(const SearchContext& context) {
    J::Array ops;
    for (const auto& entry : files_ops)
        if (!(context.read_only && is_write_tool(entry.tool))) ops.emplace_back(entry.op);
    const auto text = [](const char* description) {
        return J(J::Object{{"type", "string"}, {"description", description}});
    };
    const auto flag = [](const char* description) {
        return J(J::Object{{"type", "boolean"}, {"description", description}});
    };
    J::Object properties{
        {"op", J::Object{{"type", "string"}, {"enum", std::move(ops)}}},
        {"path", text("File or folder, relative to the first root, or absolute. bytes: the one file or folder to scan.")},
        {"glob", text("find: \"**/*Controller.cs\".")},
        {"substring", text("find: part of the file name.")},
        {"pattern", text("bytes: hex, such as 4d5a.")},
        // Declared with their types: undeclared fields arrived as quoted text ("48", "[\"a\"]") in live calls.
        {"roots", J::Object{{"type", "array"}, {"items", J::Object{{"type", "string"}}},
                            {"description", "bytes: several files or folders to scan in one call."}}},
        {"context_bytes", J::Object{{"type", "integer"}, {"description", "bytes: bytes shown around each match, 0-1024."}}},
    };
    if (!context.read_only) {
        properties.emplace("content", text("write: the whole file text."));
        properties.emplace("overwrite", flag("write, move: replace an existing file."));
        properties.emplace("source", text("move: the file or folder to move."));
        properties.emplace("destination", text("move: its new path."));
        properties.emplace("dry_run", flag("move, delete: check only."));
    }
    return J::Object{{"name", "files"},
        {"description", context.read_only
            ? "File listing chosen by op: list a folder (path), find files by glob or substring, info (size, mtime, "
              "sha256 of path), bytes (hex pattern search). Example: {\"op\":\"find\",\"glob\":\"**/*Controller.cs\"}"
            : "File operations chosen by op: list a folder (path), find files by glob or substring, info (size, mtime, "
              "sha256 of path), write a new file (path, content), move (source, destination), delete a file (path), "
              "mkdir (path), bytes (hex pattern search). Example: {\"op\":\"find\",\"glob\":\"**/*Controller.cs\"}"},
        {"inputSchema", J::Object{{"type", "object"}, {"properties", std::move(properties)},
                                  {"required", J::Array{"op"}}}}};
}

bool resolve_files_tool(std::string& name, J& arguments) {
    if (name != "files") return false;
    // The refusal names the ops and one valid call (arXiv 2609.35381: errors naming the next call recover more often).
    const auto usage = [](const std::string& problem) {
        std::string message = problem + ". files takes op, one of:";
        for (const auto& entry : files_ops) message += std::string(" ") + entry.op + " (" + entry.tool + ")";
        return UsageError(message + ". Example: files {\"op\":\"list\",\"path\":\"src\"}");
    };
    if (!std::holds_alternative<J::Object>(arguments.value)) throw usage("files needs an arguments object");
    auto& object = std::get<J::Object>(arguments.value);
    // operation is accepted for op when op is absent and its value is a files op: agents carry that field name over
    // from the flat tools. file_info's own operation values (metadata, availability) are not files ops.
    for (const char* key : {"op", "operation"}) {
        const auto chosen = object.find(key);
        if (chosen == object.end()) continue;
        if (!std::holds_alternative<std::string>(chosen->second.value)) {
            if (std::string_view(key) == "op") throw usage("op must be a string");
            continue;
        }
        const std::string value = chosen->second.string();
        for (const auto& entry : files_ops)
            if (value == entry.op || value == entry.tool) {  // the flat tool's own name works as the op too
                object.erase(chosen);
                name = entry.tool;
                return true;
            }
        if (std::string_view(key) == "op") throw usage("unknown op " + value);
    }
    throw usage("op is missing");
}

J fallback_tool_definitions(const SearchContext& context) {
    J::Array definitions;
    if (context.compact_toolset) {
        // The compact toolset lists investigate, search, read_file, edit_file and files; the other flat tools are
        // reached through files and stay callable by name (tool_available).
        for (const char* name : {"investigate", "search", "read_file", "edit_file"})
            if (!(context.read_only && is_write_tool(name)))
                definitions.push_back(listed_definition(fallback_definition(name), true));
        definitions.push_back(files_tool_definition(context));
        return definitions;
    }
    // Most used first; tool_list (search.cpp) explains the order. investigate leads: one call returns the ranked
    // evidence pack, which is the cheapest first call for a task in words.
    for (const char* name : {"investigate", "search", "read_file", "find_files", "list_dir", "file_info",
                            "edit_file", "write_file", "move_file", "delete_file", "create_directory",
                            "search_bytes"})
        if (!(context.read_only && is_write_tool(name)))
            // Read-only mode lists core fields too (full schemas made its list larger than the full profile's: 3,897
            // against 3,003 tokens); the other fields stay accepted and a refusal lists them.
            definitions.push_back(listed_definition(fallback_definition(name)));
    return definitions;
}
namespace {
// Field names agents carry over from other tools (ripgrep, Claude Code's Read/Edit/Grep, Serena), mapped onto the
// plain tool's own fields before validation: the 2026-11 agent runs lost about 25 turns to refused names. The
// canonical name wins when both are given, and the response's first line names every mapping, so nothing changes
// silently. An alias that is itself a field of the tool is never remapped.
struct PlainAlias { const char* tool; const char* alias; const char* canonical; };
constexpr PlainAlias plain_aliases[] = {
    {"search", "query", "pattern"}, {"search", "regex", "pattern"}, {"search", "glob", "include"},
    {"search", "file_glob", "include"}, {"search", "limit", "max_results"}, {"search", "max_count", "max_results"},
    {"search", "head_limit", "max_results"}, {"search", "context", "context_lines"}, {"search", "-C", "context_lines"},
    {"search", "-B", "before_lines"}, {"search", "-A", "after_lines"}, {"search", "before_context", "before_lines"},
    {"search", "after_context", "after_lines"}, {"search", "ignore_case", "case_insensitive"},
    {"search", "-i", "case_insensitive"}, {"search", "type", "types"},
    {"search_bytes", "limit", "max_results"}, {"search_bytes", "file", "path"}, {"search_bytes", "file_path", "path"},
    {"search_bytes", "relative_path", "path"}, {"search_bytes", "context", "context_bytes"},
    {"find_files", "name", "substring"}, {"find_files", "query", "substring"}, {"find_files", "limit", "max_results"},
    {"find_files", "type", "types"},
    {"read_file", "file", "path"}, {"read_file", "file_path", "path"}, {"read_file", "relative_path", "path"},
    {"read_file", "start_line", "offset"}, {"read_file", "line", "offset"}, {"read_file", "query", "intent"},
    {"list_dir", "relative_path", "path"}, {"list_dir", "directory", "path"}, {"list_dir", "dir", "path"},
    {"list_dir", "limit", "max_results"},
    {"file_info", "file", "path"}, {"file_info", "file_path", "path"}, {"file_info", "relative_path", "path"},
    {"edit_file", "file_path", "path"}, {"edit_file", "relative_path", "path"},
    {"write_file", "file_path", "path"}, {"write_file", "relative_path", "path"}, {"write_file", "contents", "content"},
    {"write_file", "text", "content"},
    {"delete_file", "file_path", "path"}, {"delete_file", "relative_path", "path"},
    {"create_directory", "relative_path", "path"}, {"move_file", "from", "source"}, {"move_file", "to", "destination"},
};
// Display-only habits with no shgrep field: line numbers are always shown, and search and find_files always recurse.
constexpr PlainAlias plain_ignored[] = {
    {"search", "line_numbers", ""}, {"search", "-n", ""}, {"search", "show_line_numbers", ""}, {"search", "recursive", ""},
    {"find_files", "recursive", ""}, {"read_file", "line_numbers", ""},
};
std::string type_of(const J::Object& properties, const std::string& key) {
    const auto it = properties.find(key);
    const J* type = it == properties.end() ? nullptr : it->second.get("type");
    return type && std::holds_alternative<std::string>(type->value) ? type->string() : std::string();
}
void normalize_plain_arguments(const std::string& name, const J::Object& properties, J::Object& args,
                               std::vector<std::string>& accepted, std::vector<std::string>& ignored) {
    const auto move_to = [&](const std::string& alias, const std::string& canonical, J value) {
        args.erase(alias);
        if (args.contains(canonical)) { ignored.push_back(alias + " (" + canonical + " given)"); return; }
        args.emplace(canonical, std::move(value));
        accepted.push_back(alias + "->" + canonical);
    };
    const auto strings_of = [](const J& value) {
        std::vector<std::string> out;
        if (std::holds_alternative<std::string>(value.value)) out.push_back(value.string());
        else if (const auto* items = std::get_if<J::Array>(&value.value))
            for (const auto& item : *items) if (std::holds_alternative<std::string>(item.value)) out.push_back(item.string());
        return out;
    };
    // paths is a display enum (absolute|relative) on search, search_bytes and find_files; a list of files or folders
    // means the scope: one is path (search, search_bytes), more are roots. A list may arrive as JSON text.
    if (name == "search" || name == "search_bytes" || name == "find_files") {
        if (const auto it = args.find("paths"); it != args.end()) {
            if (auto parsed = json_array_text(it->second)) {
                it->second = std::move(*parsed);
                accepted.push_back("paths JSON text->list");
            }
            if (std::holds_alternative<J::Array>(it->second.value)) {
                const auto folders = strings_of(it->second);
                J value = it->second;
                if (name != "find_files" && folders.size() == 1) move_to("paths", "path", J(folders.front()));
                else move_to("paths", "roots", std::move(value));
            }
        }
    }
    // find_files lists the filesystem only: a path, root or directory is its scope (roots).
    if (name == "find_files")
        for (const char* alias : {"path", "root", "directory", "dir"})
            if (const auto it = args.find(alias); it != args.end() && !properties.contains(alias)) {
                const auto folders = strings_of(it->second);
                J::Array roots;
                for (const auto& folder : folders) roots.emplace_back(folder);
                move_to(alias, "roots", J(std::move(roots)));
            }
    // find_files pattern/patterns: a glob when it has wildcards, else a name substring (the first of a list).
    if (name == "find_files")
        for (const char* alias : {"pattern", "patterns"})
            if (const auto it = args.find(alias); it != args.end() && !properties.contains(alias)) {
                const auto values = strings_of(it->second);
                if (values.empty()) continue;
                const std::string pattern = values.front();
                move_to(alias, pattern.find_first_of("*?") == std::string::npos ? "substring" : "glob", J(pattern));
            }
    // read_file intent picks its own lines; a window given with it is dropped rather than refused.
    if (name == "read_file" && args.contains("intent"))
        for (const char* window : {"offset", "limit"})
            if (args.erase(window)) ignored.push_back(std::string(window) + " (intent picks the lines)");
    for (const auto& alias : plain_aliases) {
        if (name != alias.tool || properties.contains(alias.alias)) continue;
        if (const auto it = args.find(alias.alias); it != args.end()) {
            J value = it->second;
            move_to(alias.alias, alias.canonical, std::move(value));
        }
    }
    for (const auto& drop : plain_ignored)
        if (name == drop.tool && !properties.contains(drop.alias) && args.erase(drop.alias))
            ignored.push_back(std::string(drop.alias) + " (always on)");
    if (name == "search") {
        // Claude Code Grep's offset skips leading results; search has no skip, so only 0 (skip nothing) is a no-op.
        // Refusing offset 0 cost an agent a turn (live, 2026-11-29); other values stay refused.
        if (const auto it = args.find("offset"); it != args.end() && !properties.contains("offset")) {
            const J& value = it->second;
            if ((std::holds_alternative<int64_t>(value.value) && value.integer() == 0) ||
                (std::holds_alternative<std::string>(value.value) && value.string() == "0")) {
                args.erase(it);
                ignored.push_back("offset (0 skips nothing)");
            }
        }
        // ripgrep and Claude Code Grep output names.
        if (const auto it = args.find("output"); it != args.end() && std::holds_alternative<std::string>(it->second.value)) {
            static const std::map<std::string, std::string> outputs{{"content", "lines"}, {"files_with_matches", "files"},
                                                                    {"count_matches", "count"}, {"matches", "lines"}};
            if (const auto mapped = outputs.find(it->second.string()); mapped != outputs.end()) {
                accepted.push_back("output=" + mapped->first + "->" + mapped->second);
                it->second = mapped->second;
            }
        }
        for (const char* flag : {"fixed_strings", "literal", "-F"})
            if (const auto it = args.find(flag); it != args.end() && !properties.contains(flag) &&
                std::holds_alternative<bool>(it->second.value)) {
                const bool literal = it->second.boolean();
                args.erase(it);
                if (args.contains("mode")) ignored.push_back(std::string(flag) + " (mode given)");
                else if (literal) { args.emplace("mode", "literal"); accepted.push_back(std::string(flag) + "->mode=literal"); }
            }
    }
    // read_file end_line: the last line, inclusive.
    if (name == "read_file")
        if (const auto it = args.find("end_line"); it != args.end() && !properties.contains("end_line") &&
            std::holds_alternative<int64_t>(it->second.value) && !args.contains("limit")) {
            const int64_t last = it->second.integer();
            const int64_t first = args.contains("offset") && std::holds_alternative<int64_t>(args.at("offset").value)
                ? args.at("offset").integer() : 1;
            if (last >= first) {
                args.erase(it);
                args.emplace("limit", last - first + 1);
                accepted.push_back("end_line->limit");
            }
        }
    // Claude Code's Edit fields: one exact replacement.
    if (name == "edit_file" && args.contains("old_string") && !args.contains("edits") &&
        std::holds_alternative<std::string>(args.at("old_string").value)) {
        J::Object edit{{"old_text", args.at("old_string")}};
        edit.emplace("new_text", args.contains("new_string") ? args.at("new_string") : J(std::string()));
        if (const auto all = args.find("replace_all"); all != args.end() && !properties.contains("replace_all")) {
            edit.emplace("replace_all", all->second);
            args.erase(all);
        }
        args.erase("old_string");
        args.erase("new_string");
        args.emplace("edits", J::Array{J(std::move(edit))});
        accepted.push_back("old_string/new_string->edits");
    }
    // Quoted numbers, flags and lists (coerce_quoted_value), and a one-item list where the field takes one value.
    for (auto& [key, value] : args) {
        const std::string type = type_of(properties, key);
        if (std::holds_alternative<std::string>(value.value)) {
            if (auto note = coerce_quoted_value(key, type, value); !note.empty()) accepted.push_back(std::move(note));
        } else if (type == "string" && std::holds_alternative<J::Array>(value.value) && value.array().size() == 1 &&
                 std::holds_alternative<std::string>(value.array().front().value)) {
            J single = value.array().front();
            value = std::move(single);
        }
    }
}
}  // namespace
J fallback_arguments(const std::string& name, const J& arguments, const SearchContext& context, std::string* note) {
    if (context.read_only && is_write_tool(name)) fail(name + " is disabled by --read-only");
    const J definition = fallback_definition(name);
    const auto& properties = definition.get("inputSchema")->get("properties")->object();
    J::Object args = arguments.object();
    std::vector<std::string> accepted, ignored;
    normalize_plain_arguments(name, properties, args, accepted, ignored);
    // exhaustive inside one query applies to that query (SearchQueryArgs::exhaustive); refusing it cost a turn in
    // Harbor after-crash-1, where the agent put it beside one query's own intent.
    strip_root_folders(context, args, accepted);
    // roots take absolute folders; a relative one (often mapped from path) is read against the first root.
    if (const auto roots = args.find("roots"); roots != args.end() && !context.allowed_roots.empty())
        if (auto* items = std::get_if<J::Array>(&roots->second.value))
            for (auto& item : *items)
                if (std::holds_alternative<std::string>(item.value)) {
                    const std::string text = item.string();
                    const std::filesystem::path given(std::u8string(reinterpret_cast<const char8_t*>(text.data()), text.size()));
                    if (!text.empty() && !given.has_root_name() && !given.has_root_directory())
                        item = path_text((context.allowed_roots.front() / given).lexically_normal());
                }
    // Refusals name the next call: the lsp method for a semantic field or operation, else the accepted fields and the
    // same call without the unknown fields (arXiv 2609.35381: errors naming the next call recover far more often).
    // One refusal lists every unknown field: refusing the first and hiding the rest costs an extra round trip each.
    const auto& semantic_fields = backend_definitions().at(name).get("inputSchema")->get("properties")->object();
    std::vector<std::string> unknown;
    for (const auto& [key, value] : args) {
        (void)value;
        // CONTRACT: profile and debug are hidden switches (phase timings, the ranking report) that search accepts
        //   without listing them.
        if (properties.contains(key) || ((key == "profile" || key == "debug") && name == "search")) continue;
        unknown.push_back(key);
    }
    if (!unknown.empty()) {
        std::string message;
        for (const auto& key : unknown) {
            if (!message.empty()) message += "; ";
            message += key + " is not a " + name + " field";
            if (semantic_fields.contains(key))
                message += "; symbol work goes through the lsp tool: call it with method=help for its methods, then "
                           "arguments.topic=<method> for that method's fields";
        }
        const bool plain_unknown = std::any_of(unknown.begin(), unknown.end(),
            [&](const std::string& key) { return !semantic_fields.contains(key); });
        if (plain_unknown) {
            message += ". Accepted:";
            for (const auto& [field, schema] : properties) { (void)schema; message += " " + field; }
            // Fields this tool also takes under another name, which normalize_plain_arguments maps onto a listed
            // one: find_files takes path, root, directory and dir as its scope, so leaving them out of the list made
            // the refusal deny a field the call accepts (#111).
            std::vector<std::string> aliases;
            for (const auto& alias : plain_aliases)
                if (name == alias.tool && !properties.contains(alias.alias)) aliases.push_back(alias.alias);
            if (name == "find_files")
                for (const char* alias : {"path", "root", "directory", "dir", "pattern", "patterns"})
                    if (!properties.contains(alias)) aliases.push_back(alias);
            if (!aliases.empty()) {
                message += "; also accepted:";
                for (const auto& alias : aliases) message += " " + alias;
            }
            J::Object corrected = args;
            for (const auto& key : unknown)
                if (!semantic_fields.contains(key)) corrected.erase(key);
            auto [call_name, call_arguments] = listed_call(context, name, std::move(corrected));
            std::string call = J(std::move(call_arguments)).dump();
            if (call.size() > 400) call = call.substr(0, 400) + "...";
            message += ". Corrected call: " + call_name + " " + call;
        }
        throw UsageError(message);
    }
    if (const auto operation = properties.find("operation"); operation != properties.end()) {
        const auto& allowed = operation->second.get("enum")->array();
        const J chosen = args.contains("operation") ? args.at("operation") : allowed.front();
        if (std::none_of(allowed.begin(), allowed.end(), [&](const J& value) { return value.string() == chosen.string(); })) {
            std::string method_name;
            for (const auto& method : methods())
                if (semantic_method(method) && method.tool == name && method.operation == chosen.string()) {
                    method_name = method.name;
                    break;
                }
            throw UsageError("operation=" + chosen.string() + " is a semantic " + name + " operation; call the lsp tool with " +
                 (method_name.empty() ? std::string("method=help to find its method")
                                      : "method=" + method_name + " (method=help, arguments.topic=" + method_name +
                                            " lists its fields)"));
        }
        args["operation"] = chosen;
    }
    if (note) *note += normalization_note(accepted, ignored);
    return args;
}
// shgrep's own call syntax for REPL cells: s::<3::fs~>read_file("file.cs") is s.fs.read_file("file.cs"). The <3 is
// a fixed decoration with no meaning; the group before ~> names the facade (fs, lsp, edit) and the name after it the
// operation. s::<3::info(), s::<3::vars() and s::<3::clear() reach the session helpers. Rewritten to the C++ facade
// before compilation, outside string literals and comments, so argument handling, dispatch, returned values and errors
// stay the facade's own. Lines are kept, so compiler messages keep their line numbers. `s::<` is never valid C++.
std::string translate_love_calls(const std::string& code) {
    static constexpr std::string_view prefix = "s::<3::";
    if (code.find(prefix) == std::string::npos) return code;
    const auto ident = [](char c) { return std::isalnum(static_cast<unsigned char>(c)) || c == '_'; };
    const auto line_of = [&](size_t at) { return 1 + std::count(code.begin(), code.begin() + static_cast<std::ptrdiff_t>(at), '\n'); };
    std::string out;
    out.reserve(code.size());
    size_t i = 0;
    const auto copy_until = [&](size_t end) { out.append(code, i, end - i); i = end; };
    while (i < code.size()) {
        const char c = code[i];
        const char next = i + 1 < code.size() ? code[i + 1] : '\0';
        if (c == '/' && next == '/') {
            const size_t end = code.find('\n', i);
            copy_until(end == std::string::npos ? code.size() : end);
        } else if (c == '/' && next == '*') {
            const size_t end = code.find("*/", i + 2);
            copy_until(end == std::string::npos ? code.size() : end + 2);
        } else if (c == 'R' && next == '"' && (i == 0 || !ident(code[i - 1]) || code[i - 1] == '8' || code[i - 1] == 'L' ||
                                                code[i - 1] == 'u' || code[i - 1] == 'U')) {
            const size_t open = code.find('(', i + 2);
            if (open == std::string::npos) { copy_until(code.size()); break; }
            const std::string close = ")" + code.substr(i + 2, open - i - 2) + "\"";
            const size_t end = code.find(close, open + 1);
            copy_until(end == std::string::npos ? code.size() : end + close.size());
        } else if (c == '"' || (c == '\'' && !(i > 0 && std::isxdigit(static_cast<unsigned char>(code[i - 1])) &&
                                                 std::isxdigit(static_cast<unsigned char>(next))))) {
            size_t end = i + 1;
            while (end < code.size() && code[end] != c && code[end] != '\n') end += code[end] == '\\' ? 2 : 1;
            copy_until(std::min(code.size(), end + 1));
        } else if (code.compare(i, prefix.size(), prefix) == 0 && (i == 0 || !ident(code[i - 1]))) {
            size_t at = i + prefix.size();
            const size_t group_start = at;
            while (at < code.size() && ident(code[at])) ++at;
            const std::string group = code.substr(group_start, at - group_start);
            if (code.compare(at, 2, "~>") == 0) {
                const size_t op_start = at + 2;
                at = op_start;
                while (at < code.size() && ident(code[at])) ++at;
                const std::string operation = code.substr(op_start, at - op_start);
                const std::string name = group + "." + operation;
                if (group.empty() || operation.empty() || !find_method(name))
                    fail("unknown shgrep call s::<3::" + group + "~>" + operation + " on line " + std::to_string(line_of(i)) +
                         "; groups are fs, lsp and edit, for example s::<3::fs~>read_file(\"file.cs\"). Use s::<3::info(\"" +
                         (group.empty() ? std::string("fs") : group) + "\") to list operations");
                out += "s." + name;
            } else if (group == "info" || group == "vars" || group == "clear") {
                out += "s." + group;
            } else {
                fail("malformed shgrep call on line " + std::to_string(line_of(i)) +
                     ": write s::<3::group~>operation(...), for example s::<3::fs~>read_file(\"file.cs\")");
            }
            i = at;
        } else {
            out.push_back(c);
            ++i;
        }
    }
    return out;
}

namespace {
// Object literals the way JavaScript and JSON write them, {path: "src", 'pattern': 'Foo', limit: 20}, read into JSON.
// Models write facade arguments this way although cells are C++ (Harbor repl-integrated-19331-6376: two of the three
// calls still refused after the call-shape fix were s.fs.search({path:"src", ...}) and investigate({question: '...'}),
// each a failed compile that also reset the session). Keys are identifiers or quoted strings; values are strings in
// either quote, numbers, true, false, null, arrays and nested objects; trailing commas and comments are allowed.
// Anything else (variables, calls, C++ expressions) is not a literal: the reader stops and the caller falls back.
struct ObjectLiteralReader {
    std::string_view text;
    size_t at = 0;

    static bool space(char c) { return c == ' ' || c == '\t' || c == '\r' || c == '\n'; }
    static bool ident_char(char c) { return std::isalnum(static_cast<unsigned char>(c)) || c == '_' || c == '$'; }
    void skip() {
        for (;;) {
            while (at < text.size() && space(text[at])) ++at;
            if (text.compare(at, 2, "//") == 0) {
                const size_t end = text.find('\n', at);
                at = end == std::string_view::npos ? text.size() : end;
            } else if (text.compare(at, 2, "/*") == 0) {
                const size_t end = text.find("*/", at + 2);
                if (end == std::string_view::npos) return;
                at = end + 2;
            } else {
                return;
            }
        }
    }
    // A string in double or single quotes with the escapes both languages share; a raw newline ends nothing.
    std::optional<std::string> quoted() {
        if (at >= text.size() || (text[at] != '"' && text[at] != '\'')) return std::nullopt;
        const char quote = text[at];
        const size_t start = at;
        std::string value;
        for (++at; at < text.size() && text[at] != quote; ++at) {
            if (text[at] == '\n') { at = start; return std::nullopt; }
            if (text[at] != '\\') { value.push_back(text[at]); continue; }
            if (++at >= text.size()) { at = start; return std::nullopt; }
            switch (text[at]) {
                case '\\': value.push_back('\\'); break;
                case '"': value.push_back('"'); break;
                case '\'': value.push_back('\''); break;
                case '/': value.push_back('/'); break;
                case 'n': value.push_back('\n'); break;
                case 't': value.push_back('\t'); break;
                case 'r': value.push_back('\r'); break;
                default: at = start; return std::nullopt;
            }
        }
        if (at >= text.size()) { at = start; return std::nullopt; }
        ++at;
        return value;
    }
    std::optional<std::string> key() {
        if (auto value = quoted()) return value;
        const size_t start = at;
        while (at < text.size() && ident_char(text[at])) ++at;
        if (at == start || std::isdigit(static_cast<unsigned char>(text[start]))) { at = start; return std::nullopt; }
        return std::string(text.substr(start, at - start));
    }
    // A key's colon, never C++'s scope operator.
    bool colon() {
        if (at >= text.size() || text[at] != ':' || (at + 1 < text.size() && text[at + 1] == ':')) return false;
        ++at;
        return true;
    }
    bool keyword(std::string_view word) {
        if (text.compare(at, word.size(), word) != 0 || (at + word.size() < text.size() && ident_char(text[at + word.size()])))
            return false;
        at += word.size();
        return true;
    }
    std::optional<J> number() {
        const size_t start = at;
        if (at < text.size() && text[at] == '-') ++at;
        const size_t digits = at;
        while (at < text.size() && std::isdigit(static_cast<unsigned char>(text[at]))) ++at;
        if (at == digits || (text[digits] == '0' && at - digits > 1)) { at = start; return std::nullopt; }  // 012: octal in C++
        bool real = false;
        if (at < text.size() && text[at] == '.') {
            real = true;
            const size_t fraction = ++at;
            while (at < text.size() && std::isdigit(static_cast<unsigned char>(text[at]))) ++at;
            if (at == fraction) { at = start; return std::nullopt; }
        }
        if (at < text.size() && (text[at] == 'e' || text[at] == 'E')) {
            real = true;
            ++at;
            if (at < text.size() && (text[at] == '+' || text[at] == '-')) ++at;
            const size_t exponent = at;
            while (at < text.size() && std::isdigit(static_cast<unsigned char>(text[at]))) ++at;
            if (at == exponent) { at = start; return std::nullopt; }
        }
        if (at < text.size() && ident_char(text[at])) { at = start; return std::nullopt; }  // 10u, 1.0f: C++ suffixes
        const std::string_view literal = text.substr(start, at - start);
        if (!real) {
            int64_t value = 0;
            const auto [end, error] = std::from_chars(literal.data(), literal.data() + literal.size(), value);
            if (error == std::errc{} && end == literal.data() + literal.size()) return J(value);
        }
        double value = 0;
        const auto [end, error] = std::from_chars(literal.data(), literal.data() + literal.size(), value);
        if (error != std::errc{} || end != literal.data() + literal.size()) { at = start; return std::nullopt; }
        return J(value);
    }
    std::optional<J> value(int depth) {
        skip();
        if (at >= text.size() || depth > 32) return std::nullopt;
        if (auto text_value = quoted()) return J(std::move(*text_value));
        if (text[at] == '{') {
            auto object_value = object(depth + 1);
            return object_value ? std::optional<J>(J(std::move(*object_value))) : std::nullopt;
        }
        if (text[at] == '[') {
            const size_t start = at++;
            J::Array items;
            for (;;) {
                skip();
                if (at < text.size() && text[at] == ']') { ++at; return J(std::move(items)); }
                auto item = value(depth + 1);
                if (!item) { at = start; return std::nullopt; }
                items.push_back(std::move(*item));
                skip();
                if (at < text.size() && text[at] == ',') { ++at; continue; }
                if (at < text.size() && text[at] == ']') { ++at; return J(std::move(items)); }
                at = start;
                return std::nullopt;
            }
        }
        if (keyword("true")) return J(true);
        if (keyword("false")) return J(false);
        if (keyword("null") || keyword("nullptr")) return J(nullptr);
        return number();
    }
    // {key: value, ...}; also the empty object. at must be on the opening brace.
    std::optional<J::Object> object(int depth = 0) {
        if (at >= text.size() || text[at] != '{' || depth > 32) return std::nullopt;
        const size_t start = at++;
        J::Object out;
        for (;;) {
            skip();
            if (at < text.size() && text[at] == '}') { ++at; return out; }
            auto name = key();
            skip();
            if (!name || !colon()) { at = start; return std::nullopt; }
            auto item = value(depth);
            if (!item || !out.emplace(std::move(*name), std::move(*item)).second) { at = start; return std::nullopt; }
            skip();
            if (at < text.size() && text[at] == ',') { ++at; continue; }
            if (at < text.size() && text[at] == '}') { ++at; return out; }
            at = start;
            return std::nullopt;
        }
    }
    // Whether an object literal starts at the brace: its first key is followed by a single colon. A C++ braced list
    // ({{"key", value}}, {std::string("a")}, {.field = 1}) never matches.
    bool object_starts() const {
        ObjectLiteralReader probe{text, at};
        if (probe.at >= text.size() || text[probe.at] != '{') return false;
        ++probe.at;
        probe.skip();
        if (probe.at < text.size() && text[probe.at] == '}') return false;  // {} stays a C++ empty list
        if (!probe.key()) return false;
        probe.skip();
        return probe.colon();
    }
};

// Rewrites object-literal arguments of facade calls into the facade's C++ pair lists before a cell compiles, so
// s.fs.search({path: "src", include: ['*.cpp']}) compiles as s.fs.search({{"path", "src"}, {"include",
// shgrep::Json::Array{"*.cpp"}}}). Values that are not literals (variables, calls, any C++ expression) are copied as
// written between the key and the next top-level comma or closing brace; a value in single quotes becomes a string,
// since a C++ character literal would convert to a JSON number. Nested object literals become shgrep::Json::Object and
// array literals shgrep::Json::Array. Only calls on s. that name a facade method are touched, outside comments and
// string literals, and whitespace and newlines are kept, so compiler line numbers still match the cell.
class ObjectLiteralRewriter {
    std::string_view code_;
    std::string out_;
    size_t at_ = 0;
    size_t rewrites_ = 0;

    static bool ident(char c) { return std::isalnum(static_cast<unsigned char>(c)) || c == '_'; }
    void copy_space() {
        while (at_ < code_.size() && ObjectLiteralReader::space(code_[at_])) out_ += code_[at_++];
    }
    // The end of a string or character literal starting at `from` (the quote), or npos.
    size_t literal_end(size_t from) const {
        const char quote = code_[from];
        for (size_t i = from + 1; i < code_.size(); ++i) {
            if (code_[i] == '\\') { ++i; continue; }
            if (code_[i] == quote) return i + 1;
            if (code_[i] == '\n') return std::string_view::npos;
        }
        return std::string_view::npos;
    }
    static std::string quote(std::string_view text) {
        return J(std::string(text)).dump();
    }
    // A value in an object literal, rewritten into `out`. False when it cannot be read; out is then untouched.
    bool value(std::string& out, size_t& at, int depth) {
        if (depth > 32) return false;
        ObjectLiteralReader reader{code_, at};
        reader.skip();
        out.append(code_.substr(at, reader.at - at));
        at = reader.at;
        if (at >= code_.size()) return false;
        if (code_[at] == '\'' || code_[at] == '"') {
            ObjectLiteralReader string_reader{code_, at};
            if (auto text = string_reader.quoted()) {
                out += code_[at] == '"' ? std::string(code_.substr(at, string_reader.at - at)) : quote(*text);
                at = string_reader.at;
                return true;
            }
            return false;
        }
        if (code_[at] == '{' && ObjectLiteralReader{code_, at}.object_starts()) {
            out += "shgrep::Json::Object";
            return object(out, at, depth + 1);
        }
        if (ObjectLiteralReader null_reader{code_, at}; null_reader.keyword("null")) {  // JavaScript's null is C++'s nullptr
            out += "nullptr";
            at = null_reader.at;
            return true;
        }
        if (code_[at] == '[') {
            // A C++ lambda capture ([&], [=], [x](...)) is a value too; only a list of values is an array literal.
            size_t close = at + 1;
            int nesting = 1;
            for (; close < code_.size() && nesting; ++close) {
                if (code_[close] == '\'' || code_[close] == '"') {
                    const size_t end = literal_end(close);
                    if (end == std::string_view::npos) return false;
                    close = end - 1;
                } else if (code_[close] == '[') ++nesting;
                else if (code_[close] == ']') --nesting;
            }
            ObjectLiteralReader after{code_, close};
            after.skip();
            const bool lambda = after.at < code_.size() && (code_[after.at] == '(' || code_[after.at] == '{');
            if (!lambda) {
                std::string items = "shgrep::Json::Array{";
                size_t item_at = at + 1;
                for (bool first = true;; first = false) {
                    ObjectLiteralReader gap{code_, item_at};
                    gap.skip();
                    items.append(code_.substr(item_at, gap.at - item_at));
                    item_at = gap.at;
                    if (item_at < code_.size() && code_[item_at] == ']') { ++item_at; break; }
                    if (!first) return false;  // separators are consumed below
                    if (!value(items, item_at, depth + 1)) return false;
                    for (;;) {
                        ObjectLiteralReader sep{code_, item_at};
                        sep.skip();
                        items.append(code_.substr(item_at, sep.at - item_at));
                        item_at = sep.at;
                        if (item_at < code_.size() && code_[item_at] == ',') {
                            ++item_at;
                            ObjectLiteralReader next{code_, item_at};
                            next.skip();
                            if (next.at < code_.size() && code_[next.at] == ']') {  // trailing comma
                                items.append(code_.substr(item_at, next.at - item_at));
                                item_at = next.at + 1;
                                break;
                            }
                            items += ',';
                            if (!value(items, item_at, depth + 1)) return false;
                            continue;
                        }
                        if (item_at < code_.size() && code_[item_at] == ']') { ++item_at; break; }
                        return false;
                    }
                    break;
                }
                items += '}';
                out += items;
                at = item_at;
                return true;
            }
        }
        // Any other value is copied as written up to the next comma or closing brace at its own level.
        const size_t start = at;
        int nesting = 0;
        while (at < code_.size()) {
            const char c = code_[at];
            if (c == '\'' || c == '"') {
                const size_t end = literal_end(at);
                if (end == std::string_view::npos) return false;
                at = end;
                continue;
            }
            if (c == '(' || c == '[' || c == '{') ++nesting;
            else if (c == ')' || c == ']' || c == '}') {
                if (!nesting) break;
                --nesting;
            } else if (c == ',' && !nesting) break;
            ++at;
        }
        if (at == start || at >= code_.size()) return false;
        out.append(code_.substr(start, at - start));
        return true;
    }
    // {key: value, ...} at `at`, rewritten as {{"key", value}, ...} into `out`.
    bool object(std::string& out, size_t& at, int depth) {
        if (depth > 32) return false;
        std::string text = "{";
        size_t cursor = at + 1;
        bool first = true;
        for (;;) {
            ObjectLiteralReader gap{code_, cursor};
            gap.skip();
            text.append(code_.substr(cursor, gap.at - cursor));
            cursor = gap.at;
            if (cursor < code_.size() && code_[cursor] == '}') { ++cursor; break; }
            ObjectLiteralReader reader{code_, cursor};
            auto name = reader.key();
            if (!name) return false;
            cursor = reader.at;
            reader.skip();
            text.append(code_.substr(cursor, reader.at - cursor));
            if (!reader.colon()) return false;
            cursor = reader.at;
            if (!first) text += ',';
            first = false;
            text += "{" + quote(*name) + ",";
            if (!value(text, cursor, depth)) return false;
            text += "}";
            ObjectLiteralReader after{code_, cursor};
            after.skip();
            text.append(code_.substr(cursor, after.at - cursor));
            cursor = after.at;
            if (cursor < code_.size() && code_[cursor] == ',') { ++cursor; continue; }
            if (cursor < code_.size() && code_[cursor] == '}') { ++cursor; break; }
            return false;
        }
        text += "}";
        out += text;
        at = cursor;
        return true;
    }

public:
    explicit ObjectLiteralRewriter(std::string_view code) : code_(code) {}
    size_t rewrites() const { return rewrites_; }
    std::string run() {
        out_.reserve(code_.size() + 64);
        while (at_ < code_.size()) {
            const char c = code_[at_];
            const char next = at_ + 1 < code_.size() ? code_[at_ + 1] : '\0';
            if (c == '/' && next == '/') {
                const size_t end = code_.find('\n', at_);
                const size_t stop = end == std::string_view::npos ? code_.size() : end;
                out_.append(code_.substr(at_, stop - at_));
                at_ = stop;
            } else if (c == '/' && next == '*') {
                const size_t end = code_.find("*/", at_ + 2);
                const size_t stop = end == std::string_view::npos ? code_.size() : end + 2;
                out_.append(code_.substr(at_, stop - at_));
                at_ = stop;
            } else if (c == 'R' && next == '"' && (at_ == 0 || !ident(code_[at_ - 1]))) {
                const size_t open = code_.find('(', at_ + 2);
                const size_t end = open == std::string_view::npos ? open
                    : code_.find(")" + std::string(code_.substr(at_ + 2, open - at_ - 2)) + "\"", open + 1);
                const size_t stop = end == std::string_view::npos ? code_.size()
                    : end + (open - at_ - 2) + 2;
                out_.append(code_.substr(at_, stop - at_));
                at_ = stop;
            } else if (c == '"' || (c == '\'' && !(at_ > 0 && std::isxdigit(static_cast<unsigned char>(code_[at_ - 1])) &&
                                                   std::isxdigit(static_cast<unsigned char>(next))))) {
                const size_t end = literal_end(at_);
                const size_t stop = end == std::string_view::npos ? code_.size() : end;
                out_.append(code_.substr(at_, stop - at_));
                at_ = stop;
            } else if (c == 's' && next == '.' && (at_ == 0 || (!ident(code_[at_ - 1]) && code_[at_ - 1] != '.'))) {
                // s.<method>( {key: ...} ...: the method must exist, or the cell compiles as written.
                size_t cursor = at_ + 2;
                const size_t name_start = cursor;
                while (cursor < code_.size() && (ident(code_[cursor]) || code_[cursor] == '.')) ++cursor;
                const std::string name(code_.substr(name_start, cursor - name_start));
                ObjectLiteralReader open{code_, cursor};
                open.skip();
                if (!name.empty() && find_method(name) && open.at < code_.size() && code_[open.at] == '(') {
                    ObjectLiteralReader brace{code_, open.at + 1};
                    brace.skip();
                    if (brace.object_starts()) {
                        std::string rewritten;
                        size_t object_at = brace.at;
                        if (object(rewritten, object_at, 0)) {
                            out_.append(code_.substr(at_, brace.at - at_));
                            out_ += rewritten;
                            at_ = object_at;
                            ++rewrites_;
                            continue;
                        }
                    }
                }
                out_.append(code_.substr(at_, cursor - at_));
                at_ = cursor;
            } else {
                out_ += c;
                ++at_;
            }
        }
        return std::move(out_);
    }
};
} // namespace

std::string translate_object_literals(const std::string& code, size_t* rewrites) {
    if (code.find(':') == std::string::npos) return code;
    ObjectLiteralRewriter rewriter(code);
    std::string out = rewriter.run();
    if (rewrites) *rewrites = rewriter.rewrites();
    return out;
}

// A cell that is only one shgrep call with literal arguments runs through the dispatcher directly: same method,
// argument mapping and result, but no C++ worker start or compile (the first compiled cell of a session took 4.5 s in
// the replay audit, a later one 0.1 s). Accepted forms: s.<method>(...) for any facade method (s.fs.search,
// s.investigate, s.lsp.find_symbol, s.edit.replace_in_symbol), s::<3::group~>operation(...), s.info/s.help and
// s::<3::info for native help, and a facade method named without s. when its argument is an object literal
// (investigate({question: "..."})), which is not C++ and could not compile. Arguments are positional literals,
// a {{"key", value}} pair list, or an object literal ({key: value}, JSON or JavaScript style).
// Anything else (variables, expressions, several statements) returns nullopt and compiles as before. Direct facade
// calls return their result even with a trailing semicolon.
struct DirectLoveCall {
    const Method* method = nullptr;
    std::vector<J> positional;
    J::Object keywords;
    std::optional<std::string> help_topic;
    bool returns = true;
};
std::optional<DirectLoveCall> direct_love_call(const std::string& code) {
    std::string_view text(code);
    const auto space = [](char c) { return c == ' ' || c == '\t' || c == '\r' || c == '\n'; };
    while (!text.empty() && space(text.front())) text.remove_prefix(1);
    while (!text.empty() && space(text.back())) text.remove_suffix(1);
    static constexpr std::string_view love_prefix = "s::<3::";
    static constexpr std::string_view cpp_prefix = "s.";
    const bool love_syntax = text.starts_with(love_prefix);
    const bool facade_syntax = !love_syntax && text.starts_with(cpp_prefix);
    const auto ident = [](char c) { return std::isalnum(static_cast<unsigned char>(c)) || c == '_'; };
    size_t at = love_syntax ? love_prefix.size() : facade_syntax ? cpp_prefix.size() : 0;
    const auto skip = [&] { while (at < text.size() && space(text[at])) ++at; };
    const auto word = [&] {
        const size_t start = at;
        while (at < text.size() && ident(text[at])) ++at;
        return std::string(text.substr(start, at - start));
    };
    DirectLoveCall call;
    bool needs_object_literal = false;  // a bare method name is accepted only with an object-literal argument
    if (love_syntax) {
        const std::string group = word();
        if (text.compare(at, 2, "~>") == 0) {
            at += 2;
            call.method = find_method(group + "." + word());
            if (!call.method) return std::nullopt;  // the full translation reports the unknown name
        } else if (group != "info") {
            return std::nullopt;
        }
    } else {
        // A dotted facade name: info, help, investigate, fs.search, lsp.find_symbol, edit.replace_in_symbol.
        std::string name = word();
        while (at + 1 < text.size() && text[at] == '.' && ident(text[at + 1])) {
            ++at;
            name += "." + word();
        }
        if (name.empty()) return std::nullopt;
        if (facade_syntax && (name == "info" || name == "help")) {
            // native help below
        } else {
            call.method = find_method(name);
            if (!call.method) return std::nullopt;
            needs_object_literal = !facade_syntax;
        }
    }
    // C++ string literal with the simple escapes; anything unusual compiles through the worker instead. A string in
    // single quotes is read as a string too: in C++ it is a character or a multi-character int, never meant here.
    const auto string_literal = [&]() -> std::optional<std::string> {
        if (at >= text.size() || (text[at] != '"' && text[at] != '\'')) return std::nullopt;
        ObjectLiteralReader reader{text, at};
        auto value = reader.quoted();
        if (value) at = reader.at;
        return value;
    };
    const auto scalar = [&]() -> std::optional<J> {
        skip();
        if (auto value = string_literal()) return J(std::move(*value));
        if (text.compare(at, 4, "true") == 0 && !(at + 4 < text.size() && ident(text[at + 4]))) { at += 4; return J(true); }
        if (text.compare(at, 5, "false") == 0 && !(at + 5 < text.size() && ident(text[at + 5]))) { at += 5; return J(false); }
        const size_t start = at;
        if (at < text.size() && text[at] == '-') ++at;
        while (at < text.size() && std::isdigit(static_cast<unsigned char>(text[at]))) ++at;
        if (at == start || (at == start + 1 && text[start] == '-') || at - start > 18) { at = start; return std::nullopt; }
        if (at < text.size() && (ident(text[at]) || text[at] == '.')) { at = start; return std::nullopt; }
        // C++ reads a leading zero as octal (010 is 8, 08 is an error): leave those to the compiler, never base 10.
        const size_t digits = start + (text[start] == '-' ? 1 : 0);
        if (text[digits] == '0' && at - digits > 1) { at = start; return std::nullopt; }
        return J(static_cast<int64_t>(std::stoll(std::string(text.substr(start, at - start)))));
    };
    skip();
    if (at >= text.size() || text[at] != '(') return std::nullopt;
    ++at;
    bool object_literal = false;
    for (bool first = true;; first = false) {
        skip();
        if (at < text.size() && text[at] == ')') { ++at; break; }
        if (!first) {
            if (at >= text.size() || text[at] != ',') return std::nullopt;
            ++at;
            skip();
        }
        if (ObjectLiteralReader{text, at}.object_starts()) {
            // Named arguments {key: value, ...}, JSON or JavaScript style: only as the last argument, literal values.
            ObjectLiteralReader reader{text, at};
            auto object = reader.object();
            if (!object) return std::nullopt;
            at = reader.at;
            for (auto& [key, value] : *object)
                if (!call.keywords.emplace(key, std::move(value)).second) return std::nullopt;
            object_literal = true;
            skip();
            if (at >= text.size() || text[at] != ')') return std::nullopt;
            ++at;
            break;
        }
        if (text.compare(at, 2, "{{") == 0) {
            // Named arguments {{"key", value}, ...}: only as the last argument, with literal values.
            ++at;
            for (;;) {
                skip();
                if (at < text.size() && text[at] == '}') { ++at; break; }
                if (!call.keywords.empty()) {
                    if (at >= text.size() || text[at] != ',') return std::nullopt;
                    ++at;
                    skip();
                }
                if (at >= text.size() || text[at] != '{') return std::nullopt;
                ++at;
                skip();
                const auto key = string_literal();
                skip();
                if (!key || at >= text.size() || text[at] != ',') return std::nullopt;
                ++at;
                auto value = scalar();
                skip();
                if (!value || at >= text.size() || text[at] != '}') return std::nullopt;
                ++at;
                if (!call.keywords.emplace(*key, std::move(*value)).second) return std::nullopt;
            }
            skip();
            if (at >= text.size() || text[at] != ')') return std::nullopt;
            ++at;
            break;
        }
        auto value = scalar();
        if (!value) return std::nullopt;
        call.positional.push_back(std::move(*value));
    }
    skip();
    if (at < text.size() && text[at] == ';') { call.returns = false; ++at; skip(); }
    if (at != text.size()) return std::nullopt;
    if (needs_object_literal && !object_literal) return std::nullopt;  // a bare name with C++ arguments compiles as written
    if (!call.method) {
        if (!call.keywords.empty() || call.positional.size() > 1) return std::nullopt;
        if (!call.positional.empty() && !std::holds_alternative<std::string>(call.positional.front().value))
            return std::nullopt;
        const std::string topic = call.positional.empty() ? "" : call.positional.front().string();
        if (!discovery_topic(topic) && (topic.size() > 64 || !std::all_of(topic.begin(), topic.end(), [&](unsigned char c) {
                return ident(c) || c == '.';
            })))
            return std::nullopt;  // s.info prints free-form text, even in a statement.
        call.help_topic = topic;
    }
    return call;
}

namespace {
J run_named_batch(const J& batch, Dispatcher& dispatcher, const Control& control,
                  std::string& warnings, size_t remaining) {
    const auto& calls = batch.array();
    // CONTRACT: a batch takes 1-32 calls when none writes and 1-8 when one does (a batch with writes stops at its first
    //   failure, so it stays short). Why: Harbor multi-step-1 (repl, tasks 002 and 004): the agent sent 12 and 13
    //   fs.read_file calls in one batch, the old limit of 8 refused it, and the agent paid two more requests to send
    //   the reads in halves. The reply budget still bounds what a batch returns.
    constexpr size_t max_read_calls = 32, max_write_calls = 8;
    if (calls.empty() || calls.size() > max_read_calls)
        throw UsageError("repl calls takes 1-" + std::to_string(max_read_calls) + " items (1-" +
                         std::to_string(max_write_calls) + " when a call writes); this batch has " +
                         std::to_string(calls.size()) + ". Send the rest in a second batch.");
    std::vector<const Method*> methods;
    methods.reserve(calls.size());
    for (const J& call : calls) {
        for (const auto& [key, value] : call.object()) {
            (void)value;
            if (key != "method" && key != "arguments") fail("unknown repl call field: " + key);
        }
        const std::string name = string_arg(call, "method");
        const Method* method = find_method(name);
        methods.push_back(method);
    }
    if (calls.size() > max_write_calls &&
        std::any_of(methods.begin(), methods.end(), [](const Method* method) { return method && method->writes; }))
        throw UsageError("a repl batch with a write takes 1-" + std::to_string(max_write_calls) + " calls; this batch has " +
                         std::to_string(calls.size()) + ". Send the writes in their own batch of at most " +
                         std::to_string(max_write_calls) + ".");
    const SearchContext& batch_context = dispatcher.context();
    J::Array results;
    results.reserve(calls.size());
    // An unknown method must not pass as an independent read: the batch is then refused with one usage message
    // instead of reporting it as an item failure. A help call stays independent, as before (#103).
    // One failed call in a batch must still answer: a single-item batch that throws gives the agent a bare
    // "tool call failed" with nothing to fix (measured 2026-11-22: 6 of 7 REPL failures were a missing or extra
    // argument). Item failures are reported per item, with the method's help pointer.
    const bool independent_reads = !calls.empty() && [&] {
        for (size_t i = 0; i < methods.size(); ++i) {
            if (!methods[i]) {
                if (string_arg(calls[i], "method") != "help") return false;
                continue;
            }
            if (methods[i]->writes) return false;
        }
        return true;
    }();
    if (!independent_reads) {
        for (size_t i = 0; i < methods.size(); ++i) {
            const std::string name = string_arg(calls[i], "method");
            if (!methods[i] && name != "help")
                throw UsageError("REPL batch item " + std::to_string(i + 1) + ": " + unknown_repl_method(name));
            if (const J* options = calls[i].get("arguments")) (void)options->object();
        }
    }
    size_t index = 0;
    const auto batch_error = [&](const std::exception& error) {
        return "REPL batch item " + std::to_string(index + 1) + " (" + string_arg(calls[index], "method") + "): " + error.what() +
               (dispatcher.writes ? "\nEarlier completed writes remain applied; this batch was not rolled back." : "");
    };
    try {
        for (; index < calls.size(); ++index) {
            control.check();
            const Method* method = methods[index];
            const std::string method_name = string_arg(calls[index], "method");
            J row;
            try {
                const J* options = calls[index].get("arguments");
                J::Object keywords = options ? options->object() : J::Object{};
                J result;
                if (method) {
                    apply_direct_format(*method, {}, keywords);
                    result = dispatcher.invoke(*method, {}, keywords);
                } else {
                    if (method_name != "help") throw UsageError(unknown_repl_method(method_name));
                    result = repl_help_call(keywords, batch_context);
                }
                warnings += unshown_warnings(dispatcher.warnings, result);
                row = J::Object{{"method", method ? method->name : "help"}, {"result", std::move(result)}};
            } catch (const std::exception& error) {
                if (!independent_reads) throw;
                control.check();
                std::string reason = error.what();
                if (!batch_context.allowed_roots.empty() &&
                    (reason.ends_with(": not found") || reason.ends_with(": No such file or directory")))
                    reason += "\nFirst configured root: " + path_text(batch_context.allowed_roots.front());
                // Name where the fields are: a refusal the agent can act on beats the bare reason. Appended last so
                // the not-found suffix checks above still see the original text.
                if (method && reason.find("method=help") == std::string::npos) {
                    if (batch_context.code_mode)
                        reason += "\nUse s.info(\"" + method->name + "\") for fields.";
                    else
                        reason += "\nCall repl with {\"calls\":[{\"method\":\"help\",\"arguments\":{\"topic\":\"" +
                                  method->name + "\"}}]} for this method's fields.";
                }
                J::Object failure{{"method", method ? method->name : method_name}, {"error", std::move(reason)}};
                if (const auto* warming = dynamic_cast<const IndexWarmingFailure*>(&error)) {
                    failure["error_code"] = "index_warming";
                    failure["error_data"] = warming->details;
                } else if (const auto* lookup = dynamic_cast<const SymbolLookupFailure*>(&error)) {
                    failure["error_code"] = "symbol_lookup";
                    failure["error_data"] = lookup->details;
                }
                row = std::move(failure);
            }
            dispatcher.warnings.clear();
            remaining -= value_bytes(row, remaining);
            results.push_back(std::move(row));
        }
    } catch (const IndexWarmingFailure& error) {
        throw IndexWarmingFailure(batch_error(error), error.details);
    } catch (const SymbolLookupFailure& error) {
        throw SymbolLookupFailure(batch_error(error), error.details);
    } catch (const UsageError& error) {
        if (!dispatcher.writes) throw UsageError(batch_error(error));
        fail(batch_error(error));
    } catch (const std::exception& error) {
        fail(batch_error(error));
    }
    return J(std::move(results));
}
constexpr const char* repl_call_shape = "{\"calls\":[{\"method\":\"fs.search\",\"arguments\":{\"pattern\":\"Foo\","
                                        "\"intent\":\"where Foo is created\"}}]}";
} // namespace

std::optional<std::string> repl_batch_text(const J& rows) {
    const auto* items = std::get_if<J::Array>(&rows.value);
    if (!items || items->empty()) return std::nullopt;
    std::string text;
    for (size_t i = 0; i < items->size(); ++i) {
        const J& row = (*items)[i];
        if (!std::holds_alternative<J::Object>(row.value)) return std::nullopt;
        const J* method = row.get("method");
        const J* result = row.get("result");
        const J* error = row.get("error");
        if (!method || !std::holds_alternative<std::string>(method->value) || (!result && !error)) return std::nullopt;
        text += "[" + std::to_string(i + 1) + " " + method->string() + (result ? "" : ": error") + "]\n";
        const J& value = result ? *result : *error;
        // Text results go as written; a structured result (format=json, lists) keeps its compact JSON form.
        text += std::holds_alternative<std::string>(value.value) ? value.string() : pack_json_text(value, 256);
        if (!result) {
            if (const J* code = row.get("error_code"); code && std::holds_alternative<std::string>(code->value))
                text += "\nerror_code: " + code->string();
            if (const J* data = row.get("error_data")) text += "\nerror_data: " + data->dump();
        }
        if (!text.ends_with('\n')) text += '\n';
    }
    return text;
}

std::string rerank_repl_output(J& result, const std::string& query, bool named_batch,
                               const std::shared_ptr<std::atomic_bool>& cancelled) {
    const auto ignored = [](const std::string& reason) {
        return "[rerank_query ignored: " + reason + "; original output order kept]\n";
    };
    auto& reply = std::get<J::Object>(result.value);
    auto found = reply.find("structured_result");
    auto* rows = found == reply.end() ? nullptr : std::get_if<J::Array>(&found->second.value);
    if (!rows) return ignored("return an array of evidence records");
    if (rows->size() < 2) return {};
    if (rows->size() > 32) return ignored("select at most 32 evidence records");
    if (const J* writes = result.get("completed_writes"); writes && writes->integer() > 0)
        return ignored("the request completed writes");

    std::vector<std::string> encoded_rows;
    std::vector<RankCandidate> candidates;
    encoded_rows.reserve(rows->size());
    candidates.reserve(rows->size());
    try {
        for (const J& row : *rows) {
            const J* evidence = named_batch ? row.get("result") : &row;
            if (!evidence) return ignored("the batch contains an error");
            const auto* text = std::get_if<std::string>(&evidence->value);
            if (!text) {
                // Bound serialization for structured records. The reranker sees at most 2,000 bytes per record.
                value_bytes(*evidence, 16 * 1024);
                text = &encoded_rows.emplace_back(evidence->dump());
            }
            candidates.push_back({{}, 0, 0, *text, {}});
        }
    } catch (const std::exception& error) {
        return ignored(error.what());
    }
    Ranker ranker(query);
    auto ranked = ranker.rerank_output(candidates, cancelled);
    // A reranker failure is not softened: the caller sees the Loom reason and gets no reordered output.
    if (!ranked) throw std::runtime_error("reranker required: " + ranked.error().message);
    J::Array reordered;
    reordered.reserve(rows->size());
    for (const auto& entry : *ranked) reordered.push_back(std::move((*rows)[entry.index]));
    *rows = std::move(reordered);
    const Json report = ranker.report();
    const int64_t scored = report.get("rerank_scored") ? report.get("rerank_scored")->integer() : 0;
    const int64_t dropped = report.get("rerank_dropped") ? report.get("rerank_dropped")->integer() : 0;
    std::string note = "[Loom reranked " + std::to_string(scored) + " evidence records";
    if (dropped > 0) {
        const Json* min = report.get("rerank_min");
        const std::string threshold = min && std::holds_alternative<double>(min->value)
            ? std::to_string(std::get<double>(min->value)) : std::string("the threshold");
        note += ", dropped " + std::to_string(dropped) + " below score " + threshold;
    }
    note += "]\n";
    return note;
}

// A batch's first nonblank intent names the whole batch; mixed per-call intents no longer skip reranking.
std::string repl_batch_intent(const J& arguments) {
    const J* calls = arguments.get("calls");
    const auto* batch = calls ? std::get_if<J::Array>(&calls->value) : nullptr;
    if (!batch || batch->size() < 2) return {};
    std::string query;
    for (const auto& call : *batch) {
        const J* fields = call.get("arguments");
        for (const char* key : {"intent", "question"}) {
            const J* value = fields ? fields->get(key) : call.get(key);
            const auto* text = value ? std::get_if<std::string>(&value->value) : nullptr;
            if (!text || text->find_first_not_of(" \t\r\n") == std::string::npos) continue;
            if (text->size() > 4096) return {};
            if (query.empty()) query = *text;
        }
    }
    return query;
}

J normalize_repl_shape(const J& arguments, std::string& note) {
    if (!std::holds_alternative<J::Object>(arguments.value)) return arguments;
    J::Object args = arguments.object();
    std::vector<std::string> mapped;
    // A value names a call only when it is a method this server runs, so an alias such as op or operation that a
    // method uses as its own argument (search operation=text) is never mistaken for the method.
    const auto method_name = [](const J& value) {
        return std::holds_alternative<std::string>(value.value) && (value.string() == "help" || find_method(value.string()));
    };
    static constexpr const char* repl_keys[] = {"code", "calls", "session_id", "timeout_ms", "idle_reset_ms",
        "max_output_bytes", "preview_bytes", "truncate", "continue", "offload_output"};
    const auto repl_key = [](const std::string& key) {
        return std::any_of(std::begin(repl_keys), std::end(repl_keys), [&](const char* name) { return key == name; });
    };
    // Fields beside method belong to the method; they move into arguments unless arguments already names them.
    const auto fold_fields = [&](J::Object& call, const std::string& where) {
        J::Object options;
        if (const auto found = call.find("arguments"); found != call.end()) {
            if (!std::holds_alternative<J::Object>(found->second.value)) return;
            options = found->second.object();
        }
        std::vector<std::string> moved;
        for (auto it = call.begin(); it != call.end();) {
            if (it->first == "method" || it->first == "arguments" || options.contains(it->first)) {
                ++it;
                continue;
            }
            moved.push_back(it->first);
            options.emplace(it->first, std::move(it->second));
            it = call.erase(it);
        }
        if (moved.empty()) return;
        std::string names;
        for (const auto& name : moved) names += (names.empty() ? "" : ",") + name;
        mapped.push_back(where + " " + names + " into arguments");
        call["arguments"] = J(std::move(options));
    };
    if (!args.contains("calls"))
        for (const char* alias : {"commands", "operations", "batch", "requests"})
            if (const auto found = args.find(alias);
                found != args.end() && std::holds_alternative<J::Array>(found->second.value)) {
                J calls = std::move(found->second);
                args.erase(found);
                args.emplace("calls", std::move(calls));
                mapped.push_back(std::string(alias) + " as calls");
                break;
            }
    // One call written at the top level: {"method":"investigate","question":...}, {"help":"fs.search"}, or a question.
    if (!args.contains("calls") && !args.contains("code")) {
        J::Object call;
        if (const auto help = args.find("help"); help != args.end()) {
            J::Object options;
            if (std::holds_alternative<std::string>(help->second.value)) options.emplace("topic", help->second);
            args.erase(help);
            call = J::Object{{"method", "help"}, {"arguments", J(std::move(options))}};
            mapped.push_back("help as a help call");
        } else {
            for (const char* alias : {"method", "name", "tool", "op", "operation"})
                if (const auto found = args.find(alias); found != args.end() && method_name(found->second)) {
                    call.emplace("method", std::move(found->second));
                    args.erase(found);
                    mapped.push_back(std::string("top-level ") + alias + " as one call");
                    break;
                }
            if (call.empty() && args.contains("question")) {
                call.emplace("method", "investigate");
                mapped.push_back("top-level question as one investigate call");
            }
        }
        if (!call.empty()) {
            if (const auto found = args.find("arguments"); found != args.end()) {
                call.emplace("arguments", std::move(found->second));
                args.erase(found);
            }
            for (auto it = args.begin(); it != args.end();) {
                if (repl_key(it->first)) { ++it; continue; }
                call.emplace(it->first, std::move(it->second));
                it = args.erase(it);
            }
            fold_fields(call, "moved");
            args.emplace("calls", J::Array{J(std::move(call))});
        }
    }
    if (const auto found = args.find("calls"); found != args.end() && std::holds_alternative<J::Array>(found->second.value)) {
        auto& calls = std::get<J::Array>(found->second.value);
        for (size_t i = 0; i < calls.size(); ++i) {
            auto* call = std::get_if<J::Object>(&calls[i].value);
            if (!call) continue;
            const std::string where = "calls[" + std::to_string(i) + "]";
            if (!call->contains("method"))
                for (const char* alias : {"name", "tool", "op", "operation", "function", "action"})
                    if (const auto it = call->find(alias); it != call->end() && method_name(it->second)) {
                        J method = std::move(it->second);
                        call->erase(it);
                        call->emplace("method", std::move(method));
                        mapped.push_back(where + "." + alias + " as method");
                        break;
                    }
            if (!call->contains("arguments"))
                for (const char* alias : {"args", "params", "parameters", "input"})
                    if (const auto it = call->find(alias);
                        it != call->end() && std::holds_alternative<J::Object>(it->second.value)) {
                        J options = std::move(it->second);
                        call->erase(it);
                        call->emplace("arguments", std::move(options));
                        mapped.push_back(where + "." + alias + " as arguments");
                        break;
                    }
            if (call->contains("method")) fold_fields(*call, "moved " + where);
        }
    }
    if (mapped.empty()) return arguments;
    std::string joined;
    for (const auto& item : mapped) joined += (joined.empty() ? "" : "; ") + item;
    note = "[repl call shape: read " + joined + ". Listed shape: " + repl_call_shape + "]\n";
    return J(std::move(args));
}

J run_repl(const J& arguments, const SearchContext& context, const std::shared_ptr<std::atomic_bool>& cancelled) {
    for (const auto& [key, value] : arguments.object()) {
        (void)value;
        // The agent fixes this with its next call, so it is a usage refusal naming the shape, not a failure banner.
        if (key != "code" && key != "calls" && key != "session_id" && key != "timeout_ms" && key != "idle_reset_ms")
            throw UsageError("unknown repl argument: " + key + ". Send calls, code, or both, for example " +
                             repl_call_shape);
    }
    if (context.read_only)
        fail("native C++ execution is disabled by --read-only; use the plain read/search fallback tools");
    const J* input = arguments.get("code");
    const J* batch = arguments.get("calls");
    if (!input && (context.code_mode || !batch))
        throw UsageError(context.code_mode ? "Code Mode requires code"
                                           : std::string("repl requires calls, code, or both, for example ") + repl_call_shape);
    if (input && (context.code_mode || batch) && input->string().find_first_not_of(" \t\r\n") == std::string::npos)
        throw UsageError("repl requires a nonblank C++ code cell");
    if (input && input->string().size() > max_code) fail("REPL code exceeds 256 KiB");
    // Hard stop: in the GPU build no tool runs while Loom is down; the failure names the reason.
    require_loom(request_deadline(Clock::time_point::max()), cancelled);
    // Both modes compile C++; object-literal facade arguments ({key: value}) are rewritten to the facade's pair lists.
    size_t literal_rewrites = 0;
    const std::string code = !input ? std::string{}
        : translate_object_literals(context.code_mode ? input->string() : translate_love_calls(input->string()),
                                    &literal_rewrites);
    const int64_t timeout = arguments.get("timeout_ms") ? arguments.get("timeout_ms")->integer() : 180000;
    if (timeout < 1 || timeout > 300000) fail("timeout_ms must be 1-300000");
    const int64_t idle_reset = arguments.get("idle_reset_ms") ? arguments.get("idle_reset_ms")->integer() : -1;
    if (arguments.get("idle_reset_ms") && (idle_reset < 0 || idle_reset > 86400000)) fail("idle_reset_ms must be 0-86400000");
    const Control control{request_deadline(Clock::now() + std::chrono::milliseconds(timeout)), cancelled};
    const RequestDeadline request(control.deadline);
    control.check();
    const std::string id = string_arg(arguments, "session_id", "default");
    if (id.empty() || id.size() > 64 || !std::all_of(id.begin(), id.end(), [](unsigned char c) {
            return (c >= 'a' && c <= 'z') || (c >= 'A' && c <= 'Z') || (c >= '0' && c <= '9') || c == '_' || c == '-';
        })) fail("session_id must contain 1-64 ASCII letters/digits/_/-");
    // A one-call cell runs without the compiler in Code Mode too: it is the same facade call and the same result, and a
    // compiled first cell costs a worker start (4.5 s in the replay audit) for nothing.
    const auto direct = input && !batch ? direct_love_call(input->string()) : std::nullopt;
    const auto help_reply = [&](const DirectLoveCall& call) {
        std::string output;
        try { output = help(*call.help_topic, context); }
        catch (const std::runtime_error& error) {
            output = std::string(error.what()) +
                "\nTopics: quick, manual, discover:<task>, lsp, edit, fs, Value, or a method such as fs.read_file.";
        }
        return J::Object{{"text", std::move(output)}, {"completed_writes", 0}};
    };
    // Literal help consults only the tool registry. An explicit idle setting still needs the session lock.
    if (direct && direct->help_topic && idle_reset < 0) return help_reply(*direct);
    if (!context.repl_state) fail("REPL session storage is unavailable");
    const size_t max_sessions = repl_session_limit();
    std::shared_ptr<Session> session;
    // A full table closes its least recently used idle session for a new id. Sessions were never removed, so the
    // ninth session_id of a process was refused until shgrep restarted (2026-11-24 report). The closed session is
    // destroyed after the table lock is released: its worker shutdown and idle reaper join can take a moment.
    std::shared_ptr<Session> closed_session;
    std::string session_note;
    {
        sync::LockGuard lock(context.repl_state->mutex);
        auto& sessions = context.repl_state->sessions;
        auto found = sessions.find(id);
        if (found == sessions.end()) {
            if (sessions.size() >= max_sessions) {
                auto oldest = sessions.end();
                Clock::time_point oldest_idle{};
                for (auto it = sessions.begin(); it != sessions.end(); ++it) {
                    // A session whose lock is held is running a request (or its idle reset); it stays.
                    if (it->second->pending.load(std::memory_order_relaxed) > 0) continue;
                    std::unique_lock busy(it->second->mutex, std::try_to_lock);
                    if (!busy) continue;
                    if (oldest == sessions.end() || it->second->idle_since < oldest_idle) {
                        oldest = it;
                        oldest_idle = it->second->idle_since;
                    }
                }
                if (oldest == sessions.end())
                    throw UsageError("all " + std::to_string(max_sessions) + " REPL sessions are running a request; "
                                     "retry after one finishes, or reuse a running session_id");
                auto& closed = context.repl_state->closed;
                if (closed.size() >= 256) closed.clear();  // bounded: only a note depends on it
                closed.insert(oldest->first);
                session_note = "[REPL session " + oldest->first + " was closed to admit " + id + " (limit " +
                               std::to_string(max_sessions) + " sessions); its saved declarations were cleared]\n";
                closed_session = std::move(oldest->second);
                sessions.erase(oldest);
            }
            if (context.repl_state->closed.erase(id))
                session_note += "[REPL session " + id + " was closed earlier to admit another session; saved "
                                "declarations were cleared]\n";
            found = sessions.emplace(id, std::make_shared<Session>()).first;
            found->second->read_snapshots->owner = id;
        }
        session = found->second;
        session->pending.fetch_add(1, std::memory_order_relaxed);
    }
    closed_session.reset();
    struct PendingRequest {
        Session& session;
        ~PendingRequest() { session.pending.fetch_sub(1, std::memory_order_relaxed); }
    } pending_request{*session};
    std::unique_lock lock(session->mutex, std::defer_lock);
    while (!lock.try_lock_for(std::chrono::milliseconds(10))) control.check();
    control.check();
    struct IdleClock {
        Session& session;
        ~IdleClock() { session.idle_since = Clock::now(); }
    } idle_clock{*session};
    if (idle_reset >= 0) session->configure_idle_reset(idle_reset);
    SearchContext session_context = context;
    if (id != "default") session_context.read_snapshots = session->read_snapshots;
    Dispatcher dispatcher(session_context, control);
    std::string batch_warnings;
    J batch_results;
    if (batch) {
        // Leave room for the worker reply envelope when a cell reads the batch.
        const size_t limit = input ? repl_ipc::max_frame - 64 : max_value_bytes;
        batch_results = run_named_batch(*batch, dispatcher, control, batch_warnings, limit);
        if (!input)
            return J::Object{{"structured_result", std::move(batch_results)}, {"text", session_note + batch_warnings},
                {"completed_writes", static_cast<uint64_t>(dispatcher.writes)},
                {"response_max_output_bytes", static_cast<uint64_t>(dispatcher.response_budget.value_or(0))}};
    }
    const bool batch_wrote = batch && dispatcher.writes != 0;
    if (direct) {
        if (direct->help_topic) return help_reply(*direct);
        // One shgrep call with literal arguments: no worker start, no compile. It is the same call as the direct
        // tool, so it gets the direct tool's readable defaults and text output; format=json keeps structured values.
        SearchContext direct_context = context;
        if (id != "default") direct_context.read_snapshots = session->read_snapshots;
        Dispatcher direct_dispatcher(direct_context, control);
        J::Object keywords = direct->keywords;
        apply_direct_format(*direct->method, direct->positional, keywords);
        J value;
        try {
            value = direct_dispatcher.invoke(*direct->method, direct->positional, keywords);
        } catch (const SymbolLookupFailure& error) {
            const J* reason = error.details.get("reason");
            const J* candidates = error.details.get("candidates");
            if (!direct->method->writes || !reason || reason->string() != "no_match" || !candidates ||
                candidates->array().empty()) throw;
            J::Object resolution = error.details.object();
            resolution["status"] = "selection_required";
            resolution["message"] = std::string(error.what());
            resolution["write_applied"] = false;
            return J::Object{{"structured_result", J(std::move(resolution))},
                             {"text", "No edit was applied. Select the intended symbol and retry.\n"},
                             {"completed_writes", static_cast<uint64_t>(0)}};
        }
        const std::string warnings = unshown_warnings(direct_dispatcher.warnings, value);
        const auto format = keywords.find("format");
        const bool json_requested = format != keywords.end() && std::holds_alternative<std::string>(format->second.value) &&
                                    format->second.string() == "json";
        J::Object reply{{"text", session_note + warnings},
                        {"completed_writes", static_cast<uint64_t>(direct_dispatcher.writes)},
                        {"response_max_output_bytes", static_cast<uint64_t>(direct_dispatcher.response_budget.value_or(0))}};
        if (std::holds_alternative<std::string>(value.value) && !json_requested)
            reply["text"] = session_note + value.string() + warnings;
        else
            reply["structured_result"] = std::move(value);
        return reply;
    }
    const bool reset_while_idle = session->reset_while_idle;
    try {
        control.check();
        if (!session->worker) session->worker = std::make_unique<WorkerProcess>(context);
    } catch (const std::exception& error) {
        if (!dispatcher.writes) throw;
        fail(std::string(error.what()) + "\nEarlier completed writes remain applied.");
    }
    session->reset_while_idle = false;
    WorkerProcess& worker = *session->worker;
    bool clear_session = false;
    bool cell_sent = false;
    size_t facade_calls = 0;
    J::Array facade_results;
    size_t facade_result_bytes = 0;
    bool facade_results_overflow = false;
    std::string last_facade_method;
    std::string_view facade_status;
    J result;
    try {
        std::atomic_bool terminated = false;
        auto watchdog = watch_worker(worker, control, terminated);
        if (!worker.ready) {
            const J ready = worker.read();
            if (!ready.get("kind") || ready.get("kind")->string() != "ready" || !ready.get("ok")->boolean())
                fail(ready.get("error") ? ready.get("error")->string() : "invalid C++ worker startup response");
            if (context.code_work_only &&
                (!ready.get("execution_restricted") || !ready.get("execution_restricted")->boolean()))
                fail("C++ worker did not enable --code-work-only execution restrictions");
            worker.ready = true;
        }
        worker.write(J::Object{{"code", code}});
        cell_sent = true;
        for (;;) {
            control.check();
            J message = worker.read();
            const std::string kind = string_arg(message, "kind");
            if (kind == "result") { result = std::move(message); break; }
            if (kind == "fatal") fail(string_arg(message, "error", "C++ worker failed"));
            if (kind != "call") fail("invalid C++ worker protocol message");
            ++facade_calls;
            last_facade_method.clear();
            facade_status = "reply not sent";
            J::Object reply{{"kind", "reply"}, {"ok", true}};
            try {
                last_facade_method = string_arg(message, "method");
                const auto& options = message.get("arguments")->object();
                const auto& name = last_facade_method;
                if (name == "s.info") {
                    reply["value"] = repl_help_call(options, context);
                } else if (name == "s.batch") {
                    if (!options.empty()) fail("s.batch takes no arguments");
                    if (!batch) fail("s.batch requires calls on the same repl request");
                    reply["value"] = batch_results;
                } else if (name == "s.clear") {
                    if (!options.empty()) fail("s.clear takes no arguments");
                    clear_session = true;
                    reply["value"] = "C++ session will be cleared after this cell completes.";
                } else {
                    const Method* method = find_method(name);
                    if (!method) fail("unknown C++ facade method: " + name);
                    reply["value"] = dispatcher.invoke(*method, {}, options);
                }
            } catch (const IndexWarmingFailure& error) {
                reply["ok"] = false;
                reply["error"] = error.what();
                reply["error_code"] = "index_warming";
                reply["error_data"] = error.details;
            } catch (const SymbolLookupFailure& error) {
                reply["ok"] = false;
                reply["error"] = error.what();
                reply["error_code"] = "symbol_lookup";
                reply["error_data"] = error.details;
            } catch (const std::exception& error) {
                reply["ok"] = false;
                reply["error"] = error.what();
            }
            worker.write(reply);
            facade_status = reply.at("ok").boolean() ? "success reply sent" : "error reply sent";
            if (!batch && !context.repl_only && reply.at("ok").boolean() && reply.contains("value") && !facade_results_overflow) {
                try {
                    if (facade_results.size() >= 1000000) fail("too many facade results");
                    J row = J::Object{{"method", last_facade_method}, {"result", std::move(reply.at("value"))}};
                    facade_result_bytes += value_bytes(row, max_value_bytes - facade_result_bytes);
                    facade_results.push_back(std::move(row));
                } catch (const std::runtime_error&) {
                    facade_results.clear();
                    facade_results_overflow = true;
                }
            }
        }
        control.check();
        watchdog.request_stop();
        watchdog.join();
        if (terminated.load()) fail("C++ worker was terminated at its request deadline");
    } catch (const std::exception& error) {
        // Keep the failed worker alive for its phase, but detach it even if diagnostic formatting throws.
        auto failed_worker = std::move(session->worker);
        std::string reason = error.what();
        if (cancelled && cancelled->load()) reason = "REPL request cancelled\nWorker phase: " + failed_worker->phase();
        else if (Clock::now() >= control.deadline) reason = "REPL request timed out\nWorker phase: " + failed_worker->phase();
        if (cell_sent) {
            if (facade_calls)
                reason += "\nLast C++ facade call (" + std::to_string(facade_calls) + "): " +
                          last_facade_method.substr(0, 128) + " (" + std::string(facade_status) + ")";
            else
                reason += "\nNo C++ facade calls reached the server in this cell.";
        }
        fail(reason + "\nC++ worker session was reset; saved declarations are lost." +
             (dispatcher.writes ? "\nEarlier completed writes remain applied; this cell was not rolled back." : ""));
    }
    std::string output = string_arg(result, "text");
    const bool cell_has_output = !output.empty();
    if (reset_while_idle)
        output = "[REPL worker reset after idle timeout; saved declarations were cleared]\n" + output;
    if (literal_rewrites)
        output = "[C++ cell: {key: value} arguments were read as the facade's {{\"key\", value}} pairs]\n" + output;
    output = session_note + output;
    if (!batch_warnings.empty() && output.find(batch_warnings) == std::string::npos) {
        if (!output.empty() && !output.ends_with('\n')) output += '\n';
        output += batch_warnings;
    }
    for (const auto& warning : dispatcher.warnings)
        if (output.find(warning) == std::string::npos) output += "\n" + warning;
    const J* reset = result.get("reset_required");
    const bool compiler_reset = reset && reset->boolean();
    if (clear_session || compiler_reset) session->worker.reset();
    if (!result.get("ok")->boolean()) {
        const std::string error = string_arg(result, "error", "C++ cell failed");
        std::string suffix;
        if (compiler_reset)
            suffix += "\nWarning: C++ worker session was reset after compiler failure; saved declarations are lost.";
        if (dispatcher.writes)
            suffix += "\nEarlier completed writes remain applied; this request was not rolled back.";
        if (batch_wrote)
            suffix += "\nCheck the applied changes before retrying the named batch.";
        else if (compiler_reset)
            suffix += "\nRetry corrected code with the same session_id and required headers and declarations.";
        const std::string message = error + (output.empty() ? "" : "\n" + output) + suffix;
        if (compiler_reset) throw ReplCompilerFailure(message);
        // A cell the agent fixes with its next call (an include this build cannot provide) is a usage refusal.
        if (const J* usage = result.get("usage"); usage && usage->boolean()) throw UsageError(message);
        const J* error_code = result.get("error_code");
        if (error_code && std::holds_alternative<std::string>(error_code->value) && error_code->string() == "index_warming") {
            const J* details = result.get("error_data");
            throw IndexWarmingFailure(std::move(message), details ? *details : J(J::Object{}));
        }
        if (error_code && std::holds_alternative<std::string>(error_code->value) && error_code->string() == "symbol_lookup") {
            const J* details = result.get("error_data");
            throw SymbolLookupFailure(std::move(message), details ? *details : J(J::Object{}));
        }
        fail(std::move(message));
    }
    if (const J* value = result.get("value"))
        return J::Object{{"structured_result", *value}, {"text", std::move(output)},
                         {"completed_writes", static_cast<uint64_t>(dispatcher.writes)},
                {"response_max_output_bytes", static_cast<uint64_t>(dispatcher.response_budget.value_or(0))}};
    if (!cell_has_output && !facade_results.empty() && !facade_results_overflow) {
        J returned = facade_results.size() == 1 ? std::move(std::get<J::Object>(facade_results.front().value).at("result"))
                                                : J(std::move(facade_results));
        return J::Object{{"structured_result", std::move(returned)}, {"text", std::move(output)},
                         {"completed_writes", static_cast<uint64_t>(dispatcher.writes)},
                         {"response_max_output_bytes", static_cast<uint64_t>(dispatcher.response_budget.value_or(0))}};
    }
    if (!cell_has_output && facade_results_overflow)
        output += "Facade results exceed the REPL value limit; narrow the calls.";
    return J::Object{{"text", std::move(output)}, {"completed_writes", static_cast<uint64_t>(dispatcher.writes)},
                {"response_max_output_bytes", static_cast<uint64_t>(dispatcher.response_budget.value_or(0))}};
}
} // namespace shgrep
