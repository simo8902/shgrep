#pragma once
#include "json.hpp"
#include <atomic>
#include <memory>
#include <optional>
#include <stdexcept>
#include <string>
#include <utility>

namespace shgrep {
struct SearchContext;
struct ReplState;
struct ReplCompilerFailure : std::runtime_error {
    using std::runtime_error::runtime_error;
};
// Internal modes of the same executable; worker sessions remain separate processes.
int run_repl_worker();
#if defined(_WIN32)
int pack_runtime_data(int argc, wchar_t** argv);
#else
int pack_runtime_data(int argc, char** argv);
#endif
#if defined(__linux__)
int prepare_repl_pch();
#endif
std::shared_ptr<ReplState> make_repl_state();
Json run_repl(const Json& arguments, const SearchContext& context,
              const std::shared_ptr<std::atomic_bool>& cancelled);
// Rewrites the repl call shapes agents send instead of {"calls":[{"method":...,"arguments":{...}}]}: calls[].name,
// tool, op, operation, function or action naming a known method; args/params/parameters/input for arguments; method
// fields beside method; commands/operations/batch/requests for calls; and one call at the top level (method or an
// alias, help, or a bare question for investigate). Runs before the contract check, which refuses those shapes. A
// rewrite sets note to one line naming it; otherwise the arguments return unchanged and note is untouched.
Json normalize_repl_shape(const Json& arguments, std::string& note);
// A named batch's ordered method/result or method/error rows as text sections ("[1 fs.read_file]" then the result as
// written), for a batch-only repl reply. Text results are not JSON-escaped, which saves about a quarter of the reply's
// tokens; a structured result keeps its compact JSON. nullopt when rows are not such rows.
std::optional<std::string> repl_batch_text(const Json& rows);
// A batch can use its shared task as the output rerank query.
std::string repl_batch_intent(const Json& arguments);
// Reorders evidence after the REPL has built its result, before rendering or paging.
std::string rerank_repl_output(Json& result, const std::string& query, bool named_batch,
                               const std::shared_ptr<std::atomic_bool>& cancelled);
Json repl_tool_definition(const SearchContext& context);
Json lsp_tool_definition(bool compact = false);
Json run_lsp_tool(const Json& arguments, const SearchContext& context,
                  const std::shared_ptr<std::atomic_bool>& cancelled);
// Runtime tool guidance shared by MCP startup and on-demand help; no project state is stored.
std::string tool_manual(const SearchContext& context, bool brief);
Json fallback_tool_definitions(const SearchContext& context);
// The compact toolset's files tool: one listed tool whose op field selects list_dir, find_files, file_info,
// write_file, move_file, delete_file, create_directory or search_bytes. A read-only context lists the read ops only.
Json files_tool_definition(const SearchContext& context);
// Turns a files call into the flat tool it names: name becomes that tool and op leaves the arguments, so the
// availability check, timeouts, write accounting and validation downstream are the flat tool's own. Returns false
// for any other tool name. Throws a UsageError naming the ops when op is missing or unknown.
bool resolve_files_tool(std::string& name, Json& arguments);
// Validates a plain tool's arguments after mapping the field names agents carry over from other tools; a non-null
// note receives one line naming each mapping.
Json fallback_arguments(const std::string& name, const Json& arguments, const SearchContext& context,
                        std::string* note = nullptr);
}
