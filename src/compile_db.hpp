#pragma once
#include "json.hpp"
#include "search.hpp"

#include <atomic>
#include <chrono>
#include <filesystem>
#include <memory>
#include <optional>
#include <string>

namespace shgrep {
// How the bundled clangd learns each workspace's compile flags, with nothing for the user to add.
struct CompileSetup {
    std::string fingerprint;  // changes exactly when clangd must restart with new flags
    Json initialization;      // clangd initializationOptions
    Json status;              // reported by file_info operation=lsp
};
// CONTRACT: one compilation database per root, never a union. Of the workspace's databases, the one covering the most
//   files inside the configured roots wins (the newest when two cover the same); commands for files outside the roots
//   are dropped, because an index of code the request cannot read is only cost. Without a usable database: a background
//   CMake configure (cmake_enabled and native tools found), a database generated from .vcxproj files, then fallback
//   flags that put every header folder on the include path.
//   The chosen commands are written to <root>/.shgrep/lsp-state/cpp/compile_commands.json whatever produced them, so
//   clangd's project shards stay in one place; the fingerprint is a digest of those commands, never a write time, so a
//   rebuild that computes the same flags does not restart the index. read_only workspaces use the database as it stands
//   and report the commands that would have been dropped.
// PERF: rescans at most every 10 seconds per root; a finished background configure is picked up by a later call.
// CONTRACT: bounded by the calling request: its deadline (request_deadline) and `cancelled` end the wait for another
//   request's scan of the same root and the scans themselves, with an error.
CompileSetup cpp_compile_setup(const std::filesystem::path& root, const SearchContext& context, bool cmake_enabled,
                               const std::shared_ptr<std::atomic_bool>& cancelled);
// The last setup cpp_compile_setup produced for root, without scanning, writing or configuring anything; nullopt
// when none was prepared yet. A scan in progress is bounded by the request deadline and cancellation.
std::optional<CompileSetup> cpp_compile_setup_cached(const std::filesystem::path& root,
                                                     const std::shared_ptr<std::atomic_bool>& cancelled);
}
