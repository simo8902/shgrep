#pragma once
#include "embed.hpp"
#include "json.hpp"
#include "rank.hpp"
#include "search.hpp"
#include <atomic>
#include <memory>
#include <stdexcept>
#include <string>
#include <vector>

namespace shgrep {
// Meaning search over LSP symbols (issue #87, GPU build). The workspace (the first root) gets an in-memory index:
// one chunk per function, method, constructor, class, struct or enum from the language server's outline, with the
// comment block above it (classes, structs and enums cut at 60 lines; parts of at most 1200 characters), one
// EmbeddingGemma vector per chunk. A file is re-chunked and re-embedded only when its bytes change.
// CONTRACT: score = weight x dense + (1 - weight) x BM25, each min-max scaled per question over all chunks;
//   weight is SHGREP_MEANING_WEIGHT percent (default 90). Symbols and files rank by their best chunk.
// CONTRACT: meaning_search itself has no fallback. In the portable build, or when the model, its DLLs or the GPU
//   fail, it throws MeaningUnavailable starting with "MEANING SEARCH FAILURE" and naming the cause; while the index is
//   still building and has nothing for the question, it throws MeaningUnavailable with warming set. The search tool
//   (run_unlocked, operation=meaning) answers both with keyword results and index_status warming or unavailable, so
//   an agent never gets an empty "not ready" reply. Text search, file tools and LSP do not depend on meaning search.
struct MeaningUnavailable : std::runtime_error {
    MeaningUnavailable(const std::string& message, bool index_warming)
        : std::runtime_error(message), warming(index_warming) {}
    bool warming;  // the index is building; a later call can succeed
};

// Builds the index in the background once the model is ready, so the first question does not wait for it. Returns
// at once; a no-op in the portable build. Failures are logged and the next question reports them.
void start_meaning_index(const SearchContext& context);

// Cancels the background builder and waits for it to return, before server shutdown destroys the state it uses (LSP
// sessions, logs). Safe to call when it never started or already finished.
void stop_meaning_index();


// Nonblocking readiness probe for optional enrichment; it never starts or waits for index/model work.
bool meaning_index_ready(const SearchContext& context);

// Scratch state shared only by the two searches inside one investigate call.
struct MeaningQuery {
    std::vector<float> vector;
    std::string profile;
};

// search operation=meaning: the LSP symbols that best match `intent` (a question in words), best first.
// Arguments: intent (required), path (file or folder scope), max_results (default 10), timeout_ms.
Json meaning_search(const Json& arguments, const SearchContext& context,
                    const std::shared_ptr<std::atomic_bool>& cancelled, MeaningQuery* shared = nullptr,
                    std::vector<std::string>* paths = nullptr);

// Ranker::DenseScorer for ranked text search: per hunk, the closest indexed chunk of the same file that overlaps
// its lines (any chunk of the file when the hunk has no line numbers); -1 for hunks of files without chunks.
Ranker::DenseScorer meaning_hunk_scorer(const std::string& intent, const SearchContext& context,
                                        EmbedClock::time_point deadline, MeaningQuery* shared = nullptr);

// SHGREP_MEANING_WEIGHT / 100 (default 0.9).
double meaning_weight();

// The dense share for one query: identifiers, paths and quoted names are lexical evidence, so they keep BM25 in
// front (0.2); a task in words keeps the dense-leaning default. Fusion of two retrievers costs accuracy on the
// queries only one of them covers (The Fusion Tax, arXiv 2610.30612: 13-48% of queries, worst when the retrievers
// disagree), and the per-query optimum is an interval, not a point (arXiv 2610.24341), so the split is chosen by
// what the query is made of rather than learned. SHGREP_MEANING_WEIGHT still overrides both.
double meaning_weight_for(const std::string& query);
}
