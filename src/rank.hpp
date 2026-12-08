#pragma once
#include "json.hpp"
#include <cstdint>
#include <atomic>
#include <chrono>
#include <expected>
#include <functional>
#include <memory>
#include <string>
#include <string_view>
#include <vector>

namespace shgrep {
// One finding as the ranker sees it: source text without grep path/line prefixes.
struct RankCandidate {
    std::string_view path;
    uint64_t first_line = 0, last_line = 0;  // 0 when line numbers are unknown
    std::string_view code;
    std::string_view name;  // symbol name path; scored above the body when known
};

struct Ranked {
    size_t index = 0;           // into the candidates passed to rank()
    size_t keyword_rank = 0;    // 0-based BM25 position before any per-file cap
    double score = 0;           // BM25 of the intent over path + code
    bool reranked = false;      // a reranker scored this candidate
    double rerank_score = 0;    // the reranker's relevance score when reranked
};

// A reranker request failure: the reason and whether the server was unreachable.
struct LoopbackFailure {
    std::string message;
    bool unreachable = false;
};

// HTTP on 127.0.0.1 with no proxy, redirects, cookies or credentials.
// A null body selects GET. Otherwise POST sends the supplied JSON.
std::expected<std::string, LoopbackFailure> request_loopback_json(
    uint32_t port, const wchar_t* path, const std::string* body,
    std::chrono::steady_clock::time_point deadline,
    const std::shared_ptr<std::atomic_bool>& cancelled, int& status);

using RerankFailure = LoopbackFailure;

// Most matches a ranked search collects before ranking (SHGREP_RANK_SCAN_LIMIT, default 50000, 0 = no limit), so one
// loose pattern in a very large tree cannot make ranking hold millions of hits. UINT32_MAX when unlimited.
uint32_t rank_scan_limit();
// Related identifier spellings for a plain compound name or regex alternatives of that same name. A single word of at
// least 4 letters returns itself (in lower case), for a case-insensitive search inside longer names.
std::string related_identifier_pattern(std::string_view pattern, bool literal);

// Request-local ranking of findings against the task's intent. No state survives the request.
// CONTRACT: field-weighted BM25 (k1 1.2, b 0.75) over the symbol name (weight 2) and path + code, identifiers
//   split at _ and camelCase, instruction words ignored;
//   ties keep scan order. At most SHGREP_RANK_PER_FILE (default 3, 0 = no cap) candidates per file and at most
//   SHGREP_RANK_RETURN (default 10, 0 = all) in total are returned, best first.
// CONTRACT: the reranker is required. The GPU build scores the best SHGREP_RERANK_POOL (default 24, 0 = all)
//   keyword candidates in one Loom embedding pass and returns them in its order; the portable build can use a
//   service on 127.0.0.1:SHGREP_RERANK_PORT (POST /v1/rerank). A failure to reach or parse the reranker, or a
//   budget overrun (SHGREP_RERANK_BUDGET_MS, default 3000), fails rank(): there is no keyword-only fallback.
//   rank() also fails for any tool call that starts while Loom is not working (embed.hpp require_loom).
//   Every reranked candidate below SHGREP_RERANK_MIN (default 0, cosine range -1..1) is dropped in the GPU build.
//   report() carries rerank_hard, rerank_min and rerank_dropped. Searches can be cancelled during reranking;
//   HTTP attempts share the remaining request and reranking budgets.
class Ranker {
public:
    explicit Ranker(std::string intent);
    std::vector<Ranked> rank(const std::vector<RankCandidate>& candidates,
                             const std::shared_ptr<std::atomic_bool>& cancelled = {});
    Json report() const;
    // Overrides SHGREP_RANK_PER_FILE for this request; 1 makes every returned candidate a different file (files and
    // count output rank whole files by their best hunk).
    void set_per_file(uint32_t cap) { per_file_ = cap; }
    void limit_per_file(uint32_t cap) { if (!per_file_ || cap < per_file_) per_file_ = cap; }
    // Returns up to limit candidates when that is more than SHGREP_RANK_RETURN; 0 (all) stays all. A caller that asks
    // for more results than the default gets them in this call instead of another search (TurnCost, arXiv 2610.15093:
    // turns, not reply size, drive an agent's cost).
    void raise_return_limit(uint32_t limit) { if (return_limit_ && limit > return_limit_) return_limit_ = limit; }
    // Redundancy-aware selection (AdaGReS, arXiv 2512.25052): at most two candidates per folder, then the remaining
    // slots fill in rank order. Off by default, so plain searches keep their exact order.
    void set_folder_diversity(bool on) { folder_diversity_ = on; }
    // GPU build (#87): meaning scores per candidate (higher is closer, any scale). With one set, rank() orders by
    // weight x dense + (1 - weight) x BM25, each scaled to [0, 1] over the candidates. A throw from the scorer fails
    // the ranking: there is no BM25-only fallback.
    using DenseScorer = std::move_only_function<std::vector<double>(const std::vector<RankCandidate>&,
                                                          const std::shared_ptr<std::atomic_bool>&)>;
    void set_dense(DenseScorer scorer, double weight) { dense_ = std::move(scorer); dense_weight_ = weight; }
    // Portable build only: empty when the reranker is off or answers a two-document request; otherwise why it is
    // not working. The GPU build returns empty here because require_loom reports Loom before every tool call.
    std::string check_reranker(const std::shared_ptr<std::atomic_bool>& cancelled = {});
    // Reorder already-built REPL evidence without filtering it through search's BM25 candidate pool. The hard
    // policy applies: low scores are dropped and a reranker failure is returned to the caller.
    std::expected<std::vector<Ranked>, RerankFailure> rerank_output(
        const std::vector<RankCandidate>& candidates, const std::shared_ptr<std::atomic_bool>& cancelled);
private:
    std::expected<void, RerankFailure> configured_rerank(
        const std::vector<RankCandidate>& candidates, std::vector<Ranked>& ranked,
        const std::shared_ptr<std::atomic_bool>& cancelled, const char* model = nullptr);
    std::expected<void, RerankFailure> rerank(const std::vector<RankCandidate>& candidates, std::vector<Ranked>& ranked,
                const std::shared_ptr<std::atomic_bool>& cancelled, const char* model = nullptr);
    void apply_rerank_filter(std::vector<Ranked>& ranked);
    std::string intent_;
    uint32_t return_limit_ = 10, per_file_ = 3;
    uint32_t rerank_port_ = 0, rerank_pool_ = 24, rerank_budget_ms_ = 3000;
    double rerank_min_ = 0.0;  // SHGREP_RERANK_MIN: reranked candidates below this score are dropped
    bool hard_ = false;        // GPU build: filter reranked candidates below rerank_min_ (no soft switch)
    bool rerank_port_set_ = false;  // SHGREP_RERANK_PORT is present in the environment (for the "off" note)
    bool folder_diversity_ = false;
    // No candidate scored above zero for the intent (and no meaning scorer): the order is scan order (#120).
    bool unscored_ = false;
    uint64_t candidates_ = 0, returned_ = 0, reranked_ = 0, rerank_dropped_ = 0, rerank_ms_ = 0;
    std::string mode_ = "keyword";
    DenseScorer dense_;
    double dense_weight_ = 0.9;
};

// BM25 (the Ranker's keyword stage, without the path prior) of the intent over each candidate's path + code.
std::vector<double> bm25_scores(const std::string& intent, const std::vector<RankCandidate>& candidates,
                                const std::shared_ptr<std::atomic_bool>& cancelled = {});
}
