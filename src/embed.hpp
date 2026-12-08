#pragma once
#include <atomic>
#include <chrono>
#include <memory>
#include <stdexcept>
#include <string>
#include <string_view>
#include <vector>

namespace shgrep {
// The GPU build sends embedding requests to a native AMD GPU Loom deployment on loopback.
// A misconfigured service or invalid vector fails the meaning request.
struct EmbedFailure : std::runtime_error {
    using std::runtime_error::runtime_error;
};

// True in the GPU build (SHGREP_EMBED).
bool embed_built();

// True after a successful embedding and until an embedding failure is observed.
bool embedder_ready();
// Reports the last Loom result, or the inactive build state.
std::string embedder_state();

// Length of every vector; 0 until the model is ready.
size_t embed_dimensions();

// Persisted vectors require SHGREP_LOOM_MODEL_REVISION. The identity also includes model, width and prompts.
std::string embed_model_identity();

using EmbedClock = std::chrono::steady_clock;

// Hard stop: the GPU build requires Loom, with the configured model ready, before any tool runs.
// Returns the device name; throws EmbedFailure naming the reason. The portable build has no requirement.
std::string require_loom(EmbedClock::time_point deadline, const std::shared_ptr<std::atomic_bool>& cancelled);

// L2-normalised vector of a natural-language question, with the model's query prompt
// ("task: code retrieval | query: <question>"). Each request observes the caller's deadline and cancellation.
std::vector<float> embed_query(std::string_view question, EmbedClock::time_point deadline,
                               const std::shared_ptr<std::atomic_bool>& cancelled);

// One code chunk: title is shown to the model as the file name ("title: <title> | text: <text>").
struct EmbedDocument {
    std::string_view title, text;
};
// L2-normalised vectors, one per document, in input order. Requests are split into bounded batches.
std::vector<std::vector<float>> embed_documents(const std::vector<EmbedDocument>& documents,
                                                EmbedClock::time_point deadline,
                                                const std::shared_ptr<std::atomic_bool>& cancelled);
// Scores the query and evidence in the same Loom embedding pass.
std::vector<double> embed_rerank(std::string_view question, const std::vector<EmbedDocument>& documents,
                                EmbedClock::time_point deadline,
                                const std::shared_ptr<std::atomic_bool>& cancelled);
}
