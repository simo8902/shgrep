#pragma once

#include <chrono>
#include <cstdlib>
#include <string>
#include <string_view>

namespace shgrep {
void index_log(bool warning, const std::string& message);

// Optional server log timings. Request arguments and returned content stay out of these entries.
class LatencyTrace {
    using Clock = std::chrono::steady_clock;
    bool enabled_;
    std::string_view operation_;
    Clock::time_point last_{};
    std::string stages_;

public:
    explicit LatencyTrace(std::string_view operation) noexcept : operation_(operation) {
        const char* setting = std::getenv("SHGREP_LATENCY_TRACE");
        enabled_ = !operation.empty() && setting && std::string_view(setting) == "1";
        reset();
    }
    ~LatencyTrace() { finish("remaining"); }
    LatencyTrace(const LatencyTrace&) = delete;
    LatencyTrace& operator=(const LatencyTrace&) = delete;

    void reset() noexcept {
        if (!enabled_) return;
        stages_.clear();
        last_ = Clock::now();
    }
    void mark(std::string_view phase) noexcept {
        if (!enabled_ || stages_.size() >= 8192) return;
        const auto now = Clock::now();
        const auto elapsed = std::chrono::duration_cast<std::chrono::microseconds>(now - last_).count();
        last_ = now;
        try { stages_ += " | " + std::string(phase) + "=" + std::to_string(elapsed) + "us"; }
        catch (...) {} // Optional telemetry must not change the request outcome.
    }
    void finish(std::string_view phase) noexcept {
        if (stages_.empty()) return;
        mark(phase);
        try {
            index_log(false, "latency " + std::string(operation_) + stages_ +
                (stages_.size() >= 8192 ? " | additional phases omitted" : ""));
        }
        catch (...) {}
        reset();
    }
};
}
