#pragma once
#include <algorithm>
#include <cstdint>
#include <map>
#include <mutex>
#include <set>
#include <string>
#include <utility>
#include <vector>

namespace shgrep::observed {
// One episode is one shgrep server process, which is one benchmark case. Two rules come from the reading-control
// papers: evidence the episode has already shown is not shown again (The Missing Complement, arXiv 2609.20050), and
// cumulative raw exposure is bounded per episode, checked before delivery (SparseRead, arXiv 2608.22237).
struct FileRanges {
    std::string revision;
    std::vector<std::pair<int64_t, int64_t>> ranges;
};

struct Store {
    std::mutex mutex;
    // path -> line ranges already exposed, as (first, last) pairs.
    std::map<std::string, FileRanges> files;
    // path -> line ranges that a read_file tool reply delivered to the client (main.cpp note_delivered_lines). A subset
    //   of files: repl cells and investigate views record their reads in files although the model may never see them.
    std::map<std::string, FileRanges> delivered_reads;
    // Repeat reads answered with a note instead of their lines (files.cpp render_file); the same read again shows them.
    std::set<std::string> noted_repeats;
    uint64_t bytes = 0;
};

inline Store& store() {
    static Store value;
    return value;
}

// Adds [first, last] to the ranges of one file at `revision`; a new revision drops the old ranges. Caller holds the lock.
inline void add_range(FileRanges& file, const std::string& revision, int64_t first, int64_t last) {
    if (file.revision != revision) {
        file.revision = revision;
        file.ranges.clear();
    }
    auto start = std::lower_bound(file.ranges.begin(), file.ranges.end(), first - 1,
        [](const auto& range, int64_t min_end) { return range.second < min_end; });
    auto end = start;
    while (end != file.ranges.end() && end->first - 1 <= last) {
        first = std::min(first, end->first);
        last = std::max(last, end->second);
        ++end;
    }
    start = file.ranges.erase(start, end);
    file.ranges.emplace(start, first, last);
}

// The revision of `path` in `files` when one range covers all of [first, last], else empty. Caller holds the lock.
inline std::string covered_revision(const std::map<std::string, FileRanges>& files, const std::string& path,
                                    int64_t first, int64_t last) {
    const auto found = files.find(path);
    if (found == files.end()) return {};
    const auto& ranges = found->second.ranges;
    const auto range = std::lower_bound(ranges.begin(), ranges.end(), last,
        [](const auto& span, int64_t line) { return span.second < line; });
    return range != ranges.end() && range->first <= first ? found->second.revision : std::string{};
}

inline void note_range(const std::string& path, const std::string& revision, int64_t first, int64_t last) {
    if (path.empty() || revision.empty() || first < 1 || last < first) return;
    Store& state = store();
    std::lock_guard lock(state.mutex);
    add_range(state.files[path], revision, first, last);
}

// The delivered_reads key of a read_file view: plain and numbered lines are different views, so a read that adds
//   line numbers to lines delivered plain still returns them.
inline std::string read_view(const std::string& path, bool numbered) {
    return numbered ? path + "\n#numbered" : path;
}

// Lines a read_file reply delivered: seen for searches (note_range) and for later read_file calls of the same view
//   (read_seen_revision).
inline void note_read_delivery(const std::string& path, const std::string& view, const std::string& revision,
                               int64_t first, int64_t last) {
    if (path.empty() || revision.empty() || first < 1 || last < first) return;
    Store& state = store();
    std::lock_guard lock(state.mutex);
    add_range(state.files[path], revision, first, last);
    if (!view.empty()) add_range(state.delivered_reads[view], revision, first, last);
}

// Returns the revision to verify only when the complete interval was shown.
inline std::string seen_revision(const std::string& path, int64_t first, int64_t last) {
    if (path.empty() || first < 1 || last < first) return {};
    Store& state = store();
    std::lock_guard lock(state.mutex);
    return covered_revision(state.files, path, first, last);
}

// Returns the revision to verify only when read_file replies delivered the complete interval in this view (read_view).
inline std::string read_seen_revision(const std::string& view, int64_t first, int64_t last) {
    if (view.empty() || first < 1 || last < first) return {};
    Store& state = store();
    std::lock_guard lock(state.mutex);
    return covered_revision(state.delivered_reads, view, first, last);
}

// True the first time a repeat read `key` is seen (answer with a note); false when that read is sent again after its
//   note (show the lines), which also clears the key so a later repeat gets a note again.
inline bool note_repeat_once(const std::string& key) {
    Store& state = store();
    std::lock_guard lock(state.mutex);
    if (state.noted_repeats.erase(key)) return false;
    state.noted_repeats.insert(key);
    return true;
}

// Counts this observation against the episode budget and returns the running total.
inline uint64_t add_bytes(uint64_t count) {
    Store& state = store();
    std::lock_guard lock(state.mutex);
    state.bytes += count;
    return state.bytes;
}

inline uint64_t bytes() {
    Store& state = store();
    std::lock_guard lock(state.mutex);
    return state.bytes;
}
}
