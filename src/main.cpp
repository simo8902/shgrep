#include "json.hpp"
#include "banner.hpp"
#include "cli.hpp"
#include "search.hpp"
#include "rank.hpp"
#include "files.hpp"
#include "lsp.hpp"
#include "embed.hpp"
#include "meaning.hpp"
#include "observed.hpp"
#include "repl.hpp"
#include "repl_output.hpp"
#include "log_window.hpp"

#if defined(_WIN32)
#include <windows.h>
#include <fcntl.h>
#include <io.h>
#else
#include "native_unicode.hpp"
#include "winfs.hpp"
#include <cstdlib>
#include <unistd.h>
#endif

#include <algorithm>
#include <atomic>
#include <cctype>
#include <chrono>
#include <cstddef>
#include <condition_variable>
#include <deque>
#include <cstdio>
#include <filesystem>
#include <functional>
#include <future>
#include <list>
#include <map>
#include <memory>
#include <mutex>
#include <optional>
#include <thread>
#include <set>
#include <string>
#include <vector>
#include <version>

// CONTRACT: require C++26 compiler mode and the MSVC STL's C++26 mode when present.
// The flat_map revision is the Windows STL baseline probed on 2026-11-03, not a portable language-mode check.
static_assert(__cplusplus >= 202400L, "shgrep needs a C++26 compiler mode");
#if defined(_HAS_CXX26)
static_assert(_HAS_CXX26 == 1, "the MSVC STL is not in C++26 mode");
#endif
#if defined(_WIN32) && defined(__cpp_lib_flat_map)
static_assert(__cpp_lib_flat_map >= 202511, "std::flat_map from the C++26-mode STL is missing");
#endif

namespace {
using shgrep::Json;
std::mutex output_mutex;
constexpr size_t max_parallel_tool_calls = 16;
constexpr size_t max_queued_tool_calls = 64;

// Calls wait here as data, so a waiting call holds no thread. A call with an expire handler that passes its deadline or
// is cancelled while it waits is taken out by reap() and answered at once instead of when a worker frees up (#41).
// Whoever takes a call out of the queue, a worker or the reaper, is its only owner, so it is answered exactly once.
class TaskQueue {
public:
    using Clock = std::chrono::steady_clock;

    bool push(std::move_only_function<void()> task, size_t limit, Clock::time_point deadline = Clock::time_point::max(),
              std::shared_ptr<std::atomic_bool> cancelled = nullptr,
              std::move_only_function<void(bool)> expire = nullptr) {
        {
            std::lock_guard lock(mutex_);
            if (tasks_.size() >= limit) return false;
            tasks_.push_back({std::move(task), std::move(expire), deadline, std::move(cancelled)});
            ++changes_;
        }
        ready_.notify_one();
        reap_.notify_one();
        return true;
    }

    // A queued call's cancel flag was set: the reaper looks again.
    void wake() {
        {
            std::lock_guard lock(mutex_);
            ++changes_;
        }
        reap_.notify_one();
    }

    void run(std::stop_token stop) {
        for (;;) {
            std::move_only_function<void()> task;
            {
                std::unique_lock lock(mutex_);
                if (!ready_.wait(lock, stop, [&] { return !tasks_.empty(); })) return;
                task = std::move(tasks_.front().run);
                tasks_.pop_front();
            }
            try { task(); }
            catch (const std::exception& error) {
                std::fprintf(stderr, "MCP worker: %s\n", error.what());
            } catch (...) {
                std::fputs("MCP worker failed\n", stderr);
            }
        }
    }

    // Answers queued calls whose deadline passed or whose cancel flag is set, sleeping until the earliest deadline.
    void reap(std::stop_token stop) {
        std::unique_lock lock(mutex_);
        while (!stop.stop_requested()) {
            const auto now = Clock::now();
            auto next = Clock::time_point::max();
            std::vector<Task> expired;
            for (auto it = tasks_.begin(); it != tasks_.end();) {
                if (it->expire && ((it->cancelled && it->cancelled->load()) || now >= it->deadline)) {
                    expired.push_back(std::move(*it));
                    it = tasks_.erase(it);
                    continue;
                }
                if (it->expire) next = std::min(next, it->deadline);
                ++it;
            }
            if (!expired.empty()) {
                lock.unlock();
                for (auto& task : expired) {
                    try { task.expire(task.cancelled && task.cancelled->load()); }
                    catch (const std::exception& error) {
                        std::fprintf(stderr, "MCP queue: %s\n", error.what());
                    } catch (...) {
                        std::fputs("MCP queue expiry failed\n", stderr);
                    }
                }
                lock.lock();
                continue;
            }
            const uint64_t seen = changes_;
            const auto changed = [&] { return changes_ != seen; };
            if (next == Clock::time_point::max()) reap_.wait(lock, stop, changed);
            else reap_.wait_until(lock, stop, next, changed);
        }
    }

private:
    struct Task {
        std::move_only_function<void()> run;
        std::move_only_function<void(bool)> expire;  // empty: the call waits for a worker whatever happens
        Clock::time_point deadline;
        std::shared_ptr<std::atomic_bool> cancelled;
    };
    std::mutex mutex_;
    std::condition_variable_any ready_, reap_;
    std::deque<Task> tasks_;
    uint64_t changes_ = 0;  // guarded by mutex_; pushes and wakes, so the reaper never misses one
};
// CONTRACT: line is one serialized JSON-RPC message without its newline.
void send_line(std::string line) {
    line.push_back('\n');
    std::lock_guard lock(output_mutex);
    std::fwrite(line.data(), 1, line.size(), stdout);
    std::fflush(stdout);
}
void send(const Json& message) { send_line(message.dump()); }
Json error(const Json& id, int code, const std::string& message) {
    return Json::Object{{"jsonrpc", "2.0"}, {"id", id},
                        {"error", Json::Object{{"code", code}, {"message", message}}}};
}
Json success(const Json& id, Json result) {
    return Json::Object{{"jsonrpc", "2.0"}, {"id", id}, {"result", std::move(result)}};
}
// CONTRACT: the session health notice travels as a second text block after the result, so clients and tests that read
//   the first block see the result unchanged, while the model and the notify hook see both.
Json content(std::string text, const std::string& notice) {
    Json::Array blocks{Json::Object{{"type", "text"}, {"text", std::move(text)}}};
    if (!notice.empty()) blocks.push_back(Json::Object{{"type", "text"}, {"text", notice}});
    return blocks;
}
// A spilled text result as one JSON-RPC line: the response frame is built around a placeholder and the text is escaped
// piece by piece, so the whole text is never held twice. Cancellation and deadlines are checked before the first byte,
// after the output lock is taken, because another sender can hold it past the deadline (#43); after that the line is
// finished, because half a line would corrupt the transport.
void send_stream(const Json& id, shgrep::TextStream& stream, const std::string& notice,
                 const std::function<void()>& check) {
    const std::string placeholder = "SHGREP_STREAM_PLACEHOLDER_7c1f0e5a";
    const std::string frame = success(id, Json::Object{{"content", content(placeholder, notice)}}).dump(check);
    const size_t at = frame.find(placeholder);
    if (at == std::string::npos || frame.find(placeholder, at + 1) != std::string::npos)
        throw std::runtime_error("cannot frame the streamed response");
    std::lock_guard lock(output_mutex);
    check();
    std::fwrite(frame.data(), 1, at, stdout);
    try {
        std::string piece;
        while (stream.next(piece)) {
            const std::string escaped = Json(std::move(piece)).dump();
            std::fwrite(escaped.data() + 1, 1, escaped.size() - 2, stdout);
        }
    } catch (...) {
        // End the broken line, so the error response that follows starts on a line of its own.
        std::fputc('\n', stdout);
        std::fflush(stdout);
        throw;
    }
    std::fwrite(frame.data() + at + placeholder.size(), 1, frame.size() - at - placeholder.size(), stdout);
    std::fputc('\n', stdout);
    std::fflush(stdout);
}
// ---- Continuations ----
// CONTRACT: nothing is cut. A response larger than the caller's max_output_bytes keeps the whole tool output here, as
//   a pointer the model follows (arXiv 2511.22729), and returns its first part, which must stand on its own
//   (arXiv 2608.26130), with a status naming continue: "<id>:<offset>" for the rest or narrowing the request instead
//   (arXiv 2405.15793). Text pages end at a line break; JSON results page by whole items, so every page decodes alone.
//   Bounded: the last 16 split outputs and 64 MiB; an evicted one asks for the request to run again, and an output
//   larger than 64 MiB alone is refused with a request to narrow it. JSON output is kept as its frame plus one
//   serialized string per result item; a page parses only the items it probes, so `size` is what it really holds
//   and page cost follows page size, not result size.
struct Continuation {
    bool json = false;
    std::string text;                // text output
    Json::Object frame;              // JSON output: every result member except results
    std::vector<std::string> items;  // JSON output: each results item, serialized
    // read_file text: the source lines it holds, so each later page marks the lines it carries as seen (#39).
    std::vector<shgrep::ReadEvidence> evidence;
    uint32_t max_bytes = 65536;
    uint64_t size = 0;
};
std::mutex continuation_mutex;
std::list<std::pair<std::string, std::shared_ptr<const Continuation>>> continuations;  // most recently used first
uint64_t continuation_bytes = 0, continuation_serial = 0;  // guarded by continuation_mutex
constexpr size_t max_continuations = 16;
constexpr uint64_t max_continuation_bytes = 64ull << 20;

// A key for an output about to be split. Nothing is stored or evicted until publish_continuation, which runs once the
// first page is built: a first page that fails then costs no saved output another caller still needs (#42).
std::string reserve_continuation(const Continuation& kept) {
    if (kept.size > max_continuation_bytes)
        throw std::runtime_error("the output is " + std::to_string(kept.size >> 20) + " MiB, more than the " +
                                 std::to_string(max_continuation_bytes >> 20) + " MiB the server keeps for continue; "
                                 "narrow the request (path, include, patterns or max_results)");
    std::lock_guard lock(continuation_mutex);
    return "r" + std::to_string(++continuation_serial);
}

void publish_continuation(std::string key, std::shared_ptr<const Continuation> kept) {
    std::lock_guard lock(continuation_mutex);
    continuation_bytes += kept->size;
    continuations.emplace_front(std::move(key), std::move(kept));
    // The newest fits alone (reserve_continuation), so eviction stops before it.
    while (continuations.size() > max_continuations || continuation_bytes > max_continuation_bytes) {
        continuation_bytes -= continuations.back().second->size;
        continuations.pop_back();
    }
}

// The lines of each read whose whole text lies in bytes [first, last) of the response text reached the client, so
// only those count as seen; a later investigate still shows hunks from pages the client never read (#39).
void note_delivered_lines(const std::vector<shgrep::ReadEvidence>& spans, size_t first, size_t last) {
    for (const auto& span : spans) {
        int64_t run_first = 0, run_last = 0;
        const auto flush = [&] {
            if (run_first) shgrep::observed::note_read_delivery(span.path, span.view, span.revision, run_first, run_last);
            run_first = 0;
        };
        size_t begin = span.begin;
        for (size_t i = 0; i < span.line_ends.size(); ++i) {
            const size_t end = span.line_ends[i];
            if (begin >= first && end <= last) {
                const int64_t line = span.first_line + static_cast<int64_t>(i);
                if (!run_first) run_first = line;
                run_last = line;
            } else flush();
            begin = end;
        }
        flush();
    }
}

std::shared_ptr<const Continuation> find_continuation(const std::string& key) {
    std::lock_guard lock(continuation_mutex);
    for (auto it = continuations.begin(); it != continuations.end(); ++it) {
        if (it->first != key) continue;
        continuations.splice(continuations.begin(), continuations, it);
        return continuations.front().second;
    }
    return nullptr;
}

// Top-level tool arguments as clients send them. A property a tool's schema does not declare can arrive as a string
// ("1200", "true"), so whole numbers and booleans are also accepted in that form; anything else is a clear error.
int64_t integer_argument(const Json& value, const char* name) {
    if (const auto* number = std::get_if<int64_t>(&value.value)) return *number;
    // Range first: casting a double outside int64_t is undefined. Same bound as Json::integer; NaN fails both tests.
    if (const auto* real = std::get_if<double>(&value.value);
        real && *real > -9.0e15 && *real < 9.0e15 && *real == static_cast<double>(static_cast<int64_t>(*real)))
        return static_cast<int64_t>(*real);
    if (const auto* text = std::get_if<std::string>(&value.value); text && !text->empty() && text->size() <= 18 &&
        text->find_first_not_of("0123456789") == std::string::npos) return std::stoll(*text);
    throw std::runtime_error(std::string(name) + " must be an integer");
}
bool boolean_argument(const Json& value, const char* name) {
    if (const auto* flag = std::get_if<bool>(&value.value)) return *flag;
    if (const auto* text = std::get_if<std::string>(&value.value); text && (*text == "true" || *text == "false"))
        return *text == "true";
    throw std::runtime_error(std::string(name) + " must be true or false");
}

// The call in shgrep syntax, s::<3::group~>operation("target"), as the last text block of each result. Codex shows
// only "server.tool" for a call, ignores MCP titles and previews the tail of a result in its compact view, so the
// transcript shows the syntax this way. repl cells already
// show their code, so they get none.
std::string love_call_line(const std::string& tool, const Json& arguments) {
    if (tool == "repl") return {};
    std::string group = "fs", operation = tool;
    const Json* source = &arguments;
    if (tool == "lsp") {
        const Json* method = arguments.get("method");
        const std::string name = method && std::holds_alternative<std::string>(method->value) ? method->string() : "help";
        const size_t dot = name.find('.');
        group = dot == std::string::npos ? "lsp" : name.substr(0, dot);
        operation = dot == std::string::npos ? name : name.substr(dot + 1);
        source = arguments.get("arguments");
    }
    std::string shown;
    if (source && std::holds_alternative<Json::Object>(source->value)) {
        size_t count = 0;
        for (const char* key : {"relative_path", "path", "source", "name_path", "name_path_pattern", "pattern", "destination"}) {
            const Json* value = source->get(key);
            if (!value || !std::holds_alternative<std::string>(value->value) || count == 2) continue;
            std::string text = value->string();
            if (text.size() > 120) text = text.substr(0, 117) + "...";
            shown += (count++ ? ", " : "") + Json(text).dump();
        }
    }
    return "s::<3::" + group + "~>" + operation + "(" + shown + ")\n";
}

std::string continue_marker(const std::string& key, size_t next, size_t total) {
    return "[status output_limit: showed up to byte " + std::to_string(next) + " of " + std::to_string(total) +
           "; nothing was cut. Read the next part by calling this tool again with continue: \"" + key + ":" +
           std::to_string(next) + "\", or narrow the request.]\n";
}

size_t utf8_step(std::string_view text, size_t at) {
    const auto lead = static_cast<unsigned char>(text[at]);
    const size_t length = lead < 0x80 ? 1 : lead >= 0xF0 && lead < 0xF8 ? 4 : lead >= 0xE0 ? 3 : lead >= 0xC0 ? 2 : 1;
    return std::min(length, text.size() - at);
}

// Whether text escapes to at most limit bytes, without its quotes. Measured in chunks that end on a character, so a
// page probe stops a chunk past its limit instead of scanning the whole unread tail on every page (#44).
bool escaped_fits(std::string_view text, size_t limit, const std::function<void()>& check) {
    constexpr size_t chunk = 4096;
    size_t used = 0;
    for (size_t at = 0; at < text.size();) {
        size_t end = std::min(text.size(), at + chunk);
        // Back up to a lead byte (at most three), so a valid character is never counted as two invalid halves.
        for (int back = 0; end < text.size() && back < 3 && (static_cast<unsigned char>(text[end]) & 0xC0) == 0x80; ++back)
            --end;
        used += Json::escaped_size(text.substr(at, end - at), check) - 2;
        if (used > limit) return false;
        at = end;
    }
    return true;
}

// The response for text[offset..]: all of it when it fits max_bytes; else the longest part that fits, ended at its last
// line break (else at a character), and the continue marker. make_key names the continuation, storing it if needed.
// delivered, when given, receives the end of the text bytes this page carries.
std::string text_page(const Json& id, const std::string& text, size_t offset, uint32_t max_bytes, bool uncapped,
                      const std::string& notice, const std::function<std::string()>& make_key,
                      const std::function<void()>& check, size_t* delivered = nullptr) {
    const std::string_view rest = std::string_view(text).substr(offset);
    const auto respond = [&](std::string body) {
        return success(id, Json::Object{{"content", content(std::move(body), notice)}}).dump(check);
    };
    const size_t frame = respond(std::string()).size() - Json::escaped_size("");
    if (uncapped || (frame + 2 <= max_bytes && escaped_fits(rest, max_bytes - frame - 2, check))) {
        std::string response = respond(std::string(rest));
        if (delivered) *delivered = text.size();
        return response;
    }
    const std::string key = make_key();
    // The longest marker (the most digits) bounds every page's; escaped_size counts its quotes once per string.
    const size_t marker = Json::escaped_size(continue_marker(key, text.size(), text.size())) - 2;
    if (frame + 2 + marker >= max_bytes) throw std::runtime_error("max_output_bytes is too small for any output; raise it");
    const size_t budget = max_bytes - frame - 2 - marker;
    size_t used = 0, length = 0, line_end = 0;
    while (length < rest.size()) {
        if ((length & 1023) < 4) check();
        const size_t step = utf8_step(rest, length);
        const size_t cost = Json::escaped_size(rest.substr(length, step)) - 2;
        if (used + cost > budget) break;
        used += cost;
        length += step;
        if (rest[length - 1] == '\n') line_end = length;
    }
    if (line_end) length = line_end;
    if (!length) throw std::runtime_error("max_output_bytes is too small for any output; raise it");
    std::string response = respond(std::string(rest.substr(0, length)) + continue_marker(key, offset + length, text.size()));
    if (delivered) *delivered = offset + length;
    return response;
}

// The response for items [first..] of a result split into frame (every member but results) and items fetched by
// index: as many whole items as fit, in a complete result object whose summary names the page and
// continue: "<key>:<next item>". Items are fetched and copied only as far as the probes reach.
std::string json_items_page(const Json& id, const Json::Object& frame, size_t total,
                            const std::function<Json(size_t)>& item_at, size_t first, uint32_t max_bytes,
                            const std::string& notice, const std::string& key, const std::function<void()>& check) {
    std::vector<Json> loaded;  // items [first, first + loaded.size())
    const auto page = [&](size_t count) {
        while (loaded.size() < count) {
            check();
            loaded.push_back(item_at(first + loaded.size()));
        }
        Json::Object out = frame;
        out["results"] = Json::Array(loaded.begin(), loaded.begin() + static_cast<std::ptrdiff_t>(count));
        const size_t next = first + count;
        if (auto it = out.find("summary"); it != out.end() && std::holds_alternative<Json::Object>(it->second.value)) {
            auto& summary = std::get<Json::Object>(it->second.value);
            summary["page"] = Json::Object{{"first", static_cast<uint64_t>(first)}, {"count", static_cast<uint64_t>(count)},
                                           {"total", static_cast<uint64_t>(total)}};
            if (next < total) {
                summary["continue"] = key + ":" + std::to_string(next);
                summary["note"] = "nothing was cut: call this tool again with continue for the next items, or narrow the request";
            }
        }
        // The packed envelope carries its own $format tables (schemas, types, file index), so it only pays off on a
        // large result: below that the tables cost more than they save. Measured 2026-11-22: REPL results paid the
        // whole envelope for a handful of rows, which is why that arm spent 1.0x the shell's tokens on 0.43x the
        // calls. Emit plain JSON whenever packing is not clearly smaller.
        const Json body(std::move(out));
        auto text = shgrep::pack_json_text(body, 256, check);
        return success(id, Json::Object{{"content", content(std::move(text), notice)}}).dump(check);
    };
    // Whole items only. Gallop 1, 2, 4, ... until a page overflows, then bisect inside the last step, so probes stay
    // proportional to the page that fits (each probe serializes one page).
    const size_t available = total - first;
    size_t low = 0, high = 0;
    std::string best;
    if (!available) {
        auto empty = page(0);
        if (empty.size() <= max_bytes) return empty;
        throw std::runtime_error("max_output_bytes cannot hold the result summary; raise it");
    }
    for (size_t probe = 1;; probe *= 2) {
        probe = std::min(probe, available);
        auto encoded = page(probe);
        if (encoded.size() > max_bytes) { high = probe - 1; break; }
        best = std::move(encoded);
        low = high = probe;
        if (probe == available) break;
    }
    while (low < high) {
        check();
        const size_t mid = low + (high - low + 1) / 2;
        auto encoded = page(mid);
        if (encoded.size() <= max_bytes) {
            low = mid;
            best = std::move(encoded);
        } else high = mid - 1;
    }
    if (!low) throw std::runtime_error("max_output_bytes cannot hold one result item; raise it");
    return best;
}

// Keep whole UTF-8 characters within a budget measured in escaped MCP text bytes.
void append_repl_excerpt(std::string& out, std::string_view text, size_t budget) {
    size_t end = 0, used = 0;
    while (end < text.size()) {
        const size_t step = utf8_step(text, end);
        const size_t cost = Json::escaped_size(text.substr(end, step)) - 2;
        if (cost > budget - used) break;
        used += cost;
        end += step;
    }
    out.append(text.substr(0, end));
}

// A JSON text search stores byte windows on both sides of every occurrence. The preview shows
// matching lines and alternates file types so a large group cannot hide other matching file types.
std::string repl_search_preview(const Json& value, size_t budget, const std::function<void()>& check,
                                const Json* arguments) {
    const Json* found = value.get("results");
    const Json* summary = value.get("summary");
    constexpr size_t heading_budget = 128;
    if (budget <= heading_budget || !summary || !found || !std::holds_alternative<Json::Array>(found->value) ||
        found->array().empty()) return {};
    if (!found->array().front().get("context_match_start")) return {};
    bool ranked = found->array().front().get("ranking") != nullptr;
    // Exhaustive search preserves the original order in the continuation. Use its intent
    // only to select evidence for this lossy display, without another filesystem scan.
    const Json* intent = arguments ? arguments->get("intent") : nullptr;
    const Json* exhaustive = arguments ? arguments->get("exhaustive") : nullptr;
    std::vector<const Json*> sampled;
    if (!ranked && exhaustive && std::get_if<bool>(&exhaustive->value) && exhaustive->boolean() &&
        intent && std::holds_alternative<std::string>(intent->value) && intent->string().size() <= 4096 &&
        intent->string().find_first_not_of(" \t\r\n") != std::string::npos) {
        const auto& rows = found->array();
        const size_t count = std::min<size_t>(rows.size(), 256);
        std::vector<shgrep::RankCandidate> candidates;
        for (size_t i = 0; i < count; ++i) {
            check();
            const Json& row = rows[count == 1 ? 0 : i * (rows.size() - 1) / (count - 1)];
            const Json* path = row.get("path"), *body = row.get("context");
            if (!path || !body || !std::holds_alternative<std::string>(path->value) ||
                !std::holds_alternative<std::string>(body->value)) continue;
            candidates.push_back({std::string_view(path->string()).substr(0, 1024), 0, 0,
                                  std::string_view(body->string()).substr(0, 1024), {}});
            sampled.push_back(&row);
        }
        std::vector<double> scores;
        try {
            scores = shgrep::bm25_scores(intent->string(), candidates);
        } catch (const std::runtime_error&) {
            check();  // A timed-out search can still have time to encode its partial response.
        }
        std::vector<size_t> order;
        for (size_t i = 0; i < scores.size(); ++i)
            if (scores[i] > 0) order.push_back(i);
        std::stable_sort(order.begin(), order.end(), [&](size_t a, size_t b) { return scores[a] > scores[b]; });
        std::vector<const Json*> relevant;
        for (const size_t i : order) relevant.push_back(sampled[i]);
        sampled = std::move(relevant);
        ranked = !sampled.empty();
    }
    using Rows = std::vector<const Json*>;
    std::map<std::string_view, Rows> by_extension;
    constexpr size_t max_preview_hits = 20;
    const auto collect = [&](const Json& row) {
        check();
        const Json* path = row.get("path");
        if (!path || !std::holds_alternative<std::string>(path->value)) return;
        const std::string_view filename = path->string();
        const size_t slash = filename.find_last_of("/\\");
        const size_t dot = filename.rfind('.');
        const auto extension = dot != std::string_view::npos && (slash == std::string_view::npos || dot > slash)
            ? filename.substr(dot) : std::string_view{};
        // Ranked rows already arrive best first. Other previews alternate file types.
        auto& group = by_extension[ranked ? std::string_view{} : extension];
        if (group.size() == max_preview_hits) return;
        if (std::find(group.begin(), group.end(), &row) != group.end()) return;
        const auto* line = row.get("line");
        if (line && std::holds_alternative<int64_t>(line->value) &&
            std::any_of(group.begin(), group.end(), [&](const Json* prior) {
                const auto* prior_line = prior->get("line");
                return prior_line && std::holds_alternative<int64_t>(prior_line->value) &&
                       prior_line->integer() == line->integer() &&
                       prior->get("path")->string() == filename;
            })) return;
        group.push_back(&row);
    };
    for (const Json* row : sampled) collect(*row);
    for (const Json& row : found->array()) {
        if (ranked && by_extension[std::string_view{}].size() == max_preview_hits) break;
        collect(row);
    }

    std::string preview;
    size_t shown = 0, remaining = budget - heading_budget;
    for (size_t round = 0; shown < max_preview_hits; ++round) {
        bool any = false;
        for (const auto& entry : by_extension) {
            const auto& group = entry.second;
            if (round >= group.size()) continue;
            any = true;
            const auto& row = *group[round];
            const auto* context = row.get("context"), *line = row.get("line");
            const auto* first = row.get("context_match_start"), *last = row.get("context_match_end");
            const auto* bytes = context ? std::get_if<std::string>(&context->value) : nullptr;
            const auto* begin = first ? std::get_if<int64_t>(&first->value) : nullptr;
            const auto* end = last ? std::get_if<int64_t>(&last->value) : nullptr;
            if (!bytes || !begin || !end || *begin < 0 || *end < *begin ||
                static_cast<uint64_t>(*end) > bytes->size()) continue;

            const auto before = *begin ? bytes->rfind('\n', static_cast<size_t>(*begin - 1)) : std::string::npos;
            const auto after = bytes->find('\n', static_cast<size_t>(*end));
            const size_t start = before == std::string::npos ? 0 : before + 1;
            const size_t stop = after == std::string::npos ? bytes->size() : after;
            std::string text = row.get("path")->string();
            if (line && std::holds_alternative<int64_t>(line->value)) text += ":" + std::to_string(line->integer());
            text += ": " + bytes->substr(start, stop - start) + "\n";
            const size_t cost = Json::escaped_size(text, check) - 2;
            if (cost > remaining) continue;
            preview += text;
            remaining -= cost;
            if (++shown == max_preview_hits) break;
        }
        if (!any) break;
    }
    if (preview.empty()) return {};
    std::string heading = "Search matches (" + std::to_string(shown) + " of " +
                          std::to_string(found->array().size()) + " returned rows)";
    if (!sampled.empty()) heading += " [intent-ranked preview]";
    if (const auto* status = summary->get("status"); status && std::holds_alternative<std::string>(status->value) &&
        status->string() != "complete") {
        heading += " [";
        append_repl_excerpt(heading, status->string(), 32);
        heading += "]";
    }
    return heading + "\n" + preview;
}

std::string repl_preview(const Json& value, size_t budget, const std::function<void()>& check, const Json* calls) {
    const auto* batch = std::get_if<Json::Array>(&value.value);
    const size_t count = batch ? std::min(batch->size(), size_t{8}) : 1;
    if (!count) return {};
    const size_t per_result = budget / count;
    std::string preview;
    for (size_t i = 0; i < count; ++i) {
        check();
        const Json& item = batch ? (*batch)[i] : value;
        const Json* method = item.get("method"), *result = item.get("result");
        const bool named = method && result && std::holds_alternative<std::string>(method->value);
        if (!named) result = &item;
        const std::string heading = batch ? "\n[Result " + std::to_string(i + 1) +
            (named ? ": " + method->string() : "") + "]\n" : "";
        const size_t start = preview.size();
        append_repl_excerpt(preview, heading, per_result);
        const size_t heading_bytes = Json::escaped_size(std::string_view(preview).substr(start)) - 2;
        const size_t available = per_result - heading_bytes;
        const auto* text = std::get_if<std::string>(&result->value);
        if (text) {
            append_repl_excerpt(preview, *text, available);
        } else {
            const auto* items = calls ? std::get_if<Json::Array>(&calls->value) : nullptr;
            const Json* arguments = named && method->string() == "fs.search_for_pattern" &&
                items && i < items->size() ? (*items)[i].get("arguments") : nullptr;
            const std::string search = repl_search_preview(*result, available, check, arguments);
            if (search.empty()) append_repl_excerpt(preview, result->dump(check), available);
            else preview += search;
        }
    }
    return preview;
}

// Preview values are JSON inside the MCP text block. Budget the escaped bytes of that inner JSON.
size_t preview_cost(std::string_view json, const std::function<void()>& check) {
    return Json::escaped_size(json, check) - 2;
}

struct ReplPreview {
    size_t omitted = 0;
    size_t shortened = 0;
    const std::function<void()>& check;

    struct Child {
        const Json* value;
        std::string key;
        size_t full;
        size_t floor;
        size_t grant;
    };

    std::string shrink(const Json& value, size_t budget) {
        check();
        if (const auto* text = std::get_if<std::string>(&value.value)) {
            const auto fits = [&](size_t count) {
                return preview_cost(Json(std::string(text->data(), count)).dump(check), check) <= budget;
            };
            // Probe only up to the budget, then back up to a UTF-8 character boundary.
            size_t low = 0, high = std::min(text->size(), budget);
            while (low < high) {
                const size_t middle = low + (high - low + 1) / 2;
                if (fits(middle)) low = middle;
                else high = middle - 1;
            }
            while (low && low < text->size() && (static_cast<unsigned char>((*text)[low]) & 0xc0) == 0x80)
                --low;
            if (low < text->size()) ++shortened;
            return Json(text->substr(0, low)).dump(check);
        }
        const auto* array = std::get_if<Json::Array>(&value.value);
        const auto* object = std::get_if<Json::Object>(&value.value);
        if (!array && !object) return value.dump(check);

        std::vector<Child> children;
        size_t remaining = budget - 2;  // delimiters
        const auto child = [&](const Json& item, std::string key) {
            const size_t full = preview_cost(item.dump(check), check);
            const bool shrinkable = std::holds_alternative<std::string>(item.value) ||
                std::holds_alternative<Json::Array>(item.value) || std::holds_alternative<Json::Object>(item.value);
            size_t floor = shrinkable ? std::min<size_t>(full, 128) : full;
            if (array) {
                if (const auto* fields = std::get_if<Json::Object>(&item.value)) {
                    // A row should keep its keys before taking room for long values.
                    size_t row_floor = 2;
                    for (const auto& [name, field] : *fields) {
                        check();
                        const size_t size = preview_cost(field.dump(check), check);
                        row_floor += preview_cost(Json(name).dump(check), check) + 2 + std::min<size_t>(size, 128);
                    }
                    floor = std::min(full, std::max(floor, row_floor));
                }
            }
            return Child{&item, std::move(key), full, floor, floor};
        };
        const auto keep = [&](Child& item) {
            const size_t fixed = (children.empty() ? 0 : 1) +
                (item.key.empty() ? 0 : preview_cost(item.key, check) + 1);
            if (fixed + item.floor > remaining) return false;
            remaining -= fixed + item.floor;
            children.push_back(std::move(item));
            return true;
        };
        if (array) {
            for (const auto& item : *array) {
                auto candidate = child(item, {});
                if (!keep(candidate)) break;
            }
            omitted += array->size() - children.size();
        } else {
            std::vector<Child> candidates;
            candidates.reserve(object->size());
            for (const auto& [key, item] : *object)
                candidates.push_back(child(item, Json(key).dump(check)));
            // Keep small fields first. The sorted object input breaks ties deterministically.
            std::stable_sort(candidates.begin(), candidates.end(),
                [](const Child& a, const Child& b) { return a.full < b.full; });
            for (auto& candidate : candidates) {
                check();
                if (!keep(candidate)) ++omitted;
            }
        }

        // Water-fill the space above each child's floor. Small values finish first.
        std::vector<Child*> order;
        for (auto& item : children) order.push_back(&item);
        std::sort(order.begin(), order.end(), [](const Child* a, const Child* b) {
            return a->full - a->floor < b->full - b->floor;
        });
        size_t waiting = order.size();
        for (Child* item : order) {
            const size_t extra = std::min(item->full - item->floor, remaining / waiting);
            item->grant += extra;
            remaining -= extra;
            --waiting;
        }
        std::string out(1, array ? '[' : '{');
        for (const auto& item : children) {
            check();
            if (out.size() > 1) out += ',';
            if (!array) out += item.key + ':';
            out += item.grant == item.full ? item.value->dump(check) : shrink(*item.value, item.grant);
        }
        out += array ? ']' : '}';
        return out;
    }
};

bool can_preview_repl(const Json& result, const Json& value) {
    const auto* writes = result.get("completed_writes");
    if (writes && writes->integer() != 0) return false;
    const auto* items = std::get_if<Json::Array>(&value.value);
    if (items) return std::none_of(items->begin(), items->end(), [](const Json& item) {
        return std::holds_alternative<Json::Object>(item.value) && item.get("error");
    });
    if (std::holds_alternative<Json::Object>(value.value))
        return !value.get("error") && !value.get("write_applied");
    return true;
}

// Returns the serialized response, so the size check and the send share one dump. evidence: the source lines a
// read_file text holds; the lines on the page sent count as seen, and a split output keeps the rest for its pages.
std::string tool_response(const Json& id, Json& result, uint32_t max_bytes, bool uncapped,
                          const std::string& notice, const std::function<void()>& check, bool preview_repl,
                          uint32_t preview_bytes, bool compiled_preview, std::optional<bool> code_truncation,
                          const Json* calls, std::vector<shgrep::ReadEvidence>* evidence = nullptr) {
    check();
    const uint32_t preview_budget = uncapped ? preview_bytes : std::min(max_bytes, preview_bytes);
    const auto page_text = [&](const std::string& text, uint32_t page_bytes, bool unlimited) {
        std::shared_ptr<Continuation> kept;
        std::string key;
        size_t delivered = 0;
        std::string response = text_page(id, text, 0, page_bytes, unlimited, notice, [&] {
            kept = std::make_shared<Continuation>();
            kept->text = text;
            kept->max_bytes = page_bytes;
            kept->size = kept->text.size();
            key = reserve_continuation(*kept);
            return key;
        }, check, &delivered);
        if (evidence) note_delivered_lines(*evidence, 0, delivered);
        if (kept) {
            if (evidence) kept->evidence = std::move(*evidence);
            publish_continuation(std::move(key), std::move(kept));
        }
        return response;
    };
    if (code_truncation) {
        const Json* value = result.get("structured_result");
        const Json* printed = result.get("text");
        Json combined;
        if (value && printed && !printed->string().empty()) {
            combined = Json::Object{{"result", *value}, {"stdout", *printed}};
            value = &combined;
        }
        if (!value) value = printed;
        const auto text = value ? shgrep::format_code_output(*value, *code_truncation, check) : std::string{};
        return page_text(text, max_bytes, uncapped);
    }
    const auto can_page_preview = [&] {
        // Reserve room for the longest possible continuation key, offsets and one escaped character.
        const size_t frame = success(id, Json::Object{{"content", content("", notice)}}).dump(check).size();
        const size_t marker = Json::escaped_size(continue_marker("r18446744073709551615",
            max_continuation_bytes, max_continuation_bytes)) - 2;
        return frame + marker + 6 <= preview_budget;
    };
    if (const Json* value = result.get("structured_result")) {
        std::string body = shgrep::pack_json_text(*value, 256, check);
        const auto encode = [&](std::string text) {
            Json::Array blocks = content(std::move(text), notice).array();
            if (const Json* output = result.get("text"); output && !output->string().empty())
                blocks.insert(blocks.begin() + 1, Json::Object{{"type", "text"}, {"text", output->string()}});
            return success(id, Json::Object{{"content", std::move(blocks)}}).dump(check);
        };
        if (preview_bytes && can_preview_repl(result, *value)) {
            const size_t budget = preview_budget;
            const size_t frame = encode("").size();
            if (frame <= budget && escaped_fits(body, budget - frame, check)) {
                auto whole = encode(body);
                if (whole.size() <= budget) return whole;
            }
            if (body.size() <= max_continuation_bytes) {
                auto kept = std::make_shared<Continuation>();
                kept->size = body.size();
                kept->max_bytes = static_cast<uint32_t>(budget);
                auto key = reserve_continuation(*kept);
                std::string meta = Json(Json::Object{{"continue", key + ":0"}, {"omitted", int64_t{INT64_MAX}},
                    {"shortened_strings", int64_t{INT64_MAX}}}).dump(check);
                meta.front() = ',';
                const std::string prefix = "{\"preview\":";
                const size_t overhead = encode(prefix + "null" + meta).size() - 4;
                if (overhead + 4 <= budget) {
                    ReplPreview preview{0, 0, check};
                    auto data = preview.shrink(*value, budget - overhead);
                    std::string info = Json(Json::Object{{"continue", key + ":0"},
                        {"omitted", static_cast<uint64_t>(preview.omitted)},
                        {"shortened_strings", static_cast<uint64_t>(preview.shortened)}}).dump(check);
                    info.front() = ',';
                    auto response = encode(prefix + data + info);
                    if (response.size() <= budget) {
                        kept->text = std::move(body);
                        publish_continuation(std::move(key), std::move(kept));
                        return response;
                    }
                }
            }
            // A structured preview cannot shorten the separate stdout block. Page both together
            // when stdout alone leaves no room for the value and its continuation.
            const Json* printed = result.get("text");
            if (compiled_preview && printed && !printed->string().empty() && can_page_preview() &&
                body.size() < max_continuation_bytes &&
                printed->string().size() <= max_continuation_bytes - body.size() - 1)
                return page_text(body + "\n" + printed->string(), preview_budget, false);
        }
        std::shared_ptr<Continuation> preview_kept;
        std::string preview_key;
        if (preview_repl && uncapped && body.size() <= max_continuation_bytes &&
            Json::escaped_size(body, check) > shgrep::offload_text_bytes) {
            preview_kept = std::make_shared<Continuation>();
            preview_kept->size = body.size();
            preview_kept->max_bytes = shgrep::offload_text_bytes;
            preview_kept->text = std::move(body);
            const std::string preview = repl_preview(*value, shgrep::offload_text_bytes - 512, check, calls);
            preview_key = reserve_continuation(*preview_kept);
            body = "[REPL preview. To read the saved JSON, call repl with {\"continue\":\"" + preview_key +
                   ":0\"}. Join the JSON pages without status markers. The cell does not run again.]\n" + preview;
        }
        std::string response = encode(std::move(body));
        if (!uncapped && response.size() > max_bytes)
            throw std::runtime_error("max_output_bytes cannot hold structured MCP response");
        if (preview_kept) publish_continuation(std::move(preview_key), std::move(preview_kept));
        return response;
    }
    // CONTRACT: text output (lines/files/count) is sent as-is so agents read grep-style lines, not JSON.
    if (const Json* text = result.get("text")) {
        const bool preview = compiled_preview && preview_bytes && text->string().size() <= max_continuation_bytes &&
                             can_preview_repl(result, *text) && can_page_preview();
        return page_text(text->string(), preview ? preview_budget : max_bytes, uncapped && !preview);
    }
    {
        std::string whole = success(id, Json::Object{{"content", content(shgrep::pack_json(result, check).dump(check), notice)}}).dump(check);
        if (uncapped || whole.size() <= max_bytes) return whole;
    }
    const Json* listed = std::holds_alternative<Json::Object>(result.value) ? result.get("results") : nullptr;
    if (!listed || !std::holds_alternative<Json::Array>(listed->value))
        throw std::runtime_error("max_output_bytes cannot hold this response; raise it");
    const Json::Array& items = listed->array();
    // Kept as frame plus per-item strings: the frame copy skips results, and later pages parse only their items.
    auto kept = std::make_shared<Continuation>();
    kept->json = true;
    for (const auto& [name, value] : result.object())
        if (name != "results") kept->frame.emplace(name, value);
    kept->size = Json(kept->frame).dump(check).size();
    kept->items.reserve(items.size());
    for (const auto& item : items) {
        kept->items.push_back(item.dump(check));
        kept->size += kept->items.back().size() + 1;
    }
    kept->max_bytes = max_bytes;
    const std::string key = reserve_continuation(*kept);
    std::string response = json_items_page(id, kept->frame, items.size(), [&](size_t index) { return items[index]; }, 0,
                                           max_bytes, notice, key, check);
    publish_continuation(key, std::move(kept));
    return response;
}

// The response to continue: "<id>:<offset>", from the stored output.
std::string continued_response(const Json& id, const std::string& resume, uint32_t max_bytes, bool capped,
                               const std::string& notice, const std::function<void()>& check) {
    check();
    const size_t colon = resume.rfind(':');
    const std::string key = colon == std::string::npos ? resume : resume.substr(0, colon);
    size_t offset = 0;
    try {
        if (colon == std::string::npos) throw std::invalid_argument("no offset");
        size_t used = 0;
        offset = static_cast<size_t>(std::stoull(resume.substr(colon + 1), &used));
        if (used != resume.size() - colon - 1) throw std::invalid_argument("trailing text");
    } catch (const std::exception&) {
        throw std::runtime_error("continue must be \"<id>:<offset>\" as a status line names it");
    }
    const std::shared_ptr<const Continuation> kept = find_continuation(key);
    if (!kept) throw std::runtime_error("continue \"" + resume + "\" is unknown or expired (the server keeps the last 16 "
                                        "split outputs); run the request again");
    const uint32_t bytes = capped ? max_bytes : kept->max_bytes;
    const auto same = [&] { return key; };
    if (kept->json) {
        if (offset >= kept->items.size()) throw std::runtime_error("continue offset is past the last item");
        return json_items_page(id, kept->frame, kept->items.size(),
                               [&](size_t index) { return Json::parse(kept->items[index]); }, offset, bytes, notice, key, check);
    }
    if (offset >= kept->text.size()) throw std::runtime_error("continue offset is past the end of the output");
    if ((static_cast<unsigned char>(kept->text[offset]) & 0xC0) == 0x80)
        throw std::runtime_error("continue offset is not at a character boundary; use the one a status line names");
    size_t delivered = 0;
    std::string response = text_page(id, kept->text, offset, bytes, false, notice, same, check, &delivered);
    if (!kept->evidence.empty()) note_delivered_lines(kept->evidence, offset, delivered);
    return response;
}

// The tool in shgrep's call syntax: s::<3::fs~>read_file, s::<3::lsp~>call, s::<3::repl~>cell.
std::string love_tool_name(const std::string& tool) {
    return tool == "lsp" ? "s::<3::lsp~>call" : tool == "repl" ? "s::<3::repl~>cell" : "s::<3::fs~>" + tool;
}
// The internal tool for a name a client sends; plain names pass through, so both spellings work.
std::string tool_from_love_name(const std::string& name) {
    static constexpr std::string_view fs_prefix = "s::<3::fs~>";
    if (name == "s::<3::lsp~>call") return "lsp";
    if (name == "s::<3::repl~>cell") return "repl";
    if (name.starts_with(fs_prefix)) {
        std::string tool = name.substr(fs_prefix.size());
        if (tool != "lsp" && tool != "repl") return tool;
    }
    return name;
}
// Adds the MCP behaviour hints and says that larger output continues rather than is cut. `continue` is accepted by
// every tool but no longer listed (schema diet, 2026-11): a split response names it, and the server instructions say
// once how to pass it back. love_names (--love-tool-names) also sends the call syntax as the tool name. Codex shows the raw name in its
// "Called server.tool" line and gives the model a cleaned name (other characters become _), so this is opt-in:
// clients and hooks that match plain names such as mcp__shgrep__read_file keep the default.
Json with_continuations(Json tools, bool love_names, bool read_only) {
    if (!std::holds_alternative<Json::Array>(tools.value)) return tools;
    for (Json& tool : std::get<Json::Array>(tools.value)) {
        if (!std::holds_alternative<Json::Object>(tool.value)) continue;
        auto& definition = std::get<Json::Object>(tool.value);
        // Display titles in shgrep's call syntax for clients that show MCP tool titles.
        if (const auto name = definition.find("name");
            name != definition.end() && std::holds_alternative<std::string>(name->second.value)) {
            const std::string& tool = name->second.string();
            const std::string title = love_tool_name(tool);
            definition["title"] = title;
            auto& annotations = definition["annotations"];
            if (!std::holds_alternative<Json::Object>(annotations.value)) annotations = Json::Object{};
            auto& hints = std::get<Json::Object>(annotations.value);
            hints["title"] = title;
            // MCP ToolAnnotations: lsp and repl can edit (symbol edits, native cells); the write tools change files,
            // and only create_directory never removes or replaces content. Hints only: --read-only and
            // SHGREP_READ_ONLY=1 enforce read-only on the server side.
            // files (SHGREP_TOOLSET=compact) lists its write ops unless the session is read-only.
            const bool writes = shgrep::is_write_tool(tool) || tool == "lsp" || tool == "repl" ||
                (tool == "files" && !read_only);
            hints["readOnlyHint"] = !writes;
            hints["destructiveHint"] = writes && tool != "create_directory";
            // Repeating the same call changes nothing more: reads, and create_directory (an existing folder is accepted).
            hints["idempotentHint"] = !writes || tool == "create_directory";
            hints["openWorldHint"] = false;
        }
        const auto schema = definition.find("inputSchema");
        if (schema == definition.end() || !std::holds_alternative<Json::Object>(schema->second.value)) continue;
        auto& fields = std::get<Json::Object>(schema->second.value);
        const auto properties = fields.find("properties");
        if (properties == fields.end() || !std::holds_alternative<Json::Object>(properties->second.value)) continue;
        auto& props = std::get<Json::Object>(properties->second.value);
        // offload_output and max_output_bytes are accepted by every tool but not listed (lsp help, topic=<tool>, names
        // them): the tool list is resent on every agent step (#103). continue is listed where output can be split.
        const auto limit = props.find("max_output_bytes");
        if (limit == props.end()) continue;
        if (std::holds_alternative<Json::Object>(limit->second.value)) {
            auto& description = std::get<Json::Object>(limit->second.value)["description"];
            const std::string before = std::holds_alternative<std::string>(description.value) ? description.string() : "";
            const bool semantic = tool.get("name") &&
                (tool.get("name")->string() == "lsp" || tool.get("name")->string() == "repl");
            description = before + (before.empty() ? "" : " ") + (semantic
                ? "Split text output ends with continue: \"<id>:<offset>\" for the rest; structured responses must fit the limit."
                : "Larger output is never cut: the response ends with continue: \"<id>:<offset>\" for the rest.");
        }
    }
    // Renamed last: the loop above still reads the plain names.
    if (love_names)
        for (Json& tool : std::get<Json::Array>(tools.value))
            if (std::holds_alternative<Json::Object>(tool.value))
                if (auto& definition = std::get<Json::Object>(tool.value); definition.contains("name") &&
                    std::holds_alternative<std::string>(definition["name"].value))
                    definition["name"] = love_tool_name(definition["name"].string());
    return tools;
}

#if !defined(_WIN32)
// Length of the well-formed UTF-8 sequence at text[at], or 0 when the byte starts none.
size_t strict_step(std::string_view text, size_t at) {
    const auto lead = static_cast<unsigned char>(text[at]);
    size_t length = 0;
    unsigned char low = 0x80, high = 0xbf;
    if (lead < 0x80) return 1;
    if (lead >= 0xc2 && lead <= 0xdf) length = 2;
    else if (lead >= 0xe0 && lead <= 0xef) {
        length = 3;
        if (lead == 0xe0) low = 0xa0;
        else if (lead == 0xed) high = 0x9f;
    } else if (lead >= 0xf0 && lead <= 0xf4) {
        length = 4;
        if (lead == 0xf0) low = 0x90;
        else if (lead == 0xf4) high = 0x8f;
    } else return 0;
    if (text.size() - at < length) return 0;
    const auto second = static_cast<unsigned char>(text[at + 1]);
    if (second < low || second > high) return 0;
    for (size_t index = 2; index < length; ++index)
        if ((static_cast<unsigned char>(text[at + index]) & 0xc0) != 0x80) return 0;
    return length;
}
#endif
// Invalid UTF-8 becomes U+FFFD instead of dropping the rest of the message.
std::string valid_utf8(const std::string& text) {
#if defined(_WIN32)
    if (text.empty() || MultiByteToWideChar(CP_UTF8, MB_ERR_INVALID_CHARS, text.data(), static_cast<int>(text.size()),
                                            nullptr, 0)) return text;
    const int wide_size = MultiByteToWideChar(CP_UTF8, 0, text.data(), static_cast<int>(text.size()), nullptr, 0);
    std::wstring wide(static_cast<size_t>(wide_size), L'\0');
    MultiByteToWideChar(CP_UTF8, 0, text.data(), static_cast<int>(text.size()), wide.data(), wide_size);
    const int size = WideCharToMultiByte(CP_UTF8, 0, wide.data(), wide_size, nullptr, 0, nullptr, nullptr);
    std::string out(static_cast<size_t>(size), '\0');
    WideCharToMultiByte(CP_UTF8, 0, wide.data(), wide_size, out.data(), size, nullptr, nullptr);
    return out;
#else
    // Copy the well-formed sequences and write U+FFFD for each byte that starts an invalid one.
    std::string out;
    out.reserve(text.size() + 8);
    for (size_t at = 0; at < text.size();) {
        const size_t length = strict_step(text, at);
        if (length) { out.append(text, at, length); at += length; continue; }
        out += "\xEF\xBF\xBD";
        ++at;
    }
    return out;
#endif
}

Json tool_error_response(const Json& id, std::string message, uint32_t max_bytes, bool uncapped,
                          const std::string& notice, const Json* structured_content = nullptr, bool usage = false,
                          bool repl = false) {
    // A usage refusal (shgrep::UsageError) names the agent's next call; it is not a failure to report.
    if (!usage && repl) {
        const std::string first_line = message.substr(0, message.find_first_of("\r\n"));
        message = shgrep::failure_banner("SHGREP ERROR", first_line.size() <= 96 ? first_line : "REPL call failed",
                                         "Quote the diagnostic below verbatim") + message;
    } else if (!usage && message.find(" - tell the user about this in your next message, before continuing:") == std::string::npos) {
        message = shgrep::failure_banner("SHGREP ERROR", "The request failed", "Details follow") + message;
    }
    const auto build = [&](const std::string& text, const std::string& health, const Json* details) {
        Json::Object result{{"isError", true}, {"content", content(valid_utf8(text), health)}};
        if (details) result.emplace("structuredContent", *details);
        return success(id, std::move(result));
    };
    if (uncapped) return build(message, notice, structured_content);
    // CONTRACT: the whole serialized error envelope, structured details and health notice included, is measured
    //   against max_output_bytes. Structured details go first (the message already names the key facts), then the
    //   health notice, then the message is shortened. A response that cannot fit even with an empty message is
    //   returned in that minimal form.
    // A long refusal keeps its head and its recovery hint: fallback_arguments puts "Corrected call:" last, so a
    // plain resize(1024) dropped exactly the line that told the agent what to send next.
    constexpr size_t error_head_bytes = 1024;
    if (!repl && message.size() > error_head_bytes) {
        const size_t hint_at = message.rfind("Corrected call:");
        const std::string hint = hint_at == std::string::npos ? std::string() : "\n[...]\n" + message.substr(hint_at);
        message.resize(error_head_bytes);
        message += hint;
    }
    if (structured_content) {
        Json response = build(message, notice, structured_content);
        if (response.dump().size() <= max_bytes) return response;
        message += "\n[structured error details omitted: they exceed max_output_bytes]";
    }
    std::string health = notice;
    for (;;) {
        Json response = build(message, health, nullptr);
        if (response.dump().size() <= max_bytes) return response;
        if (!health.empty()) { health.clear(); continue; }
        if (message.empty()) return response;
        message.resize(message.size() / 2);
    }
}
std::string request_key(const Json& id) { return id.dump(); }

// Error-loop cap (research 02): the same tool failing the same way twice in a row gets a different next action
// instead of the same text again; repeating the message alone does not stop agents repeating the call. The
// signature is the error's first line without digits and paths, so "offset 1050" and "offset 1200" count as one.
class ErrorRepeats {
    std::mutex mutex_;
    std::map<std::string, std::pair<std::string, int>> last_;  // tool -> (signature, consecutive count)
    static std::string signature(const std::string& message) {
        std::string line = message.substr(0, message.find('\n'));
        if (line.starts_with("[") && line.find(" - tell the user") != std::string::npos) {
            const size_t next = message.find('\n');
            line = next == std::string::npos ? std::string() : message.substr(next + 1, message.find('\n', next + 1) - next - 1);
        }
        if (line.starts_with("Parsing failed")) {
            constexpr std::string_view marker = ": error: ";
            const size_t error = message.find(marker);
            if (error != std::string::npos) {
                const size_t start = error + marker.size();
                return message.substr(start, message.find_first_of("\r\n", start) - start);
            }
        }
        std::string out;
        for (char c : line.substr(0, 160)) if (!std::isdigit(static_cast<unsigned char>(c))) out += c;
        return out;
    }
public:
    void succeeded(const std::string& tool) {
        std::lock_guard lock(mutex_);
        last_.erase(tool);
    }
    // Explain missing REPL paths immediately, and suggest an alternate route for repeated failures.
    std::string failed(const std::string& tool, const std::string& message, bool code_mode) {
        const std::string key = signature(message);
        int count = 1;
        {
            std::lock_guard lock(mutex_);
            auto& entry = last_[tool];
            count = entry.first == key ? entry.second + 1 : 1;
            entry = {key, count};
        }
        const std::string_view first_line = std::string_view(message).substr(0, message.find('\n'));
        const bool missing_repl_path = tool == "repl" &&
            (first_line.ends_with(": No such file or directory") || first_line.ends_with(": not found"));
        const std::string lead = count < 2 ? "\n" :
            "\nThis is the same failure as the previous " + tool + " call. Try another route: ";
        if (missing_repl_path && code_mode)
            return lead + R"(List the first workspace root with s.fs.list_dir({{"path","."},{"depth",1}}).)";
        if (missing_repl_path)
            return lead + "Relative paths use the first configured root. List it with "
                          R"({"calls":[{"method":"fs.list_dir","arguments":{"path":".","depth":1}}]})"
                          ". Find the intended file by name with "
                          R"({"calls":[{"method":"fs.find_files","arguments":{"substring":"filename"}}]})"
                          ". "
                          "Use the returned path, or start shgrep with --root set to the intended checkout.";
        // A field of the wrong JSON type (json.cpp wrong_type): the same values fail again, whatever the route.
        if (first_line.find("JSON value is ") != std::string_view::npos &&
            first_line.find(", expected ") != std::string_view::npos)
            return lead + "send numbers, true/false and lists as JSON values, not quoted text: "
                          R"("context_bytes": 48, "roots": ["a.bin", "b.bin"].)";
        if (count < 2) return {};
        if (tool == "repl") {
            return lead + "Use s.info(\"fs\"), s.info(\"lsp\"), or s.info(\"edit\") for available calls, "
                          "or s.info(\"group.method\") for the exact fields of a call.";
        }
        if (tool == "lsp")
            return lead + "search with intent (the task in words) to find where it is, or lsp.find_symbol with "
                          "name_path_pattern set to the last name and substring_matching=true to see the names that exist.";
        if (tool == "search")
            return lead + "find_files to check the path and file names, or drop include, types and exclude.";
        if (tool == "search_bytes")
            return lead + "find_files to check the path; scan one file with path, several with roots.";
        if (tool == "read_file" || tool == "file_info" || tool == "list_dir")
            return lead + "find_files with a substring of the file name to get its exact path.";
        if (tool == "edit_file" || tool == "write_file" || tool == "delete_file" || tool == "move_file")
            return lead + "read the target first (read_file, or lsp.read_symbol for code) and copy the exact text.";
        return lead + "lsp method=help, arguments={\"topic\":\"" + tool + "\"} lists every field " + tool + " accepts.";
    }
};
bool read_line(std::string& line, const std::atomic_bool* exiting = nullptr) {
    line.clear();
    bool oversized = false;
    for (;;) {
        // Exit also stops a continuously supplied or oversized line without
        // waiting for a newline or for a pending Windows I/O operation.
        if (exiting && exiting->load()) return false;
        int c = std::getc(stdin);
        if (c == EOF) return !line.empty() || oversized;
        if (c == '\n') {
            if (oversized) line.clear();
            return true;
        }
        if (line.size() < 1048576) line.push_back(static_cast<char>(c));
        else oversized = true;
    }
}

// A command-line path as a native path; Linux arguments arrive as UTF-8 bytes.
std::filesystem::path root_path(const std::wstring& value) {
#if defined(_WIN32)
    return std::filesystem::path(value);
#else
    return shgrep::native_path(shgrep::unicode::utf8(value));
#endif
}

#if defined(_WIN32)
// Only the MCP input reader can be interrupted by the tray. Holding this mutex
// around the state transitions keeps cancellation away from stdout and worker I/O.
struct McpInputWait {
    HANDLE thread = nullptr;
    std::mutex mutex;
    bool reading = false;
    bool cancel_error_reported = false;
    std::atomic_bool exiting{false};

    explicit McpInputWait(bool enabled) noexcept {
        if (enabled && !DuplicateHandle(GetCurrentProcess(), GetCurrentThread(), GetCurrentProcess(),
                                        &thread, 0, FALSE, DUPLICATE_SAME_ACCESS)) {
            std::fprintf(stderr, "shgrep: log window unavailable: cannot prepare tray Exit (Windows error %lu); MCP server continues\n",
                         static_cast<unsigned long>(GetLastError()));
        }
    }
    ~McpInputWait() {
        if (thread) CloseHandle(thread);
    }

    void request_exit() {
        std::lock_guard lock(mutex);
        exiting.store(true);
        if (reading && !CancelSynchronousIo(thread)) {
            const DWORD code = GetLastError();
            // A cancellation can beat the actual ReadFile call. The UI timer
            // retries until read() has observed the exit flag and unwound.
            if (code != ERROR_NOT_FOUND && !cancel_error_reported) {
                cancel_error_reported = true;
                std::fprintf(stderr, "shgrep: cannot interrupt MCP input for tray Exit (Windows error %lu)\n",
                             static_cast<unsigned long>(code));
            }
        }
    }

    bool read(std::string& line) {
        if (!thread) return read_line(line);
        {
            std::lock_guard lock(mutex);
            if (exiting.load()) return false;
            reading = true;
        }
        struct ReadGuard {
            McpInputWait& input;
            ~ReadGuard() {
                std::lock_guard lock(input.mutex);
                input.reading = false;
            }
        } guard{*this};
        const bool have_line = read_line(line, &exiting);
        // Do not parse a partial line returned by a cancelled stdio read.
        return have_line && !exiting.load();
    }
};

#else
// Linux has no tray: nothing interrupts the reader, and the exit flag stops it at the next byte.
struct McpInputWait {
    void* thread = nullptr;
    std::mutex mutex;
    std::atomic_bool exiting{false};

    explicit McpInputWait(bool enabled) noexcept { (void)enabled; }

    void request_exit() {
        std::lock_guard lock(mutex);
        exiting.store(true);
    }

    bool read(std::string& line) {
        if (exiting.load()) return false;
        return read_line(line, &exiting) && !exiting.load();
    }
};
#endif
}

#if defined(_WIN32)
int wmain(int argc, wchar_t** argv) {
    const auto argument = [argv](int index) -> std::wstring { return argv[index]; };
#else
int main(int argc, char** argv) {
    // Linux hands over UTF-8 bytes; the server compares wide option names, so convert once at the boundary.
    std::vector<std::wstring> wide_arguments;
    wide_arguments.reserve(static_cast<size_t>(argc));
    try {
        for (int index = 0; index < argc; ++index)
            wide_arguments.emplace_back(shgrep::unicode::wide(argv[index]));
    } catch (const std::exception& error) {
        std::fprintf(stderr, "shgrep: invalid command-line Unicode: %s\n", error.what());
        return 2;
    }
    const auto argument = [&wide_arguments](int index) -> const std::wstring& {
        return wide_arguments[static_cast<size_t>(index)];
    };
#endif
    if (argc == 2 && argument(1) == L"--repl-worker") return shgrep::run_repl_worker();
#if defined(__linux__)
    if (argc == 2 && argument(1) == L"--prepare-repl-pch") return shgrep::prepare_repl_pch();
#endif
    if (argc > 1 && argument(1) == L"--pack-data") return shgrep::pack_runtime_data(argc - 1, argv + 1);
    // MCP clients start the server with stdin as a pipe; a person at a console gets the CLI, even for
    // `shgrep --root DIR PATTERN`.
#if defined(_WIN32)
    DWORD console_mode = 0;
    const bool interactive = GetConsoleMode(GetStdHandle(STD_INPUT_HANDLE), &console_mode) != 0;
#else
    const bool interactive = ::isatty(STDIN_FILENO) != 0;
#endif
    if (argc == 1 && interactive) return shgrep::run_cli(argc, argv);
    if (argc > 1 && (interactive || (argument(1) != L"--root" && argument(1) != L"--read-only" &&
                                     argument(1) != L"--live-index" && argument(1) != L"--no-live-index" &&
                                     argument(1) != L"--code-work-only" &&
                                     argument(1) != L"--love-tool-names" &&
                                     argument(1) != L"--enable-gui-log-window")))
        return shgrep::run_cli(argc, argv);
#if defined(_WIN32)
    _setmode(_fileno(stdin), _O_BINARY);
    _setmode(_fileno(stdout), _O_BINARY);
#endif
    shgrep::SearchContext context;
    // The MCP server builds and watches the workspace's index by default; --live-index stays accepted for old configs.
    context.live_index = true;
    bool gui_log_window = false;
    bool love_tool_names = false;
    for (int i = 1; i < argc; ++i) {
        if (argument(i) == L"--root" && i + 1 < argc) context.allowed_roots.push_back(root_path(argument(++i)));
        else if (argument(i) == L"--read-only") context.read_only = true;
        else if (argument(i) == L"--code-work-only") context.code_work_only = true;
        else if (argument(i) == L"--live-index") context.live_index = true;
        else if (argument(i) == L"--no-live-index") context.live_index = false;
        else if (argument(i) == L"--love-tool-names") love_tool_names = true;
        else if (argument(i) == L"--enable-gui-log-window" && i + 1 < argc &&
                 (argument(i + 1) == L"true" || argument(i + 1) == L"false"))
            gui_log_window = argument(++i) == L"true";
        else {
            std::fprintf(stderr, "usage: shgrep [--root DIRECTORY]... [--read-only] [--code-work-only] [--no-live-index] "
                                 "[--love-tool-names] [--enable-gui-log-window true|false] for MCP; "
                                 "shgrep --help for CLI\n");
            return 2;
        }
    }
#if !defined(__linux__)
    if (context.code_work_only) {
        std::fprintf(stderr, "shgrep: --code-work-only execution restrictions require Linux\n");
        return 2;
    }
#endif
    if (context.allowed_roots.empty()) context.allowed_roots.push_back(std::filesystem::current_path());
    shgrep::prefer_workspace_root(context);
    // SHGREP_READ_ONLY=1 is --read-only for hosts that configure servers by environment. Both are read here, before
    // the first tools/list: the tool list never changes during a session (a changed list invalidates the client's
    // prompt cache), so a read-only session lists no write tool from its first turn.
    wchar_t read_only_setting[4];
#if defined(_WIN32)
    if (GetEnvironmentVariableW(L"SHGREP_READ_ONLY", read_only_setting, 4) == 1 && read_only_setting[0] == L'1')
        context.read_only = true;
#else
    (void)read_only_setting;
    if (const char* setting = std::getenv("SHGREP_READ_ONLY"); setting && std::string_view(setting) == "1") context.read_only = true;
#endif
    // The tool profile is fixed for the session. Flat tools and repl are listed together by default, so each call
    // takes its cheaper route; only SHGREP_TOOLSET=repl or code hides the flat tools.
    wchar_t toolset_setting[16];
#if defined(_WIN32)
    const DWORD toolset_length = GetEnvironmentVariableW(L"SHGREP_TOOLSET", toolset_setting, 16);
    const bool toolset_set = toolset_length != 0;
    const bool toolset_code = toolset_length == 4 && std::wstring_view(toolset_setting, 4) == L"code";
    const bool toolset_repl = toolset_length == 4 && std::wstring_view(toolset_setting, 4) == L"repl";
    const bool toolset_compact = toolset_length == 7 && std::wstring_view(toolset_setting, 7) == L"compact";
    const bool toolset_full = toolset_length == 4 && std::wstring_view(toolset_setting, 4) == L"full";
#else
    (void)toolset_setting;
    const char* configured_toolset = std::getenv("SHGREP_TOOLSET");
    const bool toolset_set = configured_toolset && *configured_toolset;
    const bool toolset_code = toolset_set && std::string_view(configured_toolset) == "code";
    const bool toolset_repl = toolset_set && std::string_view(configured_toolset) == "repl";
    const bool toolset_compact = toolset_set && std::string_view(configured_toolset) == "compact";
    const bool toolset_full = toolset_set && std::string_view(configured_toolset) == "full";
#endif
    const bool unknown_toolset = toolset_set && !toolset_full && !toolset_compact && !toolset_code && !toolset_repl;
    context.compact_toolset = !toolset_full;
    context.repl_only = (toolset_repl || toolset_code) && !context.read_only;
    context.code_mode = toolset_code && context.repl_only;
    if (unknown_toolset)
        std::fprintf(stderr, "shgrep: unknown SHGREP_TOOLSET; using compact (valid: compact, full, repl, code)\n");
    // SAFETY: the live index writes into the workspace (.shgrep\index files and sync cookies), so --read-only turns
    // it off whatever the order of the flags; searches then walk unless they pass index: true for an existing snapshot.
    if (context.read_only) context.live_index = false;
    // Code lookups require intent by default. Hosts can opt into legacy scan order.
#if defined(_WIN32)
    wchar_t require_intent[4];
    const DWORD require_length = GetEnvironmentVariableW(L"SHGREP_REQUIRE_INTENT", require_intent, 4);
    context.require_intent = !(require_length == 1 && require_intent[0] == L'0');
#else
    if (const char* setting = std::getenv("SHGREP_REQUIRE_INTENT"); setting && std::string_view(setting) == "0")
        context.require_intent = false;
#endif
    // Keep the cancellable input handle alive until the viewer's callback and UI thread stop.
    McpInputWait input_wait(gui_log_window);
    // Declare the viewer before all asynchronous producers so it outlives their futures.
    shgrep::LogWindow logs(gui_log_window && input_wait.thread != nullptr,
                           [&input_wait] { input_wait.request_exit(); });
    using shgrep::LogLevel;
    logs.write(LogLevel::info, context.read_only ? "Starting MCP server in read-only mode" : "Starting MCP server");
    const auto send_error = [&](const Json& id, int code, const std::string& message) {
        // Keep the existing response and log its full diagnostic separately.
        const char* category = code == -32700 ? "Invalid or oversized JSON message" :
            code == -32600 ? "Invalid JSON-RPC request" :
            code == -32602 ? "Invalid request arguments" :
            code == -32601 ? "Unknown JSON-RPC method" :
            code == -32000 ? "Request rejected: server busy" : "JSON-RPC request rejected";
        const Json response = error(id, code, message);
        send(response);
        logs.write(LogLevel::warning, category);
        logs.write_payload(LogLevel::error, "JSON-RPC error response", response);
    };
    // Index and warm-up events also show in the log window. Detached index threads may log until exit, so the guard,
    // declared after `logs`, removes the listener on every way out of wmain before the window goes away.
    shgrep::set_index_log_listener([&logs](bool warning, const std::string& message) {
        logs.write(warning ? LogLevel::warning : LogLevel::info, message, "index");
    });
    struct IndexLogListenerGuard {
        ~IndexLogListenerGuard() { shgrep::set_index_log_listener({}); }
    } index_log_listener_guard;
    // The build and the watchers run in the background; searches walk until the workspace's index is ready.
    if (context.live_index) shgrep::start_live_indexes(context);
    else shgrep::open_workspace_log(context);
    shgrep::start_language_servers(context);
    shgrep::start_meaning_index(context);
    // The health check runs while the client finishes its handshake; the first tool result of the session carries it.
    const std::shared_future<std::string> health = std::async(std::launch::async, [&context, &logs] {
        try {
            auto notice = shgrep::health_notice(context);
            logs.write(notice.empty() ? LogLevel::info : LogLevel::warning,
                       notice.empty() ? std::string_view("Health check completed") : std::string_view(notice));
            return notice;
        } catch (const std::exception& e) {
            logs.write(LogLevel::error, "Health check failed; diagnostic will accompany a tool response");
            logs.write(LogLevel::error, e.what());
            return shgrep::failure_banner("SHGREP HEALTH", std::string("the health check itself failed: ") + e.what(),
                                          "Requests still run and report their own failures");
        }
    }).share();
    std::atomic_bool health_sent{false};
    ErrorRepeats error_repeats;
    std::mutex active_mutex;
    std::map<std::string, std::shared_ptr<std::atomic_bool>> active;
    TaskQueue tool_queue;
#if defined(_WIN32)
    TaskQueue log_queue;
    std::jthread log_worker([&](std::stop_token stop) { log_queue.run(stop); });
#endif
    std::vector<std::jthread> workers;
    workers.reserve(max_parallel_tool_calls);
    for (size_t i = 0; i < max_parallel_tool_calls; ++i)
        workers.emplace_back([&](std::stop_token stop) { tool_queue.run(stop); });
    std::jthread reaper([&](std::stop_token stop) { tool_queue.reap(stop); });
    std::string line;
    while (input_wait.read(line)) {
        if (input_wait.exiting.load()) break;
        if (line.empty()) { send_error(nullptr, -32700, "invalid or oversized JSON message"); continue; }
        Json request;
        try { request = Json::parse(line); }
        catch (const std::exception& e) { send_error(nullptr, -32700, e.what()); continue; }
        const Json* id_ptr = request.get("id");
        Json id = id_ptr ? *id_ptr : Json(nullptr);
        bool has_id = id_ptr && !std::holds_alternative<std::nullptr_t>(id_ptr->value);
        try {
            const Json* version = request.get("jsonrpc");
            const Json* method = request.get("method");
            if (!version || !std::holds_alternative<std::string>(version->value) || version->string() != "2.0" ||
                !method || !std::holds_alternative<std::string>(method->value)) {
                send_error(id, -32600, "invalid JSON-RPC request"); continue;
            }
            if (id_ptr && !std::holds_alternative<std::string>(id_ptr->value) &&
                !std::holds_alternative<int64_t>(id_ptr->value) &&
                !std::holds_alternative<std::nullptr_t>(id_ptr->value)) {
                send_error(nullptr, -32600, "invalid JSON-RPC id"); continue;
            }
            if (id_ptr && id_ptr->dump().size() > 256) { send_error(nullptr, -32600, "JSON-RPC id is too long"); continue; }
            const std::string& name = method->string();
            // Every client message's method, timestamped in .shgrep\index.log: Harbor boost-2 trials sat 150 s and more
            // after the agent's last turn without the server seeing its input close, and this shows what the client
            // sent last. One short line per message; tools/call names its tool.
            {
                std::string line = "mcp: received " + name;
                if (name == "tools/call")
                    if (const Json* params = request.get("params"); params && params->get("name") &&
                        std::holds_alternative<std::string>(params->get("name")->value))
                        line += " " + params->get("name")->string();
                shgrep::index_log(false, line);
            }
            if (name == "notifications/cancelled") {
                const Json* params = request.get("params");
                const Json* target = params ? params->get("requestId") : nullptr;
                if (target) {
                    std::lock_guard lock(active_mutex);
                    auto it = active.find(request_key(*target));
                    if (it != active.end()) {
                        it->second->store(true);
                        tool_queue.wake();  // a call still queued is answered now, not when a worker frees up
                        logs.write(LogLevel::warning, "Cancellation requested for an active tool call");
                    }
                }
                continue;
            }
            if (!has_id) continue;
            if (name == "initialize") {
                const Json* params = request.get("params");
                const Json* wanted = params ? params->get("protocolVersion") : nullptr;
                std::string protocol = "2025-06-18";
                if (wanted && std::holds_alternative<std::string>(wanted->value)) {
                    if (wanted->string() == "2024-11-05" || wanted->string() == "2025-03-26" || wanted->string() == "2025-06-18")
                        protocol = wanted->string();
                }
                const std::string love_names_note = love_tool_names
                    ? "Tool names use the shgrep call syntax: s::<3::fs~>read_file is the read_file tool, s::<3::lsp~>call is lsp "
                      "and s::<3::repl~>cell is repl; plain names are accepted too. "
                    : "";
                // The manual ends with the routing checklist; it stays last (arXiv 2602.20048).
                const std::string instructions = love_names_note + shgrep::tool_manual(context, true);
                // serverInfo carries a routing description: hosts that defer MCP tools (Claude Code, Codex tool search)
                // show the model only names until discovery, and serverInfo.description is what a host can route on
                // (MCP issue #3430). listChanged is false: the tool list is fixed for the session (prompt cache).
                send(success(id, Json::Object{{"protocolVersion", protocol},
                                              {"capabilities", Json::Object{{"tools", Json::Object{{"listChanged", false}}}}},
                                              {"serverInfo", Json::Object{{"name", "shgrep"}, {"title", "shgrep"},
                                                  {"version", "0.3.0"},
                                                  {"description", context.read_only
                                                      ? "Read-only code search and file reading for this workspace: ranked "
                                                        "text search, file and folder listing, file reads."
                                                      : "Use repl first for workspace search, file reads, symbol navigation "
                                                        "and edits. Batch reads and request Loom reranking for candidate evidence."}}},
                                              {"instructions", instructions}}));
                logs.write(LogLevel::info, "MCP client initialized");
                // Phase 1: warm every configured language server now, while the client is still preparing its first
                // step, so the first semantic request finds a warm session instead of paying the launch and the index
                // kick. Detached and bounded; a server that cannot start still reports on use.
                shgrep::prewarm(context, std::chrono::milliseconds(120000));
            } else if (name == "ping") send(success(id, Json::Object{}));
            // ttlMs/cacheScope (MCP SEP-2549): the list is fixed for the server's lifetime and does not depend on who
            // asks, so a client may reuse it for an hour across its own sessions. Older clients ignore both fields.
            else if (name == "tools/list") send(success(id, Json::Object{
                {"tools", with_continuations(shgrep::tool_list(context), love_tool_names, context.read_only)},
                {"ttlMs", int64_t{3600000}}, {"cacheScope", "public"}}));
            else if (name == "tools/call") {
                std::string key = request_key(id);
                const Json* params = request.get("params");
                if (!params || !params->get("name")) { send_error(id, -32602, "tool name required"); continue; }
                // Both spellings route to the same tool; logs and results use the plain name.
                std::string tool_name = tool_from_love_name(params->get("name")->string());
                Json arguments = params->get("arguments") ? *params->get("arguments") : Json::Object{};
#if defined(_WIN32)
                try {
                    const bool accepted = log_queue.push([&, value = std::move(request), key] {
                        logs.write_payload(LogLevel::info, "Tool call request", value, "tools/call", key);
                    }, 4);
                    if (!accepted) logs.write(LogLevel::warning, "Payload log queue full", tool_name, key);
                } catch (const std::exception& error) {
                    logs.write(LogLevel::warning, error.what(), tool_name, key);
                }
#endif
                // The compact toolset's files tool becomes the flat tool its op names, so the availability check,
                // read-only refusal, timeouts and write accounting below are that tool's own. A missing or unknown
                // op is a usage refusal that names the ops. A split files output asks for this tool again with continue
                // alone, and the saved output needs no op, so that call goes straight to its continuation (#40).
                const bool files_continuation = tool_name == "files" &&
                    std::holds_alternative<Json::Object>(arguments.value) && arguments.get("continue") &&
                    !arguments.get("op") && !arguments.get("operation");
                if (context.repl_only && tool_name != "repl") {
                    send_error(id, -32602, "use repl with calls containing method and arguments, or code for a C++ cell");
                    continue;
                }
                if (tool_name == "repl" && arguments.get("continue") &&
                    (arguments.get("code") || arguments.get("calls") || arguments.get("rerank_query"))) {
                    send_error(id, -32602, "use continue alone to retrieve a saved cell result");
                    continue;
                }
                if (!files_continuation) {
                    try {
                        shgrep::resolve_files_tool(tool_name, arguments);
                    } catch (const std::exception& e) {
                        send(tool_error_response(id, e.what(), 65536, true, std::string(), nullptr, true));
                        logs.write(LogLevel::warning, std::string("files call refused: ") + e.what(), tool_name, key);
                        continue;
                    }
                }
                if (!files_continuation && !shgrep::tool_available(tool_name, context)) {
                    // A write tool in a read-only session is a tool error the agent can act on, not a protocol error.
                    if (context.read_only && (shgrep::is_write_tool(tool_name) || tool_name == "lsp" || tool_name == "repl")) {
                        send(tool_error_response(id, tool_name + " is not available: this shgrep server is read-only "
                            "(--read-only or SHGREP_READ_ONLY=1), so it does not edit files, run language servers or C++ "
                            "cells. Read with search, find_files, read_file, list_dir or file_info, for example "
                            "read_file {\"path\":\"src/app.cs\"}; edits need a server started without read-only.",
                            65536, true, std::string(), nullptr, true));
                        continue;
                    }
                    send_error(id, -32602, "unknown tool"); continue;
                }
                auto flag = std::make_shared<std::atomic_bool>(false);
                {
                    std::lock_guard lock(active_mutex);
                    if (active.size() >= max_queued_tool_calls) { send_error(id, -32000, "server busy"); continue; }
                    if (active.contains(key)) { send_error(id, -32600, "duplicate request id"); continue; }
                    active.emplace(key, flag);
                }
                const auto queued_at = std::chrono::steady_clock::now();
                // The deadline run_call applies before execution (lsp resolves its default later, under the 300 s
                // ceiling). An invalid timeout is run_call's to report, so it waits for a worker under the ceiling.
                auto queue_deadline = queued_at + std::chrono::milliseconds(300000);
                try {
                    const int64_t asked = tool_name == "lsp" ? shgrep::lsp_explicit_timeout_ms(arguments).value_or(300000)
                        : arguments.get("timeout_ms") ? integer_argument(*arguments.get("timeout_ms"), "timeout_ms")
                        : shgrep::default_request_timeout_ms(tool_name, arguments);
                    if (asked >= 1 && asked <= 300000) queue_deadline = queued_at + std::chrono::milliseconds(asked);
                } catch (const std::exception&) {}
                // Runs instead of run_call when the call expires or is cancelled while it waits; the queue hands each
                // call to exactly one of the two, so its reply and its admission slot have one owner.
                auto expire_call = [&, id, tool_name, key](bool cancelled_while_queued) {
                    logs.write(LogLevel::warning, cancelled_while_queued ? "Tool call cancelled while queued"
                                                                         : "Tool call timed out while queued", tool_name, key);
                    try {
                        send(tool_error_response(id, cancelled_while_queued ? "request cancelled while queued"
                                                                            : "request timed out while queued",
                                                 65536, true, std::string()));
                    } catch (...) {
                        std::lock_guard lock(active_mutex);
                        active.erase(key);
                        throw;
                    }
                    std::lock_guard lock(active_mutex);
                    active.erase(key);
                };
                try { auto run_call = [&, id, tool_name, arguments = std::move(arguments), flag, key, queued_at] {
                    struct ActiveCall {
                        std::mutex& mutex;
                        decltype(active)& calls;
                        const std::string& key;
                        ~ActiveCall() {
                            std::lock_guard lock(mutex);
                            calls.erase(key);
                        }
                    } active_call{active_mutex, active, key};
                    using ResponseClock = std::chrono::steady_clock;
                    const auto elapsed_ms = [&] {
                        return std::chrono::duration_cast<std::chrono::milliseconds>(
                            ResponseClock::now() - queued_at).count();
                    };
                    bool partial_timeout = false;
                    // The call echo is for Codex's compact view with --love-tool-names; without it, it only repeats the
                    // agent's own call back to it on every response (#103).
                    const std::string call_line = love_tool_names ? love_call_line(tool_name, arguments) : std::string();
                    bool uncapped = !arguments.get("max_output_bytes");
                    std::string notice;
                    const uint32_t ceiling = 1048576;
                    uint32_t max_bytes = 65536;
                    bool completed_writes = false;
                    Json result;
                    bool has_result = false;
                    // A large uncapped text-search result arrives here instead of in result["text"].
                    std::shared_ptr<shgrep::TextStream> stream;
                    std::vector<shgrep::ReadEvidence> read_evidence;  // read_file: the source lines its text holds
                    try {
                        constexpr int64_t max_timeout = 300000;
                        int64_t timeout = max_timeout;
                        bool resolve_lsp_default = false;
                        // A bad timeout_ms is the caller's to fix: a usage refusal, as normalize_arguments gives every
                        //   other malformed field, not the failure banner (#109).
                        try {
                            if (tool_name == "lsp") {
                                const auto explicit_timeout = shgrep::lsp_explicit_timeout_ms(arguments);
                                timeout = explicit_timeout.value_or(max_timeout);
                                resolve_lsp_default = !explicit_timeout;
                            } else {
                                timeout = arguments.get("timeout_ms") ? integer_argument(*arguments.get("timeout_ms"), "timeout_ms")
                                    : shgrep::default_request_timeout_ms(tool_name, arguments);
                            }
                        } catch (const shgrep::UsageError&) {
                            throw;
                        } catch (const std::exception& e) {
                            throw shgrep::UsageError(e.what());
                        }
                        if (timeout < 1 || timeout > max_timeout) throw shgrep::UsageError("timeout_ms must be 1-300000");
                        auto deadline = queued_at + std::chrono::milliseconds(timeout);
                        if (flag->load()) throw std::runtime_error("request cancelled while queued");
                        if (ResponseClock::now() >= deadline) throw std::runtime_error("request timed out while queued");
                        logs.write(LogLevel::info, "Tool call started", tool_name, key, elapsed_ms());
                        // Inspect LSP readiness only after admission, under the original queue budget.
                        if (resolve_lsp_default) {
                            const shgrep::RequestDeadline resolving(deadline);
                            timeout = shgrep::lsp_request_timeout_ms(arguments, context, flag);
                            deadline = queued_at + std::chrono::milliseconds(timeout);
                        }
                        if (flag->load()) throw std::runtime_error("request cancelled before execution");
                        if (ResponseClock::now() >= deadline) throw std::runtime_error("request timed out before execution");
                        const shgrep::RequestDeadline request_deadline(deadline);
                        auto encoding_deadline = deadline;
                        const std::function<void()> check = [&] {
                            if (flag->load()) throw std::runtime_error("request cancelled while encoding response");
                            if (ResponseClock::now() >= encoding_deadline)
                                throw std::runtime_error("request timed out while encoding response");
                        };
                        if (health.wait_for(std::chrono::milliseconds(0)) == std::future_status::ready &&
                            !health_sent.exchange(true)) notice = health.get();
                        if (const Json* limit = arguments.get("max_output_bytes")) {
                            int64_t requested = integer_argument(*limit, "max_output_bytes");
                            if (requested < 512 || requested > ceiling)
                                throw std::runtime_error("max_output_bytes must be 512-1048576");
                            max_bytes = static_cast<uint32_t>(requested);
                        }
                        uint32_t preview_bytes = 0;
                        std::optional<bool> code_truncation;
                        const Json* rerank_query = nullptr;
                        if (tool_name == "repl") {
                            rerank_query = arguments.get("rerank_query");
                            if (rerank_query && (!std::holds_alternative<std::string>(rerank_query->value) ||
                                rerank_query->string().size() > 4096 ||
                                rerank_query->string().find_first_not_of(" \t\r\n") == std::string::npos))
                                throw shgrep::UsageError("rerank_query must be a nonblank string of at most 4096 UTF-8 bytes");
                            if (const Json* setting = arguments.get("truncate")) {
                                if (!arguments.get("code") || arguments.get("continue") || arguments.get("preview_bytes"))
                                    throw shgrep::UsageError("truncate requires code and cannot be combined with continue or preview_bytes");
                                code_truncation = boolean_argument(*setting, "truncate");
                            }
                            if (const Json* limit = arguments.get("preview_bytes")) {
                                const int64_t requested = integer_argument(*limit, "preview_bytes");
                                if (requested < 1024 || requested > ceiling)
                                    throw shgrep::UsageError("preview_bytes must be 1024-1048576");
                                if (arguments.get("continue"))
                                    throw shgrep::UsageError("preview_bytes applies to a new REPL call; continue retrieves the full result");
                                preview_bytes = static_cast<uint32_t>(requested);
                            }
                        }
                        if (const Json* resume = arguments.get("continue")) {
                            if (!std::holds_alternative<std::string>(resume->value))
                                throw std::runtime_error("continue must be the \"<id>:<offset>\" string a status line names");
                            const std::string response = continued_response(id, resume->string(), max_bytes, !uncapped, notice, check);
                            send_line(response);
                            logs.write(LogLevel::info, "Continuation response", tool_name, key);
                            logs.write(LogLevel::info, response, tool_name, key);
                        } else {
                            // Explicit byte limits page the rendered result. Code Mode also shapes the body
                            // before paging unless the caller requests a preview instead.
                            const Json* offload_argument = arguments.get("offload_output");
                            const bool offload_output = (!offload_argument || boolean_argument(*offload_argument, "offload_output")) &&
                                !context.read_only;
                            const bool hybrid = tool_name == "repl" && arguments.get("calls") && arguments.get("code");
                            const bool compiled_preview = hybrid || (context.repl_only && arguments.get("code"));
                            if (compiled_preview && !code_truncation && !preview_bytes) code_truncation = offload_output;
                            Json tool_arguments = arguments;
                            if (std::holds_alternative<Json::Object>(tool_arguments.value)) {
                                auto& object = std::get<Json::Object>(tool_arguments.value);
                                if (tool_name == "investigate" && !uncapped) object["max_output_bytes"] = static_cast<int64_t>(max_bytes);
                                else object.erase("max_output_bytes");
                                object.erase("offload_output");
                                if (tool_name == "repl") {
                                    object.erase("preview_bytes");
                                    object.erase("truncate");
                                    object.erase("rerank_query");
                                }
                                if (tool_name == "lsp") object["timeout_ms"] = timeout;
                            }
                            shgrep::lsp_clear_listed_files();
                            // read_file pages its text below the offload size instead of having it copied to a
                            // saved output: the file is already on disk, so a copy only costs a second read.
                            // The lines read_file renders count as seen only once a page carrying them is sent
                            // (tool_response, continued pages), not when they are rendered (#39).
                            std::optional<shgrep::SearchContext> paged_context;
                            if (tool_name == "read_file") {
                                paged_context = context;
                                paged_context->read_evidence = &read_evidence;
                                if (offload_output && !tool_arguments.get("limit"))
                                    paged_context->text_page_bytes = shgrep::offload_text_bytes;
                            }
                            result = shgrep::run_tool(tool_name, tool_arguments, paged_context ? *paged_context : context, flag,
                                                  (uncapped || offload_output) ? &stream : nullptr,
                                                  (uncapped || offload_output) ? 0 : max_continuation_bytes);
                            has_result = true;
                            std::string inferred_query;
                            if (tool_name == "repl" && shgrep::embed_built() && !rerank_query && !arguments.get("code"))
                                inferred_query = shgrep::repl_batch_intent(arguments);
                            if (rerank_query || !inferred_query.empty()) {
                                const std::string ranking_note = shgrep::rerank_repl_output(
                                    result, rerank_query ? rerank_query->string() : inferred_query, !arguments.get("code"), flag);
                                if (!ranking_note.empty()) {
                                    if (!notice.empty() && !notice.ends_with('\n')) notice += '\n';
                                    notice += ranking_note;
                                }
                            }
                            // A batch-only repl reply goes out as text sections, not one JSON array: the array escaped
                            // every newline as \u000a and cost 25% more tokens for the same results (97 Harbor replies,
                            // bench/REPL-LOSS-INVESTIGATION-2026-11-24.md). Its notes stay first. preview_bytes keeps
                            // the structured preview it asks for; a request with code keeps the cell's output.
                            if (tool_name == "repl" && !arguments.get("code") && !preview_bytes && !code_truncation &&
                                std::holds_alternative<Json::Object>(result.value))
                                if (const Json* rows = result.get("structured_result"))
                                    if (auto sections = shgrep::repl_batch_text(*rows)) {
                                        const Json* notes = result.get("text");
                                        std::string text = notes && std::holds_alternative<std::string>(notes->value)
                                            ? notes->string() : std::string();
                                        text += *sections;
                                        auto& object = std::get<Json::Object>(result.value);
                                        object.erase("structured_result");
                                        object["text"] = std::move(text);
                                    }
                            // A missing language server is named only once a result has shown files it would handle
                            // (#101); nothing about unrelated languages is said at session start.
                            try {
                                const std::string languages = shgrep::lsp_language_notice(context);
                                if (!languages.empty())
                                    notice += std::string(notice.empty() || notice.ends_with('\n') ? "" : "\n") + languages;
                            } catch (const std::exception& e) {
                                logs.write(LogLevel::warning, std::string("language-server notice skipped: ") + e.what(),
                                           tool_name, key);
                            }
                            completed_writes = shgrep::is_write_tool(tool_name) &&
                                (!arguments.get("dry_run") || !std::holds_alternative<bool>(arguments.get("dry_run")->value) ||
                                 !arguments.get("dry_run")->boolean());
                            if (const Json* writes = result.get("completed_writes"))
                                completed_writes = completed_writes || writes->integer() > 0;
                            if (const Json* limit = result.get("response_max_output_bytes"); limit && limit->integer() != 0) {
                                const int64_t requested = limit->integer();
                                if (requested < 512 || requested > ceiling)
                                    throw std::runtime_error("max_output_bytes must be 512-1048576");
                                max_bytes = uncapped ? static_cast<uint32_t>(requested)
                                                     : std::min(max_bytes, static_cast<uint32_t>(requested));
                                uncapped = false;
                            }
                            // Timed-out text searches retain their partial results. Bound the extra encoding work.
                            const Json* summary = result.get("summary");
                            const Json* status = summary ? summary->get("status") : nullptr;
                            if (status && status->string() == "timeout") {
                                partial_timeout = true;
                                encoding_deadline = std::max(deadline, ResponseClock::now() + std::chrono::seconds(1));
                            } else if (ResponseClock::now() >= deadline) {
                                // A result that exists past the deadline (a compiler check that timed out keeps its
                                // captured output) is encoded within a bounded allowance, not replaced by a timeout.
                                encoding_deadline = std::max(deadline, ResponseClock::now() + std::chrono::seconds(2));
                            }
                            const Json* output = result.get("text");
                            // Keep bounded windows, search batches, edit diffs and symbol bodies inline. A search batch
                            // bounds itself below offload_text_bytes (run_search_batch), so it stays inline.
                            size_t offload_limit = shgrep::offload_text_bytes;
                            if (tool_name == "lsp" || tool_name == "read_file") offload_limit = 65536;
                            else if (tool_name == "edit_file") offload_limit = shgrep::direct_window_bytes;
                            const Json* structured = result.get("structured_result");
                            const bool page_repl_text = compiled_preview && preview_bytes && output && !completed_writes &&
                                output->string().size() <= max_continuation_bytes &&
                                (!structured || can_preview_repl(result, *structured));
                            if (offload_output && !code_truncation &&
                                (stream || (output && !page_repl_text && output->string().size() > offload_limit))) {
                                try {
                                    if (stream) stream->retain_for_replay();
                                    size_t at = 0;
                                    const Json saved = shgrep::save_output_artifact(context, [&](std::string& piece) {
                                        if (stream) return stream->next(piece);
                                        const std::string& text = output->string();
                                        if (at == text.size()) return false;
                                        const size_t count = std::min<size_t>(text.size() - at, size_t{1} << 20);
                                        piece.assign(text, at, count);
                                        at += count;
                                        return true;
                                    }, check);
                                    // The saved file is named relative to the first root when it lies below it: an absolute
                                    // Windows path costs about three times the tokens, twice per offloaded result (research 04).
                                    std::string shown_path = saved.get("path")->string();
                                    if (!context.allowed_roots.empty()) {
                                        const std::filesystem::path saved_path(std::u8string(
                                            reinterpret_cast<const char8_t*>(shown_path.data()), shown_path.size()));
                                        const auto relative = saved_path.lexically_normal().lexically_relative(
                                            std::filesystem::absolute(context.allowed_roots.front()).lexically_normal());
                                        if (!relative.empty() && *relative.begin() != std::filesystem::path("..")) {
                                            const auto text = relative.generic_u8string();
                                            shown_path.assign(reinterpret_cast<const char*>(text.data()), text.size());
                                        }
                                    }
                                    const Json read_arguments = Json::Object{{"path", shown_path},
                                        {"offload_output", false}, {"operation", "text"}, {"offset", 1}, {"limit", 100}};
                                    std::string preview = saved.get("preview")->string() +
                                        "\n[Complete text output saved: " + shown_path +
                                        " | " + std::to_string(saved.get("bytes")->integer()) + " bytes]\n" +
                                        "Read with read_file " + read_arguments.dump() + "\n";
                                    std::get<Json::Object>(result.value)["text"] = std::move(preview);
                                    read_evidence.clear();  // the saved file, not this text, holds the lines read
                                    stream.reset();
                                } catch (const std::exception& e) {
                                    if (stream) stream->rewind();
                                    check();
                                    if (stream && !uncapped)
                                        throw std::runtime_error(std::string("output offloading failed: ") + e.what() +
                                            "; the complete output cannot fit this response limit; retry with offload_output=false and a narrower query");
                                    notice += std::string(notice.empty() ? "" : "\n") +
                                        "[warning: output offloading failed; returning complete output inline: " + e.what() + "]\n";
                                }
                            }
                            // Codex's compact view shows only the last lines of a result, so the call line ends the
                            // response as the final text block; the result itself keeps its exact shape.
                            if (!call_line.empty())
                                notice += std::string(notice.empty() || notice.ends_with('\n') ? "" : "\n") + call_line;
                            if (stream) send_stream(id, *stream, notice, check);
                            else send_line(tool_response(id, result, max_bytes, uncapped, notice, check,
                                                         tool_name == "repl" && offload_output, preview_bytes, compiled_preview,
                                                         code_truncation, hybrid ? nullptr : tool_arguments.get("calls"),
                                                         read_evidence.empty() ? nullptr : &read_evidence));
                        }
                        error_repeats.succeeded(tool_name);
                        logs.write(partial_timeout ? LogLevel::warning : LogLevel::info,
                                   partial_timeout ? "Response sent with partial results after timeout" : "Response sent",
                                   tool_name, key, elapsed_ms());
                    } catch (const std::exception& e) {
                        // Log the full diagnostic as well as the size-limited MCP error response.
                        const std::string_view reason(e.what());
                        const bool cancelled = flag->load();
                        const bool timed_out = reason.find("timed out") != std::string_view::npos;
                        logs.write(cancelled || timed_out ? LogLevel::warning : LogLevel::error,
                                   cancelled ? "Tool call cancelled" : timed_out ? "Tool call timed out" :
                                   "Tool call failed; diagnostic returned to client", tool_name, key, elapsed_ms());
                        const auto* compiler_failure = dynamic_cast<const shgrep::ReplCompilerFailure*>(&e);
                        std::string message(e.what());
                        const std::string_view first_line = std::string_view(message).substr(0, message.find('\n'));
                        if (tool_name == "repl" && !context.allowed_roots.empty() &&
                            (first_line.ends_with(": not found") || first_line.ends_with(": No such file or directory"))) {
                            const auto root = context.allowed_roots.front().generic_u8string();
                            message += "\nFirst configured root: " + std::string(root.begin(), root.end());
                        }
                        if (completed_writes) message += "\nThe write operation completed; any applied changes remain in place.";
                        if (!cancelled && !timed_out) message += error_repeats.failed(tool_name, message, context.code_mode);
                        const shgrep::Json* structured_content = nullptr;
                        if (const auto* warming = dynamic_cast<const shgrep::IndexWarmingFailure*>(&e))
                            structured_content = &warming->details;
                        else if (const auto* lookup = dynamic_cast<const shgrep::SymbolLookupFailure*>(&e))
                            structured_content = &lookup->details;
                        // As on success, the call line is the final text block; a tight budget drops it before the message.
                        // Encoding can fail after the success path already appended it.
                        if (!call_line.empty() && !notice.ends_with(call_line))
                            notice += std::string(notice.empty() || notice.ends_with('\n') ? "" : "\n") + call_line;
                        const bool usage = dynamic_cast<const shgrep::UsageError*>(&e) != nullptr;
                        send(tool_error_response(id, message, max_bytes, uncapped, notice, structured_content, usage,
                                                 tool_name == "repl"));
                        if (compiler_failure)
                            std::fprintf(stderr, "shgrep: REPL compiler failure (request %s)\n%s\n", key.c_str(), e.what());
                        logs.write(cancelled || timed_out ? LogLevel::warning : LogLevel::error,
                                   compiler_failure ? reason : std::string_view(message), tool_name, key);
                    }
#if defined(_WIN32)
                    if (has_result) {
                        try {
                            const bool accepted = log_queue.push([&, value = std::move(result), tool_name, key] {
                                logs.write_payload(LogLevel::info, "Backend result (before response paging)", value, tool_name, key);
                            }, 4);
                            if (!accepted) logs.write(LogLevel::warning, "Payload log queue full", tool_name, key);
                        } catch (const std::exception& error) {
                            logs.write(LogLevel::warning, error.what(), tool_name, key);
                        }
                    }
#else
                    (void)has_result;
#endif
                };
                    if (!tool_queue.push(std::move(run_call), max_queued_tool_calls, queue_deadline, flag,
                                         std::move(expire_call)))
                        throw std::runtime_error("tool queue full");
                } catch (...) {
                    logs.write(LogLevel::error, "Could not schedule or retain the tool worker", tool_name, key);
                    std::lock_guard lock(active_mutex);
                    active.erase(key);
                    throw;
                }
            } else send_error(id, -32601, "method not found");
        } catch (const std::exception& e) {
            send_error(id, -32602, e.what());
        }
    }
    logs.write(LogLevel::info, input_wait.exiting.load()
        ? "Tray Exit requested; cancelling active tool calls"
        : "Client input closed; cancelling active tool calls");
    // Each shutdown step is timestamped in the workspace's .shgrep\index.log: Harbor boost-1 trials ended 12-42 s after
    // the agent's last turn while builtin trials ended in about 2 s, and the log is the only place that says which
    // step waited (no debugger in a container trial).
    shgrep::index_log(false, "shutdown: client input closed; cancelling active tool calls");
    {
        std::lock_guard lock(active_mutex);
        for (auto& [_, flag] : active) flag->store(true);
    }
    for (auto& worker : workers) worker.request_stop();
    for (auto& worker : workers) worker.join();
    reaper.request_stop();
    reaper.join();
#if defined(_WIN32)
    log_worker.request_stop();
    log_worker.join();
#endif
    shgrep::index_log(false, "shutdown: tool workers stopped");
    // F5: the meaning builder uses LSP sessions and logs; it stops before anything it uses is destroyed.
    shgrep::stop_meaning_index();
    shgrep::stop_language_server_warmup();
    shgrep::index_log(false, "shutdown: meaning index and language-server warm-up stopped");
    // Sessions stop here, not by static destruction: their reader and writer threads touch the Session, and tearing one
    // down after the process's statics were gone ended the server with an access violation (0xC0000005, 2026-11-22).
    shgrep::stop_all_sessions();
    // A session the warm-up started while it was being stopped is caught here; the second call returns at once when the
    // warm-up thread has already finished.
    shgrep::stop_language_server_warmup();
    shgrep::index_log(false, "shutdown: language servers stopped");
    health.wait();
    shgrep::index_log(false, "shutdown: done; the process exits next");
    logs.write(LogLevel::info, "MCP server stopped");
    return 0;
}
