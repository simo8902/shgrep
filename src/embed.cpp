#include "embed.hpp"

#if SHGREP_EMBED
#include "native_unicode.hpp"
#include "rank.hpp"
#include "repl_ipc.hpp"

#include <algorithm>
#include <charconv>
#include <cmath>
#include <filesystem>
#include <limits>
#include <mutex>
#include <optional>
#include <thread>
#include <winsock2.h>
#include <windows.h>
#endif

namespace shgrep {
#if !SHGREP_EMBED
namespace {
constexpr std::string_view no_meaning_search = "this build has no Loom meaning search; build with SHGREP_EMBED=ON";
}
bool embed_built() { return false; }
std::string require_loom(EmbedClock::time_point, const std::shared_ptr<std::atomic_bool>&) { return {}; }
bool embedder_ready() { return false; }
std::string embedder_state() { return "off (portable build)"; }
size_t embed_dimensions() { return 0; }
std::string embed_model_identity() { return {}; }
std::vector<float> embed_query(std::string_view, EmbedClock::time_point, const std::shared_ptr<std::atomic_bool>&) {
    throw EmbedFailure(std::string(no_meaning_search));
}
std::vector<std::vector<float>> embed_documents(const std::vector<EmbedDocument>&, EmbedClock::time_point,
                                                const std::shared_ptr<std::atomic_bool>&) {
    throw EmbedFailure(std::string(no_meaning_search));
}
std::vector<double> embed_rerank(std::string_view, const std::vector<EmbedDocument>&, EmbedClock::time_point,
                                const std::shared_ptr<std::atomic_bool>&) {
    throw EmbedFailure(std::string(no_meaning_search));
}
#else
namespace {
std::string setting(const wchar_t* name) {
    constexpr DWORD capacity = 8192;
    std::wstring value(capacity, L'\0');
    const DWORD length = GetEnvironmentVariableW(name, value.data(), capacity);
    if (!length) return {};
    if (length >= capacity) throw EmbedFailure("Loom environment setting is too long");
    value.resize(length);
    return unicode::utf8(value);
}

struct LoomConfig {
    // Without SHGREP_LOOM_PORT each shgrep runs its own Loom: on `port` when it is free, else on a free random port.
    // With it (pinned) shgrep uses the server on that port, starting one there only when none answers.
    uint32_t port = 8080;
    bool pinned = false;
    std::string model = "embeddinggemma-2";
    std::string revision;
    std::wstring executable = LR"(D:\models\loom\.venv\Scripts\loom-serve.exe)";
    std::wstring package = LR"(D:\models\loom\unsloth-embeddinggemma-2-loom-fp8-batch\model.json)";
    std::string query_prefix = "task: code retrieval | query: ";
    std::string doc_prefix;
    bool titled = true;
};

const LoomConfig& config() {
    static const LoomConfig settings = [] {
        LoomConfig c;
        if (const auto text = setting(L"SHGREP_LOOM_PORT"); !text.empty()) {
            const auto result = std::from_chars(text.data(), text.data() + text.size(), c.port);
            if (result.ec != std::errc{} || result.ptr != text.data() + text.size() || c.port == 0 || c.port > 65535)
                throw EmbedFailure("SHGREP_LOOM_PORT must be 1-65535");
            c.pinned = true;
        }
        if (auto model = setting(L"SHGREP_LOOM_MODEL"); !model.empty()) c.model = std::move(model);
        c.revision = setting(L"SHGREP_LOOM_MODEL_REVISION");
        if (const auto exe = setting(L"SHGREP_LOOM_EXE"); !exe.empty()) c.executable = unicode::wide(exe);
        if (const auto card = setting(L"SHGREP_LOOM_PACKAGE"); !card.empty()) c.package = unicode::wide(card);
        const auto family = setting(L"SHGREP_EMBED_PROMPTS");
        if (family == "jina-code") {
            c.query_prefix = "Find the most relevant code snippet given the following query:\n";
            c.doc_prefix = "Candidate code snippet:\n";
            c.titled = false;
        } else if (family == "none") {
            c.query_prefix.clear();
            c.titled = false;
        } else if (!family.empty() && family != "gemma") {
            throw EmbedFailure("SHGREP_EMBED_PROMPTS must be gemma, jina-code or none");
        }
        if (auto prefix = setting(L"SHGREP_EMBED_QUERY_PREFIX"); !prefix.empty()) c.query_prefix = std::move(prefix);
        if (auto prefix = setting(L"SHGREP_EMBED_DOC_PREFIX"); !prefix.empty()) {
            c.doc_prefix = std::move(prefix);
            c.titled = false;
        }
        return c;
    }();
    return settings;
}

struct EmbedState {
    std::mutex mutex;
    size_t dimensions = 0;
    std::string identity, ready, error;
};

EmbedState& state() {
    static EmbedState current;
    return current;
}

using Cancelled = std::shared_ptr<std::atomic_bool>;

Json call_loom(const LoomConfig& c, uint32_t port, const wchar_t* path, const std::string* body,
               EmbedClock::time_point deadline, const Cancelled& cancelled) {
    int status = 0;
    auto response = request_loopback_json(port, path, body, deadline, cancelled, status);
    if (!response)
        throw EmbedFailure("Loom at 127.0.0.1:" + std::to_string(port) + ": " + response.error().message);
    if (status != 200)
        throw EmbedFailure(std::string("Loom ") + (body ? "/v1/embeddings" : "/v1/status") +
                           " returned HTTP " + std::to_string(status) + " for model " + c.model);
    try {
        return Json::parse(*response);
    } catch (const std::exception&) {
        throw EmbedFailure("Loom returned invalid JSON");
    }
}

std::string text(const Json& value, const char* field) {
    const Json* found = value.get(field);
    return found && std::holds_alternative<std::string>(found->value) ? found->string() : std::string{};
}

std::string require_gpu(const Json& status) {
    const Json* server = status.get("server");
    const Json* resources = server ? server->get("resources") : nullptr;
    const Json* devices = resources ? resources->get("devices") : nullptr;
    const auto* rows = devices ? std::get_if<Json::Array>(&devices->value) : nullptr;
    if (!rows || rows->size() != 1 || text(rows->front(), "driver") != "amd" ||
        text(rows->front(), "backend") != "libamdf")
        throw EmbedFailure("Loom must report one native AMD GPU; start loom-serve with --device=amdgpu");
    return text(rows->front(), "name");
}

using repl_ipc::Handle;

// The Loom server this process started; closing its job ends only that server. start and reap run under the startup
// mutex; port and ready are also read without it on the fast path.
struct LoomProcess {
    Handle process, job;
    std::atomic<uint32_t> port{0};
    std::atomic_bool ready{false};  // its model answered ready once: a later exit is restarted, not reported

    void start(const LoomConfig& c, uint32_t listen) {
        for (const auto* path : {&c.executable, &c.package}) {
            std::error_code error;
            if (!std::filesystem::path(*path).is_absolute() || !std::filesystem::is_regular_file(*path, error))
                throw EmbedFailure("Loom needs an absolute executable and model card; file unavailable: " + unicode::utf8(*path));
        }
        std::wstring command = L"\"" + c.executable + L"\" --model=\"" + c.package + L"\" --device=amdgpu"
            L" --listen=127.0.0.1:" + std::to_wstring(listen);
        Handle new_job(CreateJobObjectW(nullptr, nullptr));
        JOBOBJECT_EXTENDED_LIMIT_INFORMATION limits{};
        limits.BasicLimitInformation.LimitFlags = JOB_OBJECT_LIMIT_KILL_ON_JOB_CLOSE;
        if (!new_job.value || !SetInformationJobObject(new_job.value, JobObjectExtendedLimitInformation, &limits, sizeof(limits)))
            throw EmbedFailure("cannot create the Loom process job (Windows error " + std::to_string(GetLastError()) + ")");
        STARTUPINFOW startup{};
        startup.cb = sizeof(startup);
        PROCESS_INFORMATION launched{};
        if (!CreateProcessW(c.executable.c_str(), command.data(), nullptr, nullptr, FALSE,
                            CREATE_SUSPENDED | CREATE_NO_WINDOW, nullptr,
                            std::filesystem::path(c.executable).parent_path().c_str(), &startup, &launched))
            throw EmbedFailure("cannot start loom-serve (Windows error " + std::to_string(GetLastError()) + ")");
        Handle new_process(launched.hProcess), thread(launched.hThread);
        if (!AssignProcessToJobObject(new_job.value, new_process.value) || ResumeThread(thread.value) == DWORD(-1)) {
            const auto code = GetLastError();
            TerminateProcess(new_process.value, 1);
            throw EmbedFailure("cannot run loom-serve in its job (Windows error " + std::to_string(code) + ")");
        }
        process = std::move(new_process);
        job = std::move(new_job);
        ready.store(false);
        port.store(listen);
    }

    // The exit code once the started server has exited, with its handles closed; nothing while it runs or when none
    // was started.
    std::optional<DWORD> reap() {
        if (!process.value || WaitForSingleObject(process.value, 0) != WAIT_OBJECT_0) return std::nullopt;
        DWORD code = 0;
        GetExitCodeProcess(process.value, &code);
        job.reset();
        process.reset();
        port.store(0);
        return code;
    }
};

// Binds 127.0.0.1:port exclusively and returns the bound port (port 0: a free one the system picks), or 0 when the
// port is taken. An exclusive bind fails while any socket holds the address, also one bound with SO_REUSEADDR:
// loom-serve binds that way, and a second loom-serve on a taken port starts and shares it (seen: two on 8080).
uint32_t bind_loopback(uint32_t port) {
    static const int started = [] {
        WSADATA data;
        return WSAStartup(MAKEWORD(2, 2), &data);
    }();
    if (started != 0) throw EmbedFailure("cannot start Winsock to choose a Loom port (error " + std::to_string(started) + ")");
    const SOCKET probe = socket(AF_INET, SOCK_STREAM, IPPROTO_TCP);
    if (probe == INVALID_SOCKET)
        throw EmbedFailure("cannot open a socket to choose a Loom port (Winsock error " + std::to_string(WSAGetLastError()) + ")");
    struct CloseSocket {
        SOCKET socket;
        ~CloseSocket() { closesocket(socket); }
    } close{probe};
    const BOOL exclusive = TRUE;
    if (setsockopt(probe, SOL_SOCKET, SO_EXCLUSIVEADDRUSE, reinterpret_cast<const char*>(&exclusive), sizeof(exclusive)) != 0)
        throw EmbedFailure("cannot probe a Loom port (Winsock error " + std::to_string(WSAGetLastError()) + ")");
    sockaddr_in address{};
    address.sin_family = AF_INET;
    address.sin_addr.s_addr = htonl(INADDR_LOOPBACK);
    address.sin_port = htons(static_cast<u_short>(port));
    if (bind(probe, reinterpret_cast<const sockaddr*>(&address), sizeof(address)) != 0) {
        const int error = WSAGetLastError();
        if (port != 0 && (error == WSAEADDRINUSE || error == WSAEACCES)) return 0;
        throw EmbedFailure("cannot bind a loopback port for Loom (Winsock error " + std::to_string(error) + ")");
    }
    int size = sizeof(address);
    if (getsockname(probe, reinterpret_cast<sockaddr*>(&address), &size) != 0)
        throw EmbedFailure("cannot read the chosen Loom port (Winsock error " + std::to_string(WSAGetLastError()) + ")");
    return ntohs(address.sin_port);
}

std::optional<Json> loom_status(uint32_t port, EmbedClock::time_point deadline, const Cancelled& cancelled) {
    int status = 0;
    const auto response = request_loopback_json(port, L"/v1/status", nullptr,
        std::min(deadline, EmbedClock::now() + std::chrono::milliseconds(750)), cancelled, status);
    if (!response) {
        if (response.error().unreachable) return std::nullopt;
        throw EmbedFailure("Loom status request failed: " + response.error().message);
    }
    if (status != 200)
        throw EmbedFailure("Loom /v1/status returned HTTP " + std::to_string(status) + " on port " + std::to_string(port));
    try { return Json::parse(*response); }
    catch (const std::exception&) { throw EmbedFailure("Loom returned invalid status JSON"); }
}

std::optional<std::string> ready_model(const LoomConfig& c, uint32_t port, const Json& status) {
    auto device = require_gpu(status);
    const Json* data = status.get("data");
    if (data && std::holds_alternative<Json::Array>(data->value)) {
        for (const auto& model : data->array()) {
            if (text(model, "id") != c.model) continue;
            const Json* loom = model.get("loom");
            const auto registration = loom ? text(*loom, "registration") : std::string{};
            if (registration == "ready") return device;
            if (registration == "failed") {
                const Json* error = loom->get("error");
                throw EmbedFailure("Loom failed to load " + c.model + (error ? ": " + text(*error, "message") : ""));
            }
            return std::nullopt;
        }
    }
    throw EmbedFailure("Loom on port " + std::to_string(port) + " does not serve " + c.model);
}

void check_startup(EmbedClock::time_point deadline, const Cancelled& cancelled) {
    if (cancelled && cancelled->load()) throw EmbedFailure("Loom startup wait cancelled");
    if (EmbedClock::now() >= deadline) throw EmbedFailure("timed out waiting for the Loom model");
}

struct LoomReady {
    std::string device;
    uint32_t port;
};

// CONTRACT: unpinned (no SHGREP_LOOM_PORT), every shgrep process uses only the Loom server it started: on the default
//   port when that is free, else on a free random port. A server another process started is never shared, because
//   its owner's exit kills it (KILL_ON_JOB_CLOSE). Pinned, the server on that port is used whoever started it.
LoomReady ensure_loom(const LoomConfig& c, EmbedClock::time_point deadline, const Cancelled& cancelled) {
    deadline = std::min(deadline, EmbedClock::now() + std::chrono::minutes(2));
    static LoomProcess owned;
    const auto ready_on = [&](uint32_t port, const Json& status) -> std::optional<LoomReady> {
        auto device = ready_model(c, port, status);
        if (!device) return std::nullopt;
        if (port == owned.port.load()) owned.ready.store(true);
        return LoomReady{std::move(*device), port};
    };
    if (const uint32_t port = c.pinned ? c.port : owned.port.load())
        if (const auto status = loom_status(port, deadline, cancelled))
            if (auto ready = ready_on(port, *status)) return std::move(*ready);

    // One startup at a time across shgrep processes and this process's threads (a named mutex has one owning thread),
    // so two instances never choose the same free port. Released once the port has a live server, so another startup
    // does not wait for this model to load.
    Handle startup(CreateMutexW(nullptr, FALSE, L"Local\\shgrep-loom-startup"));
    if (!startup.value) throw EmbedFailure("cannot coordinate Loom startup");
    struct StartupLock {
        HANDLE mutex;
        bool held = false;
        ~StartupLock() { release(); }
        void release() {
            if (held) ReleaseMutex(mutex);
            held = false;
        }
    } lock{startup.value};
    const auto acquire = [&] {
        while (!lock.held) {
            check_startup(deadline, cancelled);
            const DWORD wait = WaitForSingleObject(startup.value, 50);
            if (wait == WAIT_OBJECT_0 || wait == WAIT_ABANDONED) lock.held = true;
            else if (wait != WAIT_TIMEOUT) throw EmbedFailure("cannot wait for Loom startup");
        }
    };
    acquire();
    bool server_seen = false;
    for (;;) {
        check_startup(deadline, cancelled);
        const uint32_t port = c.pinned ? c.port : owned.port.load();
        std::optional<Json> status;
        if (port) status = loom_status(port, deadline, cancelled);
        if (status) {
            server_seen = true;
            lock.release();
            if (auto ready = ready_on(port, *status)) return std::move(*ready);
        } else {
            acquire();
            const bool was_ready = owned.ready.load();
            if (const auto code = owned.reap(); code && !was_ready)
                throw EmbedFailure("loom-serve exited with code " + std::to_string(*code) + " before its model became ready");
            // A pinned port another process served stays theirs: wait for it rather than start a second server there.
            if (!owned.process.value && !(c.pinned && server_seen)) {
                uint32_t listen = c.pinned ? c.port : bind_loopback(c.port);
                if (!listen) listen = bind_loopback(0);
                owned.start(c, listen);
            }
        }
        std::this_thread::sleep_for(std::chrono::milliseconds(100));
    }
}

std::vector<std::vector<float>> decode_vectors(const Json& response, size_t count) {
    const Json* data = response.get("data");
    const auto* rows = data ? std::get_if<Json::Array>(&data->value) : nullptr;
    if (!rows || rows->size() != count) throw EmbedFailure("Loom returned the wrong number of embeddings");
    std::vector<std::vector<float>> vectors(count);
    size_t width = 0;
    for (const auto& row : *rows) {
        const Json* index = row.get("index");
        const Json* embedding = row.get("embedding");
        const auto* at = index ? std::get_if<int64_t>(&index->value) : nullptr;
        const auto* values = embedding ? std::get_if<Json::Array>(&embedding->value) : nullptr;
        if (!at || *at < 0 || static_cast<size_t>(*at) >= count || !vectors[static_cast<size_t>(*at)].empty())
            throw EmbedFailure("Loom returned an invalid or duplicate embedding index");
        if (!values || values->empty() || values->size() > 4096 || (width && values->size() != width))
            throw EmbedFailure("Loom returned invalid embedding dimensions");
        width = values->size();
        auto& vector = vectors[static_cast<size_t>(*at)];
        vector.reserve(width);
        double norm = 0;
        for (const auto& value : *values) {
            double component;
            if (const auto* real = std::get_if<double>(&value.value)) component = *real;
            else if (const auto* whole = std::get_if<int64_t>(&value.value)) component = static_cast<double>(*whole);
            else throw EmbedFailure("Loom returned a nonnumeric embedding component");
            if (!std::isfinite(component) || std::abs(component) > std::numeric_limits<float>::max())
                throw EmbedFailure("Loom returned an invalid embedding component");
            const auto as_float = static_cast<float>(component);
            vector.push_back(as_float);
            norm += static_cast<double>(as_float) * as_float;
        }
        if (norm == 0) throw EmbedFailure("Loom returned a zero embedding");
        const double length = std::sqrt(norm);
        for (auto& component : vector) component = static_cast<float>(component / length);
    }
    return vectors;
}

std::vector<std::vector<float>> embed(const std::vector<std::string>& texts, EmbedClock::time_point deadline,
                                      const Cancelled& cancelled) {
    if (texts.empty()) return {};
    auto& current = state();
    try {
        const auto& c = config();
        const LoomReady loom = ensure_loom(c, deadline, cancelled);
        std::vector<std::vector<float>> vectors;
        vectors.reserve(texts.size());
        for (size_t next = 0; next < texts.size();) {
            // The deployed encoder caps total tokens. Bound UTF-8 bytes conservatively before server tokenization.
            constexpr size_t max_bytes = 6000;
            constexpr size_t max_rows = 16;
            Json::Array input;
            size_t bytes = 0;
            while (next < texts.size() && input.size() < max_rows) {
                const auto& item = texts[next];
                if (item.size() > max_bytes - 2)
                    throw EmbedFailure("a Loom embedding input exceeds 5998 UTF-8 bytes");
                if (bytes + item.size() + 2 > max_bytes) break;
                bytes += item.size() + 2;
                input.emplace_back(item);
                ++next;
            }
            const auto count = input.size();
            const auto body = Json(Json::Object{{"model", c.model}, {"input", std::move(input)}}).dump();
            auto rows = decode_vectors(call_loom(c, loom.port, L"/v1/embeddings", &body, deadline, cancelled), count);
            if (!vectors.empty() && vectors.front().size() != rows.front().size())
                throw EmbedFailure("Loom changed embedding dimensions between batches");
            for (auto& row : rows) vectors.push_back(std::move(row));
        }
        const size_t width = vectors.front().size();
        std::lock_guard lock(current.mutex);
        if (current.dimensions && current.dimensions != width)
            throw EmbedFailure("Loom changed embedding dimensions; restart shgrep with the intended model");
        current.dimensions = width;
        current.error.clear();
        current.ready = "Loom " + loom.device + " on port " + std::to_string(loom.port) + ", " + c.model + ", " + std::to_string(width) + " dimensions";
        if (!c.revision.empty())
            current.identity = Json(Json::Array{"loom", c.model, c.revision, static_cast<int64_t>(width),
                                                c.query_prefix, c.doc_prefix, c.titled}).dump();
        return vectors;
    } catch (const EmbedFailure& error) {
        std::lock_guard lock(current.mutex);
        current.error = error.what();
        throw;
    }
}
} // namespace

bool embed_built() { return true; }

// Every tool call passes this gate: Loom down, misconfigured or without its model ready stops the call with the reason.
std::string require_loom(EmbedClock::time_point deadline, const std::shared_ptr<std::atomic_bool>& cancelled) {
    auto& current = state();
    try {
        std::string device = ensure_loom(config(), deadline, cancelled).device;
        {
            std::lock_guard lock(current.mutex);
            current.error.clear();  // Loom answered with its model ready.
        }
        return device;
    } catch (const EmbedFailure& error) {
        if (cancelled && cancelled->load()) throw;
        const std::string reason = error.what();
        {
            std::lock_guard lock(current.mutex);
            current.error = reason;
        }
        throw EmbedFailure("shgrep stopped: Loom is not working. Reason: " + reason +
                           "\nFix: shgrep starts its own loom-serve (SHGREP_LOOM_EXE, SHGREP_LOOM_PACKAGE); fix the "
                           "reason and retry, or set SHGREP_LOOM_PORT to use a server you started. shgrep does not "
                           "fall back to keyword-only results.");
    }
}

bool embedder_ready() {
    auto& current = state();
    std::lock_guard lock(current.mutex);
    return current.dimensions != 0 && current.error.empty();
}

std::string embedder_state() {
    auto& current = state();
    std::lock_guard lock(current.mutex);
    if (!current.error.empty()) return "failed: " + current.error;
    return current.ready.empty() ? "waiting for Loom" : "ready: " + current.ready;
}

size_t embed_dimensions() {
    auto& current = state();
    std::lock_guard lock(current.mutex);
    return current.dimensions;
}

std::string embed_model_identity() {
    auto& current = state();
    std::lock_guard lock(current.mutex);
    return current.identity;
}

std::vector<float> embed_query(std::string_view question, EmbedClock::time_point deadline, const Cancelled& cancelled) {
    auto rows = embed({config().query_prefix + std::string(question)}, deadline, cancelled);
    return std::move(rows.front());
}

static void append_documents(std::vector<std::string>& texts, const std::vector<EmbedDocument>& documents) {
    const auto& c = config();
    texts.reserve(texts.size() + documents.size());
    for (const auto& document : documents) {
        if (c.titled)
            texts.push_back("title: " + std::string(document.title) + " | text: " + std::string(document.text));
        else
            texts.push_back(c.doc_prefix + std::string(document.title) + "\n" + std::string(document.text));
    }
}

std::vector<std::vector<float>> embed_documents(const std::vector<EmbedDocument>& documents,
                                                EmbedClock::time_point deadline, const Cancelled& cancelled) {
    std::vector<std::string> texts;
    append_documents(texts, documents);
    return embed(texts, deadline, cancelled);
}

std::vector<double> embed_rerank(std::string_view question, const std::vector<EmbedDocument>& documents,
                                EmbedClock::time_point deadline, const Cancelled& cancelled) {
    std::vector<std::string> texts{config().query_prefix + std::string(question)};
    append_documents(texts, documents);
    auto vectors = embed(texts, deadline, cancelled);
    const auto& query = vectors.front();
    std::vector<double> scores;
    scores.reserve(documents.size());
    for (size_t i = 1; i < vectors.size(); ++i) {
        double score = 0;
        for (size_t d = 0; d < query.size(); ++d) score += static_cast<double>(query[d]) * vectors[i][d];
        scores.push_back(std::clamp(score, -1.0, 1.0));
    }
    return scores;
}
#endif
}
