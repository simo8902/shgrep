#include "repl.hpp"
#include "repl_compiler_api.hpp"
#include "repl_ipc.hpp"
#include "repl_cpp.hpp"
#include "repl_headers_vfs.hpp"
#if defined(_WIN32)
#include "repl_coff_jit.hpp"
#endif
#include "repl_prelude.hpp"
#include <clang/AST/ASTContext.h>
#include <clang/AST/Decl.h>
#include <clang/AST/DeclTemplate.h>
#include <clang/AST/PrettyPrinter.h>
#include <clang/AST/Type.h>
#include <clang/Basic/SourceManager.h>
#include <clang/Basic/Stack.h>
#include <clang/Frontend/CompilerInstance.h>
#include <clang/Frontend/FrontendActions.h>
#include <clang/Lex/Lexer.h>
#include <clang/Lex/PreprocessorOptions.h>
#include <clang/Tooling/Inclusions/StandardLibrary.h>
#include <cling/Interpreter/Interpreter.h>
#include <cling/Interpreter/JITConfiguration.h>
#include <cling/Interpreter/RuntimeOptions.h>
#include <cling/Interpreter/Value.h>
#include <cling/Utils/SourceNormalization.h>
#include <llvm/ExecutionEngine/Orc/LLJIT.h>
#include <llvm/Support/TargetSelect.h>
#include <llvm/Support/Process.h>
#include <llvm/Support/VersionTuple.h>
#if defined(_WIN32)
#include <llvm/WindowsDriver/MSVCPaths.h>
#endif
#if defined(__linux__)
#include <llvm/ExecutionEngine/Orc/AbsoluteSymbols.h>
#include <llvm/ExecutionEngine/Orc/ExecutionUtils.h>
#include <llvm/ExecutionEngine/Orc/JITTargetMachineBuilder.h>
#include <llvm/Support/PrettyStackTrace.h>
#include <llvm/Support/Signals.h>
#include <llvm/Support/MemoryBuffer.h>
#include <dlfcn.h>
#include <linux/audit.h>
#include <linux/filter.h>
#include <linux/seccomp.h>
#include <sys/prctl.h>
#include <sys/syscall.h>
#include <cstddef>
#endif
#include <llvm/Support/raw_ostream.h>
#include <algorithm>
#include <atomic>
#include <cstdio>
#include <cstdlib>
#include <cstring>
#include <fcntl.h>
#include <filesystem>
#include <fstream>
#if defined(_WIN32)
#include <io.h>
#else
#include <cerrno>
#include <cstdlib>
#include <poll.h>
#include <sys/eventfd.h>
#include <sys/file.h>
#include <sys/ioctl.h>
#include <sys/resource.h>
#include <pthread.h>
#include <unistd.h>
#endif
#include <iostream>
#include <iterator>
#include <limits>
#include <map>
#include <memory>
#include <mutex>
#include <optional>
#include <set>
#include <string_view>
#include <system_error>
#include <thread>
#include <vector>

#if defined(__linux__)
// Force-link emulated TLS even when the compiler runtime is a static archive.
extern "C" void* __emutls_get_address(void*);
#endif

namespace {
using J = shgrep::Json;
using shgrep::cpp::CellResultKind;
using shgrep::repl_ipc::Handle;
Handle channel_in, channel_out;
shgrep::repl_ipc::Reader channel_reader;
std::mutex channel_mutex;
std::atomic_bool cell_active = false;
cling::Interpreter* interpreter = nullptr;
using CellEncoder = const char* (*)(const void*, CellResultKind, size_t*);
CellEncoder encode_cell = nullptr;
void (*flush_cell)() = nullptr;
void startup_phase(const char* phase) {
    shgrep::repl_ipc::write(channel_out.value, J::Object{{"kind", "startup"}, {"phase", phase}});
}
void cell_phase(const char* phase) {
    shgrep::repl_ipc::write(channel_out.value, J::Object{{"kind", "cell_phase"}, {"phase", phase}});
}
void report_cell_phase(const char* phase) {
    if (!cell_active.load()) return;
    std::lock_guard lock(channel_mutex);
    if (cell_active.load()) cell_phase(phase);
}

#if defined(_WIN32)
// JIT memory could not be committed. JITLink has no way to fail that step, so the worker reports and exits.
[[noreturn]] void jit_memory_failure(const char* message) noexcept {
    try {
        std::lock_guard lock(channel_mutex);
        shgrep::repl_ipc::write(channel_out.value, J::Object{{"kind", "fatal"}, {"ok", false}, {"error", message}});
    } catch (...) {
        // The parent still sees the worker exit with code 1.
    }
    std::_Exit(1);
}

// A C++ exception that left a cell statement is that cell's error. The session and its declarations stay; the
// cell's later statements did not run.
void throw_cell_failure() {
    auto failure = shgrep::coff_jit::take_cell_failure();
    if (!failure) return;
    using shgrep::coff_jit::FailureKind;
    const auto details = [&] { return failure->details.empty() ? J(J::Object{}) : J::parse(failure->details); };
    if (failure->kind == FailureKind::index_warming)
        throw shgrep::cpp::IndexWarmingError(failure->message, details());
    if (failure->kind == FailureKind::symbol_lookup)
        throw shgrep::cpp::SymbolLookupError(failure->message, details());
    if (failure->kind == FailureKind::unknown || failure->type.empty()) throw std::runtime_error(failure->message);
    std::string type = failure->type;
    for (const std::string_view prefix : {"class ", "struct "})
        if (type.starts_with(prefix)) type.erase(0, prefix.size());
    throw std::runtime_error("C++ cell threw " + type + ": " + failure->message);
}
#endif

// Cling's DefinitionShadower moves each cell's top-level declarations into an inline namespace __cling_N5<n> and
// removes a redefined name's older declarations from the translation unit's lookup. A declaration is saved when that
// lookup still finds it.
bool cling_shadow_namespace(const clang::Decl* declaration) {
    const auto* space = llvm::dyn_cast<clang::NamespaceDecl>(declaration);
    return space && space->isInline() && space->getName().starts_with("__cling_N5");
}

std::string saved_declarations() {
    std::map<std::string, std::string> names;
    auto& context = interpreter->getCI()->getASTContext();
    const auto& sources = context.getSourceManager();
    auto* unit = context.getTranslationUnitDecl();
    clang::PrintingPolicy policy(context.getLangOpts());
    policy.SuppressInlineNamespace = llvm::to_underlying(clang::PrintingPolicy::SuppressInlineNamespaceMode::All);
    const auto record = [&](const clang::NamedDecl* named) {
        if (named->isImplicit() || named->getNameAsString().empty()) return;
        const auto location = sources.getPresumedLoc(named->getLocation());
        if (!location.isValid() || !std::string_view(location.getFilename()).starts_with("shgrep_cell_")) return;
        const auto visible = unit->lookup(named->getDeclName());
        if (std::find(visible.begin(), visible.end(), named) == visible.end()) return;  // shadowed by a later cell
        std::string name;
        llvm::raw_string_ostream stream(name);
        named->printQualifiedName(stream, policy);
        const auto* value = llvm::dyn_cast<clang::ValueDecl>(named);
        names[name] = value ? value->getType().getAsString(policy) : "type or namespace";
    };
    for (const auto* declaration : unit->decls()) {
        if (cling_shadow_namespace(declaration)) {
            for (const auto* member : llvm::cast<clang::NamespaceDecl>(declaration)->decls())
                if (const auto* named = llvm::dyn_cast<clang::NamedDecl>(member)) record(named);
        } else if (const auto* named = llvm::dyn_cast<clang::NamedDecl>(declaration)) {
            record(named);
        }
    }
    if (names.empty()) return "No persisted C++ declarations.";
    std::string text;
    for (const auto& [name, type] : names) text += name + ": " + type + "\n";
    return text;
}
// SAFETY: native cells write to a pipe that a drain thread empties into memory, keeping at most max_frame / 2
//   (128 MiB) and counting and discarding the rest. A noisy cell therefore never fills a disk or blocks on a full
//   pipe, and take() reports the overflow, as the limit was before.
class Output {
#if defined(_WIN32)
    static constexpr size_t limit = shgrep::repl_ipc::max_frame / 2;
    Handle read_;
    std::thread drain_;
    std::atomic_bool paused_{false};
    std::mutex mutex_;
    std::string text_;   // captured since reset(); mutex_
    bool over_ = false;  // more than `limit` arrived since reset(); mutex_

    void keep(const char* data, size_t size) {
        std::lock_guard lock(mutex_);
        const size_t room = limit - std::min(limit, text_.size());
        if (size > room) over_ = true;
        text_.append(data, std::min(size, room));
    }
    void start() {
        paused_.store(false);
        drain_ = std::thread([this] {
            std::vector<char> buffer(1u << 16);
            while (!paused_.load()) {
                DWORD got = 0;
                if (!ReadFile(read_.value, buffer.data(), static_cast<DWORD>(buffer.size()), &got, nullptr)) {
                    if (GetLastError() == ERROR_OPERATION_ABORTED) continue;  // stop() cancelled the read
                    return;
                }
                keep(buffer.data(), got);
            }
        });
    }
    // Ends the drain thread. A cancelled read consumes nothing, so every byte is either kept or still in the pipe.
    void stop() {
        if (!drain_.joinable()) return;
        paused_.store(true);
        const HANDLE thread = drain_.native_handle();
        do CancelSynchronousIo(thread);  // repeated: the thread may not have entered ReadFile yet
        while (WaitForSingleObject(thread, 10) == WAIT_TIMEOUT);
        drain_.join();
    }
    // Keeps what is in the pipe now; a writer still running cannot make this loop forever.
    void pump() {
        DWORD available = 0;
        if (!PeekNamedPipe(read_.value, nullptr, 0, nullptr, &available, nullptr)) return;
        std::vector<char> buffer(1u << 16);
        while (available) {
            DWORD got = 0;
            if (!ReadFile(read_.value, buffer.data(), std::min<DWORD>(available, static_cast<DWORD>(buffer.size())), &got, nullptr) || !got)
                return;
            keep(buffer.data(), got);
            available -= std::min(available, got);
        }
    }

public:
    Output() {
        Handle write;
        if (!CreatePipe(std::out_ptr<HANDLE>(read_), std::out_ptr<HANDLE>(write), nullptr, 1u << 20))
            throw std::runtime_error("cannot create C++ output capture");
        const int descriptor = _open_osfhandle(reinterpret_cast<intptr_t>(write.value), _O_WRONLY | _O_BINARY);
        if (descriptor < 0) throw std::runtime_error("cannot create C++ output capture");
        write.release();  // _open_osfhandle owns the handle only after success
        const bool redirected = !_dup2(descriptor, 1) && !_dup2(descriptor, 2);
        _close(descriptor);  // fds 1 and 2 hold their own duplicates
        if (!redirected) throw std::runtime_error("cannot redirect C++ worker output");
        // Native cells cannot accidentally consume the private protocol through std::cin.
        const int null_input = _open("NUL", _O_RDONLY);
        if (null_input < 0) throw std::runtime_error("cannot detach C++ worker stdin");
        const bool detached = _dup2(null_input, 0) == 0;
        _close(null_input);
        if (!detached) throw std::runtime_error("cannot detach C++ worker stdin");
        const auto capture = reinterpret_cast<HANDLE>(_get_osfhandle(1));
        if (!SetStdHandle(STD_OUTPUT_HANDLE, capture) || !SetStdHandle(STD_ERROR_HANDLE, capture) ||
            !SetStdHandle(STD_INPUT_HANDLE, reinterpret_cast<HANDLE>(_get_osfhandle(0))))
            throw std::runtime_error("cannot redirect native C++ runtime handles");
        start();
    }
    ~Output() { stop(); }  // read_ closes after the drain thread joins
    Output(const Output&) = delete;
    Output& operator=(const Output&) = delete;
    void flush() {
        std::cout.flush(); std::cerr.flush(); std::clog.flush();
        llvm::outs().flush(); llvm::errs().flush();
        if (flush_cell) flush_cell();
        fflush(nullptr);
    }
    void reset() {
        flush();
        stop();
        pump();
        {
            std::lock_guard lock(mutex_);
            text_.clear();
            over_ = false;
        }
        start();
    }
    std::string take() {
        flush();
        stop();
        pump();
        std::string text;
        bool over = false;
        {
            std::lock_guard lock(mutex_);
            text = std::move(text_);
            over = over_;
        }
        start();
        if (over) throw std::runtime_error("C++ output exceeds 128 MiB");
        return text;
    }
#else
    static constexpr size_t limit = shgrep::repl_ipc::max_frame / 2;
    Handle read_, wake_;
    std::thread drain_;
    std::atomic_bool paused_{false};
    std::mutex mutex_;
    std::string text_;
    bool over_ = false;
    std::atomic_int capture_error_{0};
    void keep(const char* data, size_t size) {
        std::lock_guard lock(mutex_);
        const auto room = limit - std::min(limit, text_.size());
        over_ = over_ || size > room;
        text_.append(data, std::min(room, size));
    }
    void start() {
        paused_.store(false);
        drain_ = std::thread([this] {
            char buffer[65536];
            pollfd descriptors[]{{read_.value, POLLIN, 0}, {wake_.value, POLLIN, 0}};
            while (!paused_.load()) {
                const int result = ::poll(descriptors, std::size(descriptors), 20);
                if (result < 0 && errno == EINTR) continue;
                if (result < 0) { capture_error_.store(errno); return; }
                if (!result) continue;
                if (paused_.load()) return;
                const auto count = ::read(read_.value, buffer, sizeof(buffer));
                if (count < 0 && (errno == EINTR || errno == EAGAIN)) continue;
                if (count <= 0) {
                    if (count < 0) capture_error_.store(errno);
                    return;
                }
                keep(buffer, static_cast<size_t>(count));
            }
        });
    }
    void stop() {
        paused_.store(true);
        if (!drain_.joinable()) return;
        uint64_t signal = 1;
        while (::write(wake_.value, &signal, sizeof(signal)) < 0 && errno == EINTR) {}
        drain_.join();
        // Clear the wake before the next drain. pump() collects any remaining stdout bytes.
        while (::read(wake_.value, &signal, sizeof(signal)) < 0 && errno == EINTR) {}
    }
    void check_capture() const {
        if (const int error = capture_error_.load())
            throw std::runtime_error("C++ output capture failed: " + std::string(std::strerror(error)));
    }
    void pump() {
        int available = 0;
        if (::ioctl(read_.value, FIONREAD, &available) < 0) {
            capture_error_.store(errno);
            return;
        }
        char buffer[65536];
        while (available > 0) {
            const auto count = ::read(read_.value, buffer,
                std::min<size_t>(sizeof(buffer), static_cast<size_t>(available)));
            if (count < 0 && errno == EINTR) continue;
            if (count <= 0) {
                if (count < 0 && errno != EAGAIN) capture_error_.store(errno);
                return;
            }
            keep(buffer, static_cast<size_t>(count));
            available -= static_cast<int>(count);
        }
    }
public:
    Output() {
        int pipes[2];
        if (::pipe2(pipes, O_CLOEXEC) != 0)
            throw std::runtime_error("cannot create C++ output capture");
        read_.reset(pipes[0]);
        Handle writer(pipes[1]);
        // Keep owned ends away from stdio, even when a caller closed stdio.
        if (read_.value < 3) read_ = shgrep::repl_ipc::duplicate(read_.value, 3);
        if (writer.value < 3) writer = shgrep::repl_ipc::duplicate(writer.value, 3);
        const int flags = ::fcntl(read_.value, F_GETFL, 0);
        if (flags < 0 || ::fcntl(read_.value, F_SETFL, flags | O_NONBLOCK) < 0 ||
            ::dup2(writer.value, STDOUT_FILENO) < 0 || ::dup2(writer.value, STDERR_FILENO) < 0)
            throw std::runtime_error("cannot redirect C++ output capture");
        Handle input(::open("/dev/null", O_RDONLY | O_CLOEXEC));
        if (input.value < 0 || ::dup2(input.value, STDIN_FILENO) < 0)
            throw std::runtime_error("cannot detach C++ worker stdin");
        wake_.reset(::eventfd(0, EFD_CLOEXEC | EFD_NONBLOCK));
        if (wake_.value < 0) throw std::runtime_error("cannot create C++ output capture wake event");
        start();
    }
    ~Output() { stop(); }
    Output(const Output&) = delete;
    Output& operator=(const Output&) = delete;
    void flush() {
        std::cout.flush(); std::cerr.flush(); std::clog.flush();
        llvm::outs().flush(); llvm::errs().flush();
        if (flush_cell) flush_cell();
        fflush(nullptr);
    }
    void reset() {
        flush();
        stop();
        pump();
        check_capture();
        {
            std::lock_guard lock(mutex_);
            text_.clear();
            over_ = false;
        }
        start();
    }
    std::string take() {
        flush();
        stop();
        pump();
        check_capture();
        std::string text;
        bool over = false;
        {
            std::lock_guard lock(mutex_);
            text = std::move(text_);
            over = over_;
        }
        start();
        if (over) throw std::runtime_error("C++ output exceeds 128 MiB");
        return text;
    }
#endif
};
std::string result_text(const cling::Value& value, J::Object& reply) {
    if (!value.hasValue()) return {};
    const auto* record = value.getType().getNonReferenceType()->getAsCXXRecordDecl();
    const bool facade = record && record->getQualifiedNameAsString() == "shgrep::cpp::Value";
    const auto* specialization = llvm::dyn_cast_or_null<clang::ClassTemplateSpecializationDecl>(record);
    const auto type_argument = [&](unsigned index) -> clang::QualType {
        if (!specialization || specialization->getTemplateArgs().size() <= index ||
            specialization->getTemplateArgs()[index].getKind() != clang::TemplateArgument::Type)
            return {};
        return specialization->getTemplateArgs()[index].getAsType();
    };
    const auto standard_argument = [&](unsigned index, const char* name) {
        const auto type = type_argument(index);
        const auto* argument = type.isNull() ? nullptr : type->getAsCXXRecordDecl();
        return argument && argument->getQualifiedNameAsString() == name;
    };
    const bool string = specialization && record->getQualifiedNameAsString() == "std::basic_string" &&
        specialization->getTemplateArgs().size() == 3 &&
        specialization->getTemplateArgs()[0].getKind() == clang::TemplateArgument::Type &&
        specialization->getTemplateArgs()[0].getAsType()->isCharType() &&
        standard_argument(1, "std::char_traits") && standard_argument(2, "std::allocator");
    bool value_vector = false;
    if (specialization && record->getQualifiedNameAsString() == "std::vector" &&
        specialization->getTemplateArgs().size() == 2 &&
        standard_argument(0, "shgrep::cpp::Value") && standard_argument(1, "std::allocator")) {
        const auto* allocator = llvm::dyn_cast<clang::ClassTemplateSpecializationDecl>(
            type_argument(1)->getAsCXXRecordDecl());
        value_vector = allocator && allocator->getTemplateArgs().size() == 1 &&
            allocator->getTemplateArgs()[0].getKind() == clang::TemplateArgument::Type &&
            allocator->getTemplateArgs()[0].getAsType().getCanonicalType() ==
                type_argument(0).getCanonicalType();
    }
    if (facade || string || value_vector) {
        if (!encode_cell) throw std::runtime_error("C++ result encoder is unavailable");
        size_t length = 0;
        const auto kind = facade ? CellResultKind::value :
            string ? CellResultKind::string : CellResultKind::value_vector;
        const char* bytes = encode_cell(value.getPtr(), kind, &length);
        if (!bytes || length > shgrep::repl_ipc::max_frame / 2)
            throw std::runtime_error("C++ result encoding failed or exceeded 128 MiB");
        J data = J::parse(std::string(bytes, length));
        if (const auto* text = std::get_if<std::string>(&data.value)) return *text;
        reply["value"] = std::move(data);
        return {};
    }
    // Cling prints the type and the value, as its prompt does: "(int) 3".
    std::string text;
    llvm::raw_string_ostream stream(text);
    value.print(stream);
    stream.flush();
    while (!text.empty() && text.back() == '\n') text.pop_back();
    return text;
}

// A cell split into its leading preprocessor block (directives with their \ continuations, and the blank and //
// comment lines between them) and the rest. The block ends after the last directive at which #if/#endif balance, so
// no conditional spans both parts; head is empty when the cell does not start with a directive.
struct CellParts {
    std::string head;
    std::string body;
    size_t body_line = 1;  // 1-based line of the cell where body starts
};

CellParts split_cell(const std::string& code) {
    size_t pos = 0, line = 1, head_end = 0, body_line = 1;
    int depth = 0;
    while (pos < code.size()) {
        const size_t eol = code.find('\n', pos);
        const size_t next = eol == std::string::npos ? code.size() : eol + 1;
        std::string_view text(code.data() + pos, (eol == std::string::npos ? code.size() : eol) - pos);
        if (!text.empty() && text.back() == '\r') text.remove_suffix(1);
        const size_t first = text.find_first_not_of(" \t");
        const std::string_view trimmed = first == std::string_view::npos ? std::string_view{} : text.substr(first);
        if (trimmed.empty() || trimmed.starts_with("//")) {
            pos = next;
            ++line;
            continue;
        }
        if (!trimmed.starts_with('#')) break;
        std::string_view name = trimmed.substr(1);
        name.remove_prefix(std::min(name.find_first_not_of(" \t"), name.size()));
        if (name.starts_with("if")) ++depth;  // #if, #ifdef, #ifndef
        else if (name.starts_with("endif")) --depth;
        if (depth < 0) break;  // unbalanced: keep the block found so far
        // A directive continues onto the next line while its line ends with a backslash.
        std::string_view rest = text;
        size_t end = next;
        ++line;
        while (!rest.empty() && rest.back() == '\\' && end < code.size()) {
            const size_t more = code.find('\n', end);
            rest = std::string_view(code.data() + end, (more == std::string::npos ? code.size() : more) - end);
            if (!rest.empty() && rest.back() == '\r') rest.remove_suffix(1);
            end = more == std::string::npos ? code.size() : more + 1;
            ++line;
        }
        pos = end;
        if (depth == 0) {
            head_end = pos;
            body_line = line;
        }
    }
    if (head_end == 0) return {{}, code, 1};
    return {code.substr(0, head_end), code.substr(head_end), body_line};
}

// A cell body split into the inputs Cling keeps at namespace scope: a declaration ends at Cling's wrap point
// (SourceNormalization.cpp getWrapPoint) or, when getWrapPoint does not recognize the leading declaration
// (`auto x = ...;`), at its top-level ';'. Running each as its own input keeps a later function definition out
// of Cling's wrapper function, where C++ forbids it. The rest is the statements, which Cling wraps as usual.
struct SplitCell {
    std::vector<std::string> declarations;
    std::string statements;
};

// The first top-level ';' of a cell whose leading declaration Cling's wrap point does not recognize
// (getWrapPoint returns 0 for `auto x = ...;`, for example): ending that declaration there keeps a function
// definition after it out of Cling's wrapper function.
size_t top_level_semicolon(const std::string& code, const clang::LangOptions& options) {
    clang::Lexer lexer(clang::SourceLocation(), options, code.c_str(), code.c_str(), code.c_str() + code.size());
    clang::Token token;
    int braces = 0, parens = 0, squares = 0;
    bool directive = false;
    for (;;) {
        lexer.LexFromRawLexer(token);
        if (token.is(clang::tok::eof)) return std::string::npos;
        if (token.isAtStartOfLine()) directive = token.is(clang::tok::hash);
        if (directive) continue;
        if (token.is(clang::tok::l_brace)) ++braces;
        else if (token.is(clang::tok::r_brace)) { if (braces) --braces; }
        else if (token.is(clang::tok::l_paren)) ++parens;
        else if (token.is(clang::tok::r_paren)) { if (parens) --parens; }
        else if (token.is(clang::tok::l_square)) ++squares;
        else if (token.is(clang::tok::r_square)) { if (squares) --squares; }
        else if (!braces && !parens && !squares && token.is(clang::tok::semi))
            return static_cast<size_t>(lexer.getBufferLocation() - code.c_str());
    }
}

SplitCell split_declarations(const std::string& code, const clang::LangOptions& options) {
    SplitCell split;
    std::string remaining = code;
    for (unsigned guard = 0; guard < 64; ++guard) {
        std::string probe = remaining;  // getWrapPoint may insert ';' after a class
        size_t wrap = cling::utils::getWrapPoint(probe, options);
        if (wrap == std::string::npos) break;
        std::string declaration;
        if (wrap == 0) {
            // A leading declaration getWrapPoint does not recognize: end it at its own ';'.
            wrap = top_level_semicolon(remaining, options);
            if (wrap == std::string::npos) break;
            declaration = remaining.substr(0, wrap);
            remaining.erase(0, wrap);
        } else {
            if (wrap >= probe.size()) break;
            declaration = probe.substr(0, wrap);
            remaining = probe.substr(wrap);
        }
        split.declarations.push_back(std::move(declaration));
    }
    split.statements = std::move(remaining);
    return split;
}

bool has_top_level_return(const std::string& code, const clang::LangOptions& options) {
    clang::Lexer lexer(clang::SourceLocation(), options, code.c_str(), code.c_str(), code.c_str() + code.size());
    clang::Token token;
    unsigned braces = 0;
    bool directive = false;
    for (;;) {
        lexer.LexFromRawLexer(token);
        if (token.is(clang::tok::eof)) return false;
        if (token.isAtStartOfLine()) directive = token.is(clang::tok::hash);
        if (directive) continue;
        if (token.is(clang::tok::l_brace)) ++braces;
        else if (token.is(clang::tok::r_brace) && braces) --braces;
        else if (!braces && token.is(clang::tok::raw_identifier) && token.getRawIdentifier() == "return") return true;
    }
}

// Cling keeps a cell's leading declarations at namespace scope: all of the cell when it starts with namespace,
// template or extern or is a single class or function definition, else the part before its wrap point (cling
// SourceNormalization.cpp getWrapPoint; Interpreter::process). A lambda there is not local, and C++ rejects a
// capture-default on it ("non-local lambda expression cannot have a capture-default") although it has no local to
// capture. This blanks the & or = of each such [&] or [=], keeping every column. Lambdas inside class bodies (a
// default member initializer may capture this), functions, other lambdas and blocks keep theirs, and so do those in
// top-level for/while/if/switch/do/else statements: Clang parses those as TopLevelStmtDecl, a function-like context
// (DeclContext::isFunctionOrMethod) whose lambdas may capture the statement's own variables (for (int i : v) ...).
std::string drop_namespace_capture_defaults(std::string code, const clang::LangOptions& options) {
    std::string probe = code;  // getWrapPoint may append a missing ';' after a class
    const size_t wrap = cling::utils::getWrapPoint(probe, options);
    const size_t limit = std::min(wrap, code.size());
    if (!limit || code.find('[') == std::string::npos) return code;
    clang::Lexer lexer(clang::SourceLocation(), options, code.c_str(), code.c_str(), code.c_str() + code.size());
    clang::Token token;
    std::vector<bool> scopes;  // per open brace: namespace or extern "C" block
    const auto at_namespace_scope = [&] {
        return std::all_of(scopes.begin(), scopes.end(), [](bool outer) { return outer; });
    };
    bool directive = false, namespace_head = false, extern_head = false, linkage_head = false;
    bool statement_start = true, control = false;  // the current namespace-scope statement is for/while/if/...
    unsigned parens = 0;  // open ( of the current namespace-scope statement
    // The last two tokens before the current one; previous_offset is the offset of the previous one.
    clang::tok::TokenKind before = clang::tok::unknown, previous = clang::tok::unknown;
    size_t previous_offset = 0;
    for (;;) {
        lexer.LexFromRawLexer(token);
        if (token.is(clang::tok::eof)) break;
        const size_t offset = static_cast<size_t>(lexer.getBufferLocation() - code.c_str()) - token.getLength();
        if (offset >= limit) break;
        if (token.isAtStartOfLine()) directive = token.is(clang::tok::hash);
        if (directive) continue;
        const bool identifier = token.is(clang::tok::raw_identifier);
        const llvm::StringRef word = identifier ? token.getRawIdentifier() : llvm::StringRef();
        const bool outer = at_namespace_scope();
        if (outer && statement_start) {
            statement_start = false;
            control = word == "for" || word == "while" || word == "if" || word == "switch" || word == "do" ||
                      word == "else";
        }
        if (token.is(clang::tok::l_brace)) {
            const bool opens_namespace = outer && (namespace_head || linkage_head);
            scopes.push_back(opens_namespace);
            if (opens_namespace) statement_start = true;
        } else if (token.is(clang::tok::r_brace)) {
            if (!scopes.empty()) scopes.pop_back();
            // A namespace, function or statement block ended; a lambda body inside ( ) does not end the statement.
            if (at_namespace_scope() && !parens) {
                statement_start = true;
                control = false;
            }
        } else if (outer && token.is(clang::tok::l_paren)) {
            ++parens;
        } else if (outer && token.is(clang::tok::r_paren)) {
            if (parens) --parens;
        } else if (outer && token.is(clang::tok::semi) && !parens) {
            statement_start = true;
            control = false;
        } else if (outer && !control && token.is(clang::tok::r_square) && before == clang::tok::l_square &&
                   (previous == clang::tok::amp || previous == clang::tok::equal)) {
            code[previous_offset] = ' ';
        }
        // namespace A::B {, inline namespace C {, namespace { and extern "C" { open namespace-scope blocks.
        if (word == "namespace") namespace_head = true;
        else if (namespace_head && !identifier && !token.is(clang::tok::coloncolon)) namespace_head = false;
        linkage_head = extern_head && token.is(clang::tok::string_literal);
        extern_head = word == "extern";
        before = previous;
        previous = token.getKind();
        previous_offset = offset;
    }
    return code;
}

} // namespace

extern "C" const char* shgrep_cpp_bridge(const char* method, const char* arguments) {
    thread_local std::string response;
    std::lock_guard lock(channel_mutex);
    try {
        if (!cell_active.load()) throw std::runtime_error("facade calls require an active REPL request");
        const std::string name(method ? method : "");
        if (name == "s.vars") {
            response = J(J::Object{{"ok", true}, {"value", saved_declarations()}}).dump();
        } else {
            shgrep::repl_ipc::write(channel_out.value, J::Object{
                {"kind", "call"}, {"method", name}, {"arguments", J::parse(arguments ? arguments : "{}")}});
            const J reply = channel_reader.read(channel_in.value);
            if (!reply.get("kind") || reply.get("kind")->string() != "reply")
                throw std::runtime_error("invalid parent response to C++ facade call");
            response = reply.dump();
        }
    } catch (const std::exception& error) {
        response = J(J::Object{{"ok", false}, {"error", error.what()}}).dump();
    }
    return response.c_str();
}

namespace {
std::string utf8_path(const std::filesystem::path& path) {
    const auto text = path.generic_u8string();
    return std::string(reinterpret_cast<const char*>(text.data()), text.size());
}

struct InstalledRuntime {
    std::vector<std::filesystem::path> headers;
    std::vector<std::filesystem::path> library_directories;
};

#if defined(_WIN32)
// vswhere is installed with Visual Studio Installer and reports all product editions.
// Inherit only the three standard handles so the child cannot retain the worker IPC pipes.
std::vector<std::filesystem::path> visual_studio_installations(std::string& problem) {
    const DWORD length = GetEnvironmentVariableW(L"ProgramFiles(x86)", nullptr, 0);
    if (!length) { problem = "ProgramFiles(x86) is not set"; return {}; }
    std::wstring base(length, L'\0');
    const DWORD written = GetEnvironmentVariableW(L"ProgramFiles(x86)", base.data(), length);
    if (!written || written >= length) { problem = "cannot read ProgramFiles(x86)"; return {}; }
    base.resize(written);
    const auto executable = std::filesystem::path(base) / L"Microsoft Visual Studio" / L"Installer" / L"vswhere.exe";
    SECURITY_ATTRIBUTES security{sizeof(SECURITY_ATTRIBUTES), nullptr, TRUE};
    Handle read, write;
    if (!CreatePipe(std::out_ptr<HANDLE>(read), std::out_ptr<HANDLE>(write), &security, 0)) {
        problem = "cannot create vswhere output pipe"; return {};
    }
    if (!SetHandleInformation(read.value, HANDLE_FLAG_INHERIT, 0)) {
        problem = "cannot isolate vswhere output pipe"; return {};
    }
    Handle null_file(CreateFileW(L"NUL", GENERIC_READ | GENERIC_WRITE, FILE_SHARE_READ | FILE_SHARE_WRITE,
                                 &security, OPEN_EXISTING, FILE_ATTRIBUTE_NORMAL, nullptr));
    if (!null_file.value || null_file.value == INVALID_HANDLE_VALUE) {
        problem = "cannot open NUL for vswhere"; return {};
    }
    SIZE_T size = 0;
    InitializeProcThreadAttributeList(nullptr, 1, 0, &size);
    if (!size) { problem = "cannot size vswhere handle list"; return {}; }
    std::vector<unsigned char> storage(size);
    auto* attributes = reinterpret_cast<PPROC_THREAD_ATTRIBUTE_LIST>(storage.data());
    if (!InitializeProcThreadAttributeList(attributes, 1, 0, &size)) {
        problem = "cannot initialize vswhere handle list"; return {};
    }
    HANDLE handles[] = {null_file.value, write.value};
    if (!UpdateProcThreadAttribute(attributes, 0, PROC_THREAD_ATTRIBUTE_HANDLE_LIST,
                                   handles, sizeof(handles), nullptr, nullptr)) {
        DeleteProcThreadAttributeList(attributes);
        problem = "cannot isolate vswhere child handles"; return {};
    }
    STARTUPINFOEXW startup{};
    startup.StartupInfo.cb = sizeof(startup);
    startup.StartupInfo.dwFlags = STARTF_USESTDHANDLES;
    startup.StartupInfo.hStdInput = null_file.value;
    startup.StartupInfo.hStdOutput = write.value;
    startup.StartupInfo.hStdError = null_file.value;
    startup.lpAttributeList = attributes;
    std::wstring command = L"\"" + executable.wstring() +
        L"\" -products * -requires Microsoft.VisualStudio.Component.VC.Tools.x86.x64 -property installationPath -utf8";
    PROCESS_INFORMATION info{};
    const BOOL created = CreateProcessW(executable.c_str(), command.data(), nullptr, nullptr, TRUE,
                                        CREATE_NO_WINDOW | EXTENDED_STARTUPINFO_PRESENT,
                                        nullptr, nullptr, &startup.StartupInfo, &info);
    const DWORD error = GetLastError();
    DeleteProcThreadAttributeList(attributes);
    if (!created) {
        problem = "cannot start vswhere (Windows error " + std::to_string(error) + ")";
        return {};
    }
    Handle process(info.hProcess), thread(info.hThread);
    write.reset();
    std::string output;
    const ULONGLONG deadline = GetTickCount64() + 20000;
    bool failed = false;
    for (;;) {
        DWORD available = 0;
        if (!PeekNamedPipe(read.value, nullptr, 0, nullptr, &available, nullptr)) {
            const DWORD pipe_error = GetLastError();
            if (pipe_error != ERROR_BROKEN_PIPE) {
                problem = "cannot read vswhere output (Windows error " + std::to_string(pipe_error) + ")";
                failed = true;
            }
            break;
        }
        if (available) {
            char buffer[4096];
            DWORD count = 0;
            if (!ReadFile(read.value, buffer, std::min<DWORD>(available, sizeof(buffer)), &count, nullptr) || !count) {
                problem = "cannot read vswhere output"; failed = true; break;
            }
            output.append(buffer, count);
            if (output.size() > (1u << 20)) { problem = "vswhere output exceeded 1 MiB"; failed = true; break; }
        } else if (GetTickCount64() >= deadline) {
            problem = "vswhere timed out"; failed = true; break;
        } else {
            WaitForSingleObject(process.value, 20);
        }
    }
    if (failed) {
        TerminateProcess(process.value, 1);
        WaitForSingleObject(process.value, 1000);
        return {};
    }
    if (WaitForSingleObject(process.value, 1000) != WAIT_OBJECT_0) {
        TerminateProcess(process.value, 1);
        WaitForSingleObject(process.value, 1000);
        problem = "vswhere did not exit"; return {};
    }
    DWORD exit_code = 0;
    if (!GetExitCodeProcess(process.value, &exit_code) || exit_code != 0) {
        problem = "vswhere failed with exit code " + std::to_string(exit_code); return {};
    }
    if (output.starts_with("\xEF\xBB\xBF")) output.erase(0, 3);
    std::vector<std::filesystem::path> installations;
    for (size_t start = 0; start < output.size();) {
        size_t end = output.find('\n', start);
        if (end == std::string::npos) end = output.size();
        std::string line = output.substr(start, end - start);
        if (!line.empty() && line.back() == '\r') line.pop_back();
        if (!line.empty()) installations.push_back(std::filesystem::u8path(line));
        start = end + 1;
    }
    if (installations.empty()) problem = "vswhere found no Visual Studio installations with C++ tools";
    return installations;
}

InstalledRuntime discover_runtime(llvm::vfs::FileSystem& filesystem) {
    // The host interprets Clang value metadata from cells. Keep the build's
    // toolset family while cells use the shared /MD runtime.
    llvm::VersionTuple required_version;
    if (required_version.tryParse(SHGREP_REPL_MSVC_VERSION) ||
        !required_version.getMinor())
        throw std::runtime_error("invalid MSVC toolset version recorded in shgrep-compiler.dll");
    auto matching_toolset = [&](const std::filesystem::path& root) {
        llvm::VersionTuple version;
        return !version.tryParse(utf8_path(root.filename())) &&
               version.getMajor() == required_version.getMajor() &&
               version.getMinor() == required_version.getMinor();
    };
    auto is_directory = [&](const std::filesystem::path& path) {
        const auto status = filesystem.status(utf8_path(path));
        return status && status->isDirectory();
    };
    auto require_file = [&](const std::filesystem::path& path) {
        const auto status = filesystem.status(utf8_path(path));
        if (!status || !status->isRegularFile())
            throw std::runtime_error("C++ REPL requires an installed MSVC toolset and Windows SDK; "
                                     "missing or inaccessible file: " + utf8_path(path));
    };
    std::string toolchain;
    llvm::ToolsetLayout layout = llvm::ToolsetLayout::VS2017OrNewer;
    const bool from_environment = llvm::findVCToolChainViaEnvironment(filesystem, toolchain, layout);
    std::filesystem::path toolset_root;
    if (from_environment) {
        toolset_root = std::filesystem::u8path(toolchain).lexically_normal();
        if (toolset_root.filename().empty()) toolset_root = toolset_root.parent_path();
        if (layout != llvm::ToolsetLayout::VS2017OrNewer)
            throw std::runtime_error("C++ REPL requires a modern MSVC x64 toolset matching " +
                                     std::string(SHGREP_REPL_MSVC_VERSION));
        if (!matching_toolset(toolset_root))
            throw std::runtime_error("C++ REPL MSVC toolset mismatch: shgrep was built with " +
                std::string(SHGREP_REPL_MSVC_VERSION) + "; discovered " + utf8_path(toolset_root) +
                ". Install the matching major.minor toolset or set VCToolsInstallDir to it");
    } else {
        const bool setup_found =
            llvm::findVCToolChainViaSetupConfig(filesystem,
                llvm::StringRef(SHGREP_REPL_MSVC_VERSION), toolchain, layout) ||
            llvm::findVCToolChainViaSetupConfig(filesystem, std::nullopt, toolchain, layout);
        llvm::VersionTuple best_version;
        std::string scan_problem;
        auto regular_file = [&](const std::filesystem::path& path) {
            const auto status = filesystem.status(utf8_path(path));
            return status && status->isRegularFile();
        };
        auto consider = [&](const std::filesystem::path& candidate) {
            if (!matching_toolset(candidate) || !is_directory(candidate)) return;
            const auto include = candidate / L"include";
            const auto lib = candidate / L"lib/x64";
            if (!regular_file(include / L"vcruntime.h") || !regular_file(include / L"vector") ||
                !regular_file(lib / L"msvcrt.lib") || !regular_file(lib / L"msvcprt.lib") ||
                !regular_file(lib / L"vcruntime.lib") || !regular_file(lib / L"oldnames.lib")) return;
            llvm::VersionTuple version;
            if (version.tryParse(utf8_path(candidate.filename()))) return;
            if (toolset_root.empty() || version > best_version) {
                best_version = version;
                toolset_root = candidate;
            }
        };
        auto scan = [&](const std::filesystem::path& directory) {
            if (!is_directory(directory)) return;
            std::error_code ec;
            for (auto it = filesystem.dir_begin(utf8_path(directory), ec),
                      end = llvm::vfs::directory_iterator(); !ec && it != end; it.increment(ec))
                consider(std::filesystem::u8path(it->path().str()));
            if (ec && scan_problem.empty())
                scan_problem = "cannot enumerate " + utf8_path(directory) + ": " + ec.message();
        };
        if (setup_found && layout == llvm::ToolsetLayout::VS2017OrNewer) {
            auto setup_root = std::filesystem::u8path(toolchain).lexically_normal();
            if (setup_root.filename().empty()) setup_root = setup_root.parent_path();
            consider(setup_root);
            scan(setup_root.parent_path());
        }
        if (toolset_root.empty()) {
            std::string vswhere_problem;
            for (const auto& installation : visual_studio_installations(vswhere_problem))
                scan(installation / L"VC/Tools/MSVC");
            if (toolset_root.empty()) {
                std::string detail = !scan_problem.empty() ? scan_problem : vswhere_problem;
                if (detail.empty()) detail = "no complete matching major.minor toolset was found";
                throw std::runtime_error("C++ REPL cannot discover MSVC C++ Build Tools matching " +
                    std::string(SHGREP_REPL_MSVC_VERSION) + ": " + detail +
                    "; install the matching Desktop development with C++ workload or set VCToolsInstallDir");
            }
        }
    }

    auto sdk_directory = llvm::sys::Process::GetEnv("WindowsSdkDir");
    auto sdk_version = llvm::sys::Process::GetEnv("WindowsSDKVersion");
    if (sdk_directory && sdk_directory->empty()) sdk_directory.reset();
    if (sdk_version) {
        while (!sdk_version->empty() && (sdk_version->back() == '/' || sdk_version->back() == '\\'))
            sdk_version->pop_back();
        if (sdk_version->empty()) sdk_version.reset();
    }
    std::optional<llvm::StringRef> sdk_directory_ref, sdk_version_ref;
    if (sdk_directory) sdk_directory_ref = *sdk_directory;
    if (sdk_version) sdk_version_ref = *sdk_version;
    std::string sdk_path, include_version, library_version;
    int sdk_major = 0;
    if (!llvm::getWindowsSDKDir(filesystem, sdk_directory_ref, sdk_version_ref, std::nullopt,
                               sdk_path, sdk_major, include_version, library_version) ||
        sdk_major != 10 || include_version.empty() || library_version.empty())
        throw std::runtime_error("C++ REPL cannot discover a Windows 10/11 SDK; install it "
                                 "with C++ Build Tools or set WindowsSdkDir and WindowsSDKVersion");
    const auto sdk_root = std::filesystem::u8path(sdk_path);
    const auto sdk_include = sdk_root / L"Include" / std::filesystem::u8path(include_version);
    const auto msvc_include = toolset_root / L"include";
    require_file(msvc_include / L"vcruntime.h");
    require_file(msvc_include / L"vector");
    require_file(sdk_include / L"ucrt/stdio.h");
    require_file(sdk_include / L"shared/sdkddkver.h");
    require_file(sdk_include / L"um/Windows.h");
    InstalledRuntime result;
    result.headers = {msvc_include, sdk_include / L"ucrt", sdk_include / L"shared", sdk_include / L"um"};
    // These are optional SDK components; use them when installed.
    for (const auto* name : {L"winrt", L"cppwinrt"}) {
        auto path = sdk_include / name;
        if (is_directory(path)) result.headers.push_back(std::move(path));
    }
    const auto msvc_library = toolset_root / L"lib/x64";
    const auto sdk_library = sdk_root / L"Lib" / std::filesystem::u8path(library_version);
    result.library_directories = {msvc_library, sdk_library / L"ucrt", sdk_library / L"um"};
    result.library_directories[1] /= L"x64";
    result.library_directories[2] /= L"x64";
    for (const auto* name : {L"msvcrt.lib", L"msvcprt.lib", L"vcruntime.lib", L"oldnames.lib"})
        require_file(msvc_library / name);
    require_file(result.library_directories[1] / L"ucrt.lib");
    require_file(result.library_directories[2] / L"kernel32.lib");
    return result;
}

// The ORC runtime loads the shared MSVC runtime's import libraries from one directory. Hard-link (or copy) them
// from the toolset and SDK found above into the private session directory, which the parent removes after exit.
std::filesystem::path stage_vc_runtime(const InstalledRuntime& installed, const std::filesystem::path& session) {
    if (!session.is_absolute() || !std::filesystem::is_directory(session))
        throw std::runtime_error("C++ worker requires its parent's private session directory");
    const auto target = session / L"vc-runtime";
    if (!CreateDirectoryW(target.c_str(), nullptr))
        throw std::runtime_error("cannot create " + utf8_path(target) + " (Windows error " +
                                 std::to_string(GetLastError()) + ")");
    const std::pair<const wchar_t*, const std::filesystem::path*> libraries[] = {
        {L"vcruntime.lib", &installed.library_directories[0]}, {L"msvcrt.lib", &installed.library_directories[0]},
        {L"msvcprt.lib", &installed.library_directories[0]}, {L"ucrt.lib", &installed.library_directories[1]}};
    for (const auto& [name, directory] : libraries) {
        const auto source = *directory / name;
        const auto destination = target / name;
        if (CreateHardLinkW(destination.c_str(), source.c_str(), nullptr)) continue;
        if (!CopyFileW(source.c_str(), destination.c_str(), TRUE))
            throw std::runtime_error("cannot stage " + utf8_path(source) + " for the C++ JIT (Windows error " +
                                     std::to_string(GetLastError()) + ")");
    }
    return target;
}

#endif // Windows runtime discovery



} // namespace


// Opt-in benchmark restriction, installed after bootstrap and before any user cell.
static void restrict_worker_program_execution() {
#if defined(__linux__)
#if defined(__x86_64__)
    constexpr unsigned int architecture = AUDIT_ARCH_X86_64;
#elif defined(__aarch64__)
    constexpr unsigned int architecture = AUDIT_ARCH_AARCH64;
#else
    throw std::runtime_error("--code-work-only is unsupported on this Linux architecture");
#endif
#if defined(__x86_64__) || defined(__aarch64__)
    const sock_filter filter[] = {
        BPF_STMT(BPF_LD | BPF_W | BPF_ABS, offsetof(seccomp_data, arch)),
        BPF_JUMP(BPF_JMP | BPF_JEQ | BPF_K, architecture, 1, 0),
        BPF_STMT(BPF_RET | BPF_K, SECCOMP_RET_KILL_PROCESS),
        BPF_STMT(BPF_LD | BPF_W | BPF_ABS, offsetof(seccomp_data, nr)),
#if defined(__x86_64__)
        // Reject the alternative x32 ABI, including its distinct exec syscalls.
        BPF_JUMP(BPF_JMP | BPF_JSET | BPF_K, 0x40000000U, 0, 1),
        BPF_STMT(BPF_RET | BPF_K, SECCOMP_RET_ERRNO | EPERM),
#endif
        BPF_JUMP(BPF_JMP | BPF_JEQ | BPF_K, __NR_execve, 0, 1),
        BPF_STMT(BPF_RET | BPF_K, SECCOMP_RET_ERRNO | EPERM),
        BPF_JUMP(BPF_JMP | BPF_JEQ | BPF_K, __NR_execveat, 0, 1),
        BPF_STMT(BPF_RET | BPF_K, SECCOMP_RET_ERRNO | EPERM),
        BPF_JUMP(BPF_JMP | BPF_JEQ | BPF_K, __NR_ptrace, 0, 1),
        BPF_STMT(BPF_RET | BPF_K, SECCOMP_RET_ERRNO | EPERM),
        BPF_JUMP(BPF_JMP | BPF_JEQ | BPF_K, __NR_process_vm_writev, 0, 1),
        BPF_STMT(BPF_RET | BPF_K, SECCOMP_RET_ERRNO | EPERM),
        BPF_STMT(BPF_RET | BPF_K, SECCOMP_RET_ALLOW),
    };
    const sock_fprog program{static_cast<unsigned short>(sizeof(filter) / sizeof(filter[0])),
                             const_cast<sock_filter*>(filter)};
    if (::prctl(PR_SET_NO_NEW_PRIVS, 1, 0, 0, 0) != 0)
        throw std::runtime_error("cannot set REPL no_new_privs: " + std::string(std::strerror(errno)));
    // Capture/JIT can already own threads. Restrict them all, or fail closed.
    const long result = ::syscall(SYS_seccomp, SECCOMP_SET_MODE_FILTER, SECCOMP_FILTER_FLAG_TSYNC, &program);
    if (result != 0)
        throw std::runtime_error("cannot install REPL execution restriction (result " +
            std::to_string(result) + "): " + std::string(std::strerror(errno)));
#endif
#else
    throw std::runtime_error("--code-work-only execution restrictions require Linux");
#endif
}

namespace {

constexpr char bootstrap_runtime[] = R"SHGREP_NATIVE(
#line 1 "shgrep_runtime.cpp"
#include <cstdio>
#include <iostream>
#include <cstdint>
#include <exception>
#include <typeinfo>
#if defined(_WIN32)
#include <io.h>
#include <fcntl.h>
#endif
extern "C" const char* shgrep_cell_encode(const void* value, shgrep::cpp::CellResultKind kind, size_t* length) {
    try {
        using shgrep::cpp::CellResultKind;
        thread_local std::string encoded;
        switch (kind) {
        case CellResultKind::value:
            encoded = static_cast<const shgrep::cpp::Value*>(value)->data.dump();
            break;
        case CellResultKind::string:
            encoded = shgrep::Json(*static_cast<const std::string*>(value)).dump();
            break;
        case CellResultKind::value_vector: {
            const auto& values = *static_cast<const std::vector<shgrep::cpp::Value>*>(value);
            shgrep::Json::Array array;
            array.reserve(values.size());
            for (const auto& item : values) array.push_back(item.data);
            encoded = shgrep::Json(std::move(array)).dump();
            break;
        }
        }
        *length = encoded.size();
        return encoded.data();
    } catch (...) { *length = 0; return nullptr; }
}
extern "C" void shgrep_cell_flush() {
    std::cout.flush(); std::cerr.flush(); std::clog.flush();
    std::fflush(nullptr);
}
#if defined(_WIN32)
extern "C" int shgrep_cell_capture(intptr_t output, int* consumed) {
    *consumed = 0;
    const int descriptor = _open_osfhandle(output, _O_RDWR | _O_BINARY);
    if (descriptor < 0) return -1;
    *consumed = 1;
    int failed = _dup2(descriptor, 1) || _dup2(descriptor, 2);
    _close(descriptor);
    const int null_input = _open("NUL", _O_RDONLY);
    if (null_input < 0) return -1;
    failed = failed || _dup2(null_input, 0);
    _close(null_input);
    return failed ? -1 : 0;
}
// The worker runs each cell initializer (top-level statements and dynamic initializers) through this function, so
// no exception unwinds into the worker or the JIT runtime. kind: 0 exception, 1 index_warming, 2 symbol_lookup,
// 3 non-standard exception.
extern "C" void shgrep_cell_failed(int kind, const char* type, const char* message, const char* details);
extern "C" int shgrep_cell_run(void (*initializer)()) {
    const auto report = [](int kind, const std::exception& error, const shgrep::Json* details) {
        try {
            const std::string text = details ? details->dump() : std::string();
            shgrep_cell_failed(kind, typeid(error).name(), error.what(), details ? text.c_str() : nullptr);
        } catch (...) {
            shgrep_cell_failed(kind, typeid(error).name(), error.what(), nullptr);
        }
    };
    try {
        initializer();
        return 0;
    } catch (const shgrep::cpp::IndexWarmingError& error) {
        report(1, error, &error.details);
    } catch (const shgrep::cpp::SymbolLookupError& error) {
        report(2, error, &error.details);
    } catch (const std::exception& error) {
        report(0, error, nullptr);
    } catch (...) {
        shgrep_cell_failed(3, nullptr, "C++ cell threw a non-standard exception", nullptr);
    }
    return 1;
}
#endif
)SHGREP_NATIVE";

std::string bootstrap_implementation() {
    return std::string(shgrep_cpp_json_header) + shgrep_cpp_json_source + shgrep_cpp_facade + bootstrap_runtime;
}

// Standard headers every cell can use without #include. Only #include lines: the worker precompiles them once per
// build into a PCH that later workers load, and declarations in a PCH could not be redefined by a cell.
constexpr char prelude_headers[] = R"SHGREP_PRELUDE(#pragma once
#include <algorithm>
#include <array>
#include <atomic>
#include <bit>
#include <bitset>
#include <cctype>
#include <charconv>
#include <chrono>
#include <cmath>
#include <cstddef>
#include <cstdint>
#include <cstdio>
#include <cstdlib>
#include <cstring>
#include <deque>
#include <expected>
#include <filesystem>
#include <format>
#include <fstream>
#include <functional>
#include <iomanip>
#include <iostream>
#include <iterator>
#include <limits>
#include <list>
#include <map>
#include <memory>
#include <mutex>
#include <numbers>
#include <numeric>
#include <optional>
#include <print>
#include <queue>
#include <random>
#include <ranges>
#include <regex>
#include <set>
#include <span>
#include <sstream>
#include <stack>
#include <string>
#include <string_view>
#include <thread>
#include <tuple>
#include <type_traits>
#include <unordered_map>
#include <unordered_set>
#include <utility>
#include <variant>
#include <vector>
)SHGREP_PRELUDE";

// Names for cells, declared as an input of their own so a cell can still define fs or a literal operator again.
// No `using namespace std`: with redefinition on, a cell's own count or size would be ambiguous with std's.
constexpr char prelude_names[] = R"SHGREP_PRELUDE(#line 1 "shgrep_prelude.cpp"
namespace fs = std::filesystem;
using namespace std::literals;
)SHGREP_PRELUDE";

uint64_t fnv1a(std::string_view text, uint64_t hash = 1469598103934665603ull) {
    for (const unsigned char ch : text) {
        hash ^= ch;
        hash *= 1099511628211ull;
    }
    return hash;
}

// Writes the file through a process-unique temporary name and a rename, so a concurrent reader sees a whole file.
void publish_file(const std::filesystem::path& path, std::string_view content) {
#if defined(_WIN32)
    const std::string process = std::to_string(GetCurrentProcessId());
#else
    const std::string process = std::to_string(::getpid());
#endif
    auto temporary = path;
    temporary += ".tmp-" + process;
    {
        std::ofstream file(temporary, std::ios::binary);
        file.write(content.data(), static_cast<std::streamsize>(content.size()));
        if (!file) throw std::runtime_error("cannot write " + utf8_path(temporary));
    }
    std::error_code ec;
    std::filesystem::rename(temporary, path, ec);
    if (ec) {
        std::error_code ignored;
        std::filesystem::remove(temporary, ignored);
        if (!std::filesystem::is_regular_file(path, ignored))
            throw std::runtime_error("cannot write " + utf8_path(path) + ": " + ec.message());
    }
}

// Precompiles the prelude header with a copy of the interpreter's own compiler invocation, so the PCH matches the
// language, target and preprocessor options of the workers that load it (cling CIFactory.cpp reads it back through
// -include-pch). The frontend writes through a temporary file and renames it.
void write_prelude_pch(clang::CompilerInstance& compiler, const std::filesystem::path& header,
                       const std::filesystem::path& pch) {
    auto invocation = std::make_shared<clang::CompilerInvocation>(compiler.getInvocation());
    auto& preprocessor = invocation->getPreprocessorOpts();
    preprocessor.clearRemappedFiles();  // the copy would alias Cling's own input buffers
    preprocessor.ImplicitPCHInclude.clear();
    auto& frontend = invocation->getFrontendOpts();
    frontend.ProgramAction = clang::frontend::GeneratePCH;
    frontend.Inputs.clear();
    frontend.Inputs.emplace_back(utf8_path(header), clang::InputKind(clang::Language::CXX).getHeader());
    frontend.OutputFile = utf8_path(pch);
    frontend.UseTemporary = true;
    frontend.DisableFree = false;
    frontend.AddPluginActions.clear();
    clang::CompilerInstance generator(std::move(invocation));
    generator.setVirtualFileSystem(compiler.getVirtualFileSystemPtr());
    generator.createDiagnostics();
    clang::GeneratePCHAction action;
    if (!generator.ExecuteAction(action)) throw std::runtime_error("cannot precompile the C++ prelude");
}

// Headers for the standard names a failed cell used without their header: "no member/template/type named 'X' in
// namespace 'std'" (or a nested std namespace), looked up in Clang's standard library table.
std::vector<std::string> missing_standard_headers(const std::string& diagnostics) {
    std::set<std::string> headers;
    constexpr std::string_view marker = "' in namespace '";
    for (const std::string_view kind : {"no member named '", "no template named '", "no type named '"}) {
        for (size_t at = diagnostics.find(kind); at != std::string::npos; at = diagnostics.find(kind, at)) {
            at += kind.size();
            const size_t name_end = diagnostics.find('\'', at);
            if (name_end == std::string::npos) break;
            if (diagnostics.compare(name_end, marker.size(), marker) != 0) continue;
            const size_t scope_start = name_end + marker.size();
            const size_t scope_end = diagnostics.find('\'', scope_start);
            if (scope_end == std::string::npos) break;
            const std::string scope = diagnostics.substr(scope_start, scope_end - scope_start);
            if (scope != "std" && !scope.starts_with("std::")) continue;
            const auto symbol = clang::tooling::stdlib::Symbol::named(scope + "::", diagnostics.substr(at, name_end - at));
            if (!symbol) continue;
            if (const auto header = symbol->header()) headers.insert(header->name().str());
        }
    }
    return {headers.begin(), headers.end()};
}

// Cling's "fatal error: 'zlib.h' file not found": the cell asked for a header this build does not ship. The REPL
// provides the MSVC C++ standard library, the Windows SDK, clang/cling headers and, when configured, zlib;
// other third-party libraries such as OpenSSL or curl are unavailable, so the cell must not retry the include.
std::string missing_include_hint(const std::string& diagnostics) {
    constexpr std::string_view marker = "fatal error: '";
    std::set<std::string> names;
    for (size_t at = diagnostics.find(marker); at != std::string::npos; at = diagnostics.find(marker, at + 1)) {
        const size_t begin = at + marker.size();
        const size_t end = diagnostics.find("' file not found", begin);
        if (end == std::string::npos) continue;
        std::string name = diagnostics.substr(begin, end - begin);
        if (!name.empty() && name.size() <= 128 && name.find_first_of("\r\n") == std::string::npos)
            names.insert(std::move(name));
    }
    if (names.empty()) return {};
    std::string listed;
    for (const auto& name : names) listed += (listed.empty() ? "" : ", ") + ("<" + name + ">");
#if defined(SHGREP_HAVE_ZLIB)
    constexpr const char* provided =
        "it has the MSVC C++ standard library, the Windows SDK, clang/cling headers and zlib; other third-party "
        "libraries (OpenSSL, curl and similar) are not installed";
#else
    constexpr const char* provided =
        "it has the MSVC C++ standard library, the Windows SDK and clang/cling headers only, and no third-party "
        "libraries (zlib, OpenSSL, curl and similar are not installed)";
#endif
    return "\nThe cell includes " + listed + ", which this C++ REPL does not provide: " + provided +
        ". Remove the include and use the Windows API or plain C++ instead; do not retry it.";
}

// Clang's "no member named 'X' in 'shgrep::cpp::Value'": the cell guessed a JSON-library name. List the real ones,
// so the next attempt compiles instead of guessing again.
std::string value_member_hint(const std::string& diagnostics) {
    constexpr std::string_view marker = "' in 'shgrep::cpp::Value'";
    constexpr std::string_view prefix = "no member named '";
    std::set<std::string> names;
    for (size_t at = diagnostics.find(marker); at != std::string::npos; at = diagnostics.find(marker, at + 1)) {
        const size_t begin = diagnostics.rfind(prefix, at);
        if (begin == std::string::npos) continue;
        const size_t name = begin + prefix.size();
        if (name < at && at - name <= 128 && diagnostics.find_first_of("'\r\n", name) == at)
            names.insert(diagnostics.substr(name, at - name));
    }
    if (names.empty()) return {};
    std::string listed;
    for (const auto& name : names) listed += (listed.empty() ? "" : ", ") + name;
    return "\nshgrep::cpp::Value has no " + listed + ". It has [\"field\"], [size_t{index}], get(key, fallback), "
        "contains(key), array(), string(), integer(), number() (double), boolean(), size(), dump(), dump(indent), "
        "is_null(), is_boolean(), is_number(), is_number_integer(), is_number_float(), is_string(), is_array(), "
        "is_object(); .data is the underlying shgrep::Json.";
}

} // namespace

namespace {

// The temporary directory, where the server already creates each session's private directory (src/repl.cpp
// SessionFiles): agent sandboxes that let shgrep run usually allow writes there and deny them in the user profile.
std::filesystem::path header_cache_root() {
    std::error_code ec;
    const auto temporary = std::filesystem::temp_directory_path(ec);
    if (ec) throw std::runtime_error("C++ REPL cannot locate the temporary directory for its header cache: " +
                                     ec.message());
    return temporary / "shgrep-headers";
}

// Cling checks its resource and include directories on disk while it creates its compiler, before shgrep could
// mount shgrep.dat as virtual files (cling CIFactory.cpp). The packed headers are therefore unpacked once per
// shgrep.dat into a cache named after its size and time. A finished copy holds a ready marker, so a copy that was
// partly cleaned up is unpacked again; a worker that loses the final rename to another worker uses the winner's copy.
std::filesystem::path unpack_headers(llvm::vfs::FileSystem& filesystem, const std::filesystem::path& mount,
                                     const std::filesystem::path& pack) {
    std::error_code ec;
    const auto size = std::filesystem::file_size(pack, ec);
    if (ec) throw std::runtime_error("cannot read " + utf8_path(pack) + ": " + ec.message());
    const auto stamp = std::filesystem::last_write_time(pack, ec);
    if (ec) throw std::runtime_error("cannot read the time of " + utf8_path(pack) + ": " + ec.message());
    char id[64];
    std::snprintf(id, sizeof(id), "%llx-%llx", static_cast<unsigned long long>(size),
                  static_cast<unsigned long long>(stamp.time_since_epoch().count()));
    const auto root = header_cache_root();
    const auto target = root / id;
    if (std::filesystem::is_regular_file(target / "ready", ec)) return target;
    const auto unwritable = [&](const std::filesystem::path& path, const std::string& detail) {
        return std::runtime_error("C++ REPL cannot write its header cache " + utf8_path(path) + ": " + detail +
                                  ". The worker needs write access to the temporary directory (TEMP or TMP).");
    };
    std::filesystem::create_directories(root, ec);
    if (ec) throw unwritable(root, ec.message());
#if defined(_WIN32)
    const std::string process = std::to_string(GetCurrentProcessId());
#else
    const std::string process = std::to_string(::getpid());
#endif
    const auto staging = root / (std::string(id) + ".partial-" + process);
    std::filesystem::remove_all(staging, ec);
    // The packed file system names its entries by their lookup key, which on Windows is lower case with forward
    // slashes (fold_path in src/repl_headers_vfs.cpp), so the mount prefix is removed in that same form.
    const auto folded = [](std::string text) {
#if defined(_WIN32)
        for (char& ch : text) {
            if (ch >= 'A' && ch <= 'Z') ch = static_cast<char>(ch - 'A' + 'a');
            if (ch == '\\') ch = '/';
        }
#endif
        return text;
    };
    const std::string prefix = folded(utf8_path(mount.lexically_normal())) + "/";
    std::vector<std::string> trees = {"llvm/lib/clang/" SHGREP_LLVM_VERSION_MAJOR "/include", "cling/include"};
#if defined(SHGREP_HAVE_ZLIB)
    trees.emplace_back("zlib/include");
#endif
    for (const std::string& name : trees) {
        const auto source = mount / std::filesystem::u8path(name);
        std::error_code walk;
        for (llvm::vfs::recursive_directory_iterator it(filesystem, utf8_path(source), walk), end;
             !walk && it != end; it.increment(walk)) {
            if (it->type() != llvm::sys::fs::file_type::regular_file) continue;
            const std::string entry = folded(it->path().str());
            if (!entry.starts_with(prefix) || entry.size() == prefix.size())
                throw std::runtime_error("shgrep.dat entry " + it->path().str() + " is outside " + utf8_path(mount));
            const auto destination = staging / std::filesystem::u8path(entry.substr(prefix.size()));
            auto buffer = filesystem.getBufferForFile(it->path());
            if (!buffer)
                throw std::runtime_error("cannot read " + it->path().str() + " from shgrep.dat: " +
                                         buffer.getError().message());
            std::filesystem::create_directories(destination.parent_path(), ec);
            if (ec) throw unwritable(destination.parent_path(), ec.message());
            std::ofstream file(destination, std::ios::binary);
            file.write((*buffer)->getBufferStart(), static_cast<std::streamsize>((*buffer)->getBufferSize()));
            if (!file) throw unwritable(destination, "the file cannot be written");
        }
        if (walk) throw std::runtime_error("cannot list " + utf8_path(source) + " in shgrep.dat: " + walk.message());
    }
    if (!std::filesystem::is_regular_file(staging / "cling/include/cling/Interpreter/RuntimeUniverse.h"))
        throw std::runtime_error("shgrep.dat lacks Cling's runtime headers; use shgrep.dat from the same build");
#if defined(SHGREP_HAVE_ZLIB)
    if (!std::filesystem::is_regular_file(staging / "zlib/include/zlib.h"))
        throw std::runtime_error("shgrep.dat lacks zlib headers; rebuild it with SHGREP_ZLIB_ROOT set");
#endif
    if (!std::ofstream(staging / "ready")) throw unwritable(staging / "ready", "the file cannot be written");
    // A copy without its ready marker is incomplete (an interrupted unpack or a partial cleanup of the temporary
    // directory); replace it unless another worker has just published a complete one.
    if (std::filesystem::exists(target, ec) && !std::filesystem::is_regular_file(target / "ready", ec))
        std::filesystem::remove_all(target, ec);
    std::filesystem::rename(staging, target, ec);
    if (ec) {
        std::error_code ignored;
        std::filesystem::remove_all(staging, ignored);
        if (!std::filesystem::is_regular_file(target / "ready", ignored))
            throw unwritable(target, ec.message());
    }
    return target;
}

#if defined(_WIN32)
// Cling's runtime prelude defines _onexit, __dllonexit and at_quick_exit through __cxa_atexit(f, arg, __dso_handle),
// and defines __dso_handle as the Interpreter (cling Interpreter.cpp, Initialize). Those functions run when the
// transaction that registered them is unloaded, or at shutdown.
int cling_cxa_atexit(void (*function)(void*), void* argument, void* interpreter_handle) {
    static_cast<cling::Interpreter*>(interpreter_handle)->AddAtExitFunc(function, argument);
    return 0;
}
#endif

#if defined(__linux__)
// Linux cells use Cling's default ELF JIT. The backend is RTLD_LOCAL, so process-wide lookup cannot see Cling's
// runtime (value capture and printing) or the facade bridge; search this module directly without promoting LLVM into
// the process's global scope. thread_local stays emulated: the backend links compiler-rt's __emutls_get_address.
void install_linux_jit() {
    cling::JITConfiguration configuration;
    configuration.ConfigureTargetMachine = [](llvm::orc::JITTargetMachineBuilder& machine) {
        machine.getOptions().EmulatedTLS = true;
    };
    configuration.Created = [](llvm::orc::LLJIT& jit) -> llvm::Error {
        if (auto error = jit.getMainJITDylib().define(llvm::orc::absoluteSymbols({
                {jit.mangleAndIntern("shgrep_cpp_bridge"),
                    {llvm::orc::ExecutorAddr::fromPtr(&shgrep_cpp_bridge), llvm::JITSymbolFlags::Exported}},
                {jit.mangleAndIntern("__emutls_get_address"),
                    {llvm::orc::ExecutorAddr::fromPtr(&__emutls_get_address), llvm::JITSymbolFlags::Exported}}})))
            return error;
        Dl_info backend{};
        if (!dladdr(reinterpret_cast<const void*>(&shgrep_cpp_bridge), &backend) || !backend.dli_fname)
            return llvm::createStringError(llvm::inconvertibleErrorCode(),
                "cannot locate the compiler backend for JIT runtime lookup");
        void* module = dlopen(backend.dli_fname, RTLD_NOW | RTLD_NOLOAD | RTLD_LOCAL);
        if (!module) {
            const char* detail = dlerror();
            return llvm::createStringError(llvm::inconvertibleErrorCode(),
                "cannot access the compiler backend for JIT runtime lookup: %s", detail ? detail : "dlopen failed");
        }
        jit.getProcessSymbolsJITDylib()->addGenerator(std::make_unique<llvm::orc::DynamicLibrarySearchGenerator>(
            llvm::sys::DynamicLibrary(module), jit.getDataLayout().getGlobalPrefix()));
        // compiler_entry() pins the original handle for process lifetime; drop only this RTLD_NOLOAD reference.
        dlclose(module);
        return llvm::Error::success();
    };
    cling::setJITConfiguration(std::move(configuration));
}
#endif

} // namespace

static int run_repl_worker_session() {
    try {
#if defined(_WIN32)
        channel_in = shgrep::repl_ipc::duplicate(GetStdHandle(STD_INPUT_HANDLE));
        channel_out = shgrep::repl_ipc::duplicate(GetStdHandle(STD_OUTPUT_HANDLE));
#else
        channel_in = shgrep::repl_ipc::duplicate(STDIN_FILENO, 3);
        channel_out = shgrep::repl_ipc::duplicate(STDOUT_FILENO, 3);
#endif
        startup_phase("reading worker initialization");
        const J startup = channel_reader.read(channel_in.value);
        if (!startup.get("kind") || startup.get("kind")->string() != "initialize" ||
            !startup.get("directory"))
            throw std::runtime_error("C++ worker requires a session initialization message");
        const auto session_directory = std::filesystem::u8path(startup.get("directory")->string());
        const bool code_work_only = startup.get("code_work_only") && startup.get("code_work_only")->boolean();
#if defined(__linux__)
        // Cling compiles the bootstrap when a worker starts; there are no build-time artifacts to prepare.
        if (startup.get("prepare_pch") && startup.get("prepare_pch")->boolean()) {
            shgrep::repl_ipc::write(channel_out.value, J::Object{{"kind", "pch_ready"}});
            return 0;
        }
#endif
        startup_phase("preparing output capture");
#if defined(_WIN32)
        Output output;
#else
        if (const char* trace = std::getenv("SHGREP_REPL_CRASH_TRACE"); trace && std::string_view(trace) == "1") {
            // Capture replaces stderr below. Reconnect it to the server log before LLVM prints its crash trace.
            static const Handle crash_stderr(::fcntl(STDERR_FILENO, F_DUPFD_CLOEXEC, 3));
            if (crash_stderr.value >= 0) {
                llvm::sys::AddSignalHandler([](void*) {
                    (void)::dup2(crash_stderr.value, STDERR_FILENO);
                }, nullptr);
                llvm::EnablePrettyStackTrace();
                llvm::sys::PrintStackTraceOnErrorSignal("shgrep");
            }
        }
        // Register capture ownership before any JIT code runs: capture outlives all JIT TLS and global destructors
        // on this execution thread.
        thread_local std::unique_ptr<Output> retained_output;
        retained_output = std::make_unique<Output>();
        auto& output = *retained_output;
#endif
        startup_phase("initializing LLVM native target");
        llvm::InitializeNativeTarget();
        llvm::InitializeNativeTargetAsmPrinter();
        llvm::InitializeNativeTargetAsmParser();

#if defined(_WIN32)
        std::wstring executable(32768, L'\0');
        const DWORD length = GetModuleFileNameW(nullptr, executable.data(), static_cast<DWORD>(executable.size()));
        if (!length || length >= executable.size()) throw std::runtime_error("cannot locate C++ worker runtime");
        executable.resize(length);
        const auto directory = std::filesystem::path(executable).parent_path();
#else
        const auto directory = std::filesystem::read_symlink("/proc/self/exe").parent_path();
#endif
        // This is only a virtual mount point: no runtime directory is created.
        const auto runtime = directory / "shgrep.dat.mount";
        startup_phase("mounting shgrep.dat");
        const auto filesystem = shgrep::repl_headers::create_header_filesystem(directory / "shgrep.dat", runtime);
        startup_phase("unpacking C++ headers");
        const auto unpacked = unpack_headers(*filesystem, runtime, directory / "shgrep.dat");
        const auto resource = unpacked / "llvm/lib/clang/" SHGREP_LLVM_VERSION_MAJOR;
        const auto cling_include = unpacked / "cling/include";
        std::vector<std::string> arguments{"shgrep-worker", "-std=c++26", "-fno-color-diagnostics",
            "-fexceptions", "-fcxx-exceptions", "-femulated-tls", "-resource-dir=" + utf8_path(resource)};
#if defined(_WIN32)
        startup_phase("discovering MSVC and Windows SDK");
        const auto installed = discover_runtime(*filesystem);
        arguments.insert(arguments.end(), {"-fms-runtime-lib=dll", "-D_ITERATOR_DEBUG_LEVEL=0",
            "-fms-compatibility-version=" + std::to_string(_MSC_VER / 100) + "." + std::to_string(_MSC_VER % 100),
            "-nostdinc", "-nostdinc++", "-isystem", utf8_path(resource / "include")});
        for (const auto& header : installed.headers) {
            std::error_code ec;
            if (!std::filesystem::is_directory(header, ec))
                throw std::runtime_error("missing or inaccessible C++ compiler include directory: " + utf8_path(header));
            arguments.push_back("-isystem");
            arguments.push_back(utf8_path(header));
        }
#if defined(SHGREP_HAVE_ZLIB)
        // Packed by stage_repl_runtime.cmake; the DLL itself is loaded by the JIT (repl_coff_jit.cpp).
        arguments.push_back("-isystem");
        arguments.push_back(utf8_path(unpacked / "zlib/include"));
#endif
#else
        // Clang discovers the installed native C/C++ SDK; only builtin headers are packed.
#if defined(_LIBCPP_VERSION)
        arguments.emplace_back("-stdlib=libc++");
#else
        arguments.emplace_back("-stdlib=libstdc++");
#if defined(_GLIBCXX_USE_CXX11_ABI)
        arguments.emplace_back("-D_GLIBCXX_USE_CXX11_ABI=" + std::to_string(_GLIBCXX_USE_CXX11_ABI));
#endif
#endif
#endif
        arguments.push_back("-I" + utf8_path(cling_include));
        // Cell source is already in the model request. Keep locations and diagnostic messages
        // without echoing the cell for every candidate constructor or overload.
        if (startup.get("code_mode") && startup.get("code_mode")->boolean()) {
            arguments.emplace_back("-fno-caret-diagnostics");
            arguments.emplace_back("-fshow-overloads=best");
        }
        // Errors only, at most three: a failed cell's reply carried kilobytes of warnings, and every refused cell
        // costs the model a request (bench/REPL-LOSS-INVESTIGATION-2026-11-24.md).
        arguments.emplace_back("-w");
        arguments.emplace_back("-ferror-limit=3");
        // The prelude PCH is named after the prelude and every compiler argument, so another build, toolset or SDK
        // gets its own file.
        std::string pch_shape(prelude_headers);
        for (const auto& argument : arguments) pch_shape += '\n' + argument;
        char pch_name[48];
        std::snprintf(pch_name, sizeof(pch_name), "prelude-%016llx",
                      static_cast<unsigned long long>(fnv1a(pch_shape)));
        const auto prelude_header = unpacked / (std::string(pch_name) + ".hpp");
        const auto prelude_pch = unpacked / (std::string(pch_name) + ".pch");
        std::error_code pch_status;
        const bool use_pch = std::filesystem::is_regular_file(prelude_pch, pch_status) &&
                             std::filesystem::is_regular_file(prelude_header, pch_status);
        if (use_pch) {
            arguments.emplace_back("-include-pch");
            arguments.push_back(utf8_path(prelude_pch));
        }
        std::vector<const char*> compiler_arguments;
        for (const auto& argument : arguments) compiler_arguments.push_back(argument.c_str());
#if defined(_WIN32)
        startup_phase("staging MSVC runtime libraries for the JIT");
        const auto vc_runtime = stage_vc_runtime(installed, session_directory);
        const auto orc_runtime = directory / L"orc_rt-x86_64.lib";
        if (const auto status = std::filesystem::status(orc_runtime); !std::filesystem::is_regular_file(status))
            throw std::runtime_error("C++ REPL requires its JIT runtime " + utf8_path(orc_runtime) +
                                     "; keep orc_rt-x86_64.lib from the same build beside shgrep.exe");
        shgrep::coff_jit::install_cling_jit({
            .orc_runtime = orc_runtime,
            .vc_runtime = vc_runtime,
            .oldnames = installed.library_directories[0] / L"oldnames.lib",  // required by discover_runtime
#if defined(SHGREP_HAVE_ZLIB)
            .zlib_dll = directory / L"zlib1.dll",
#endif
            .bridge = reinterpret_cast<const void*>(&shgrep_cpp_bridge),
            .cxa_atexit = &cling_cxa_atexit,
            .fatal = jit_memory_failure});
#else
        (void)session_directory;
        install_linux_jit();
#endif
        startup_phase("creating Cling interpreter");
        // SAFETY: never destroyed. Cell threads and their thread_local destructors can run JIT code until the process
        // exits; shutdown runs the cells' static destructors explicitly instead.
        auto* owned = new cling::Interpreter(static_cast<int>(compiler_arguments.size()), compiler_arguments.data(),
                                             nullptr);
        if (!owned->isValid()) throw std::runtime_error("cannot create the Cling interpreter\n" + output.take());
        // Cling's DefinitionShadower: a later cell may define a name again, and its definition replaces the earlier
        // one, including the prelude's s (cling DefinitionShadower.cpp).
        owned->getRuntimeOptions().AllowRedefinition = 1;
        interpreter = owned;
        if (use_pch) {
            // A PCH the compiler rejected (for example after a toolset update) leaves the prelude undeclared. Remove
            // it, so the next worker precompiles the prelude again.
            startup_phase("checking the precompiled C++ prelude");
            if (owned->declare("namespace shgrep_prelude_check { using type = std::regex; }\n") !=
                cling::Interpreter::kSuccess) {
                std::error_code ignored;
                std::filesystem::remove(prelude_pch, ignored);
                throw std::runtime_error("the precompiled C++ prelude " + utf8_path(prelude_pch) +
                    " could not be loaded and was removed; the next C++ worker precompiles it again\n" + output.take());
            }
        } else {
            startup_phase("compiling the C++ prelude");
            publish_file(prelude_header, prelude_headers);
            if (owned->declare("#include \"" + utf8_path(prelude_header) + "\"\n") != cling::Interpreter::kSuccess)
                throw std::runtime_error("the C++ prelude failed to compile\n" + output.take());
            startup_phase("precompiling the C++ prelude for later workers");
            try {
                write_prelude_pch(*owned->getCI(), prelude_header, prelude_pch);
            } catch (const std::exception& error) {
                // This worker already has the prelude; later workers compile it again until a PCH exists. The latency
                // trace (SHGREP_LATENCY_TRACE=1) shows this phase.
                const std::string phase = std::string("C++ prelude was not precompiled: ") + error.what();
                startup_phase(phase.substr(0, 200).c_str());
            }
        }
        startup_phase("compiling bootstrap");
        if (owned->declare(std::string(prelude_names) + bootstrap_implementation()) != cling::Interpreter::kSuccess)
            throw std::runtime_error("C++ bootstrap failed to compile\n" + output.take());
#if defined(_WIN32)
        startup_phase("resolving cell runtime and redirecting shared CRT output");
#else
        startup_phase("resolving bootstrap helpers");
#endif
        // A missing address means the bootstrap module failed to link or initialize; the JIT's root causes and
        // Cling's own messages (captured stderr) say why.
        auto lookup = [&](const char* name) {
            void* address = owned->getAddressOfGlobal(name);
            if (address) return address;
            std::string detail = std::string("C++ bootstrap symbol is unavailable: ") + name;
#if defined(_WIN32)
            detail = shgrep::coff_jit::with_jit_errors(std::move(detail));
#endif
            const std::string captured = output.take();
            if (!captured.empty()) detail += "\nCaptured worker output:\n" + captured;
            throw std::runtime_error(detail);
        };
        encode_cell = reinterpret_cast<CellEncoder>(lookup("shgrep_cell_encode"));
        flush_cell = reinterpret_cast<void (*)()>(lookup("shgrep_cell_flush"));
#if defined(_WIN32)
        shgrep::coff_jit::set_cell_runner(reinterpret_cast<int (*)(void (*)())>(lookup("shgrep_cell_run")));
        const auto capture = reinterpret_cast<int (*)(intptr_t, int*)>(lookup("shgrep_cell_capture"));
        auto capture_handle = shgrep::repl_ipc::duplicate(GetStdHandle(STD_OUTPUT_HANDLE));
        int consumed = 0;
        const int capture_error = capture(reinterpret_cast<intptr_t>(capture_handle.value), &consumed);
        if (consumed) capture_handle.value = nullptr; // owned and closed by the cell runtime
        if (capture_error) throw std::runtime_error("cannot redirect the shared C++ runtime output");
#endif
        if (code_work_only) {
            startup_phase("installing code-work execution restriction");
            restrict_worker_program_execution();
        }
        output.reset();
        shgrep::repl_ipc::write(channel_out.value, J::Object{{"kind", "ready"}, {"ok", true}, {"execution_restricted", code_work_only}});
        uint64_t cell = 0;
        for (;;) {
            const J request = channel_reader.read(channel_in.value);
            if (request.get("kind") && request.get("kind")->string() == "shutdown") {
                owned->runAndRemoveStaticDestructors();
                output.flush();
                return 0;
            }
            if (!request.get("code")) throw std::runtime_error("C++ worker requires code");
            output.reset();
            J::Object reply{{"kind", "result"}, {"ok", true}};
            std::string rendered;
            std::string carried_output;  // output kept ahead of the final capture: a note, or a failed attempt's diagnostics
            {
                std::lock_guard lock(channel_mutex);
                cell_active.store(true);
            }
            try {
                const std::string file = "shgrep_cell_" + std::to_string(++cell) + ".cpp";
#if defined(_WIN32)
                (void)shgrep::coff_jit::take_cell_failure();  // only this cell's exceptions count
                (void)shgrep::coff_jit::with_jit_errors({});  // and only this cell's JIT errors
#endif
                report_cell_phase("checking C++ cell syntax");
                const CellParts parts = split_cell(request.get("code")->string());
                if (has_top_level_return(parts.body, owned->getCI()->getLangOpts()))
                    throw std::runtime_error("return is not allowed at the top level of a C++ cell. "
                        "For several Values use std::vector{a, b} as the final expression, or put the statements "
                        "inside a lambda ending with return std::vector{a, b}; }().");
                // Cling unloads a failed input (its declarations and the macros it defined), and the session keeps
                // every earlier cell. The leading #include block still runs as its own input first, so a failing
                // body keeps the headers it included.
                const auto run = [&](const std::string& code, cling::Value* value) {
                    switch (owned->process(code, value, nullptr, /*disableValuePrinting=*/true)) {
                    case cling::Interpreter::kSuccess: break;
                    case cling::Interpreter::kMoreInputExpected:
                        throw std::runtime_error("Parsing failed.\nThe C++ cell is incomplete: a brace, parenthesis, "
                                                 "comment or literal is not closed.");
                    default: {
                        // Compile errors are Cling's diagnostics in the captured output. A link failure has JIT
                        // root causes instead and is not a parse error.
                        std::string failure = "Parsing failed.";
#if defined(_WIN32)
                        if (const auto linked = shgrep::coff_jit::with_jit_errors({}); !linked.empty())
                            failure = linked + "The C++ cell failed to link or initialize; see the JIT errors above.";
#endif
                        throw std::runtime_error(failure);
                    }
                    }
#if defined(_WIN32)
                    throw_cell_failure();
#endif
                };
                if (!parts.head.empty()) {
                    report_cell_phase("compiling/executing C++ cell directives");
                    run("#line 1 \"" + file + "\"\n" + parts.head, nullptr);
                }
                cling::Value value;
                if (parts.body.find_first_not_of(" \t\r\n") != std::string::npos) {
                    report_cell_phase("compiling/executing C++ cell body");
                    const clang::LangOptions& lang_options = owned->getCI()->getLangOpts();
                    // A standard name used without its header: include the header as its own input, which later
                    // cells keep, and compile the input again. An input that failed to compile never ran, so the
                    // second attempt is its first run.
                    const auto run_input = [&](const std::string& input, cling::Value* input_value) {
                        try {
                            run(input, input_value);
                        } catch (const std::runtime_error& error) {
                            if (!std::string_view(error.what()).starts_with("Parsing failed.")) throw;
                            std::string diagnostics = output.take();
                            const auto headers = missing_standard_headers(diagnostics);
                            if (headers.empty()) {
                                carried_output = std::move(diagnostics);
                                throw;
                            }
                            std::string includes, names;
                            for (const auto& header : headers) {
                                includes += "#include " + header + "\n";
                                names += (names.empty() ? "" : ", ") + header;
                            }
                            carried_output = "[C++ cell: added #include " + names + " and compiled the cell again]\n";
                            report_cell_phase("adding missing standard headers to the C++ cell");
                            run("#line 1 \"" + file + "\"\n" + includes, nullptr);
                            run(input, input_value);
                        }
                    };
                    const SplitCell split = split_declarations(parts.body, lang_options);
                    size_t line = parts.body_line;
                    for (const std::string& declaration : split.declarations) {
                        run_input(drop_namespace_capture_defaults(
                            "#line " + std::to_string(line) + " \"" + file + "\"\n" + declaration, lang_options), nullptr);
                        line += static_cast<size_t>(std::count(declaration.begin(), declaration.end(), '\n'));
                    }
                    if (split.statements.find_first_not_of(" \t\r\n") != std::string::npos) {
                        run_input(drop_namespace_capture_defaults(
                            "#line " + std::to_string(line) + " \"" + file + "\"\n" + split.statements, lang_options),
                            &value);
                    }
                }
                report_cell_phase("encoding and releasing C++ result");
                rendered = result_text(value, reply);
            } catch (const shgrep::cpp::IndexWarmingError& error) {
                reply["ok"] = false;
                reply["error"] = error.what();
                reply["error_code"] = "index_warming";
                reply["error_data"] = error.details;
            } catch (const shgrep::cpp::SymbolLookupError& error) {
                reply["ok"] = false;
                reply["error"] = error.what();
                reply["error_code"] = "symbol_lookup";
                reply["error_data"] = error.details;
            } catch (const std::exception& error) {
                reply["ok"] = false;
                reply["error"] = error.what();
            } catch (...) {
                reply["ok"] = false;
                reply["error"] = "C++ cell threw a non-standard exception";
            }
            // Finish in-flight facade calls before returning the cell response.
            std::lock_guard lock(channel_mutex);
            cell_active.store(false);
            cell_phase("collecting C++ output");
            std::string text = carried_output + output.take();
            // "Parsing failed." alone leaves a model retrying an include this build can never provide.
            if (const auto reported = reply.find("error");
                reported != reply.end() && std::holds_alternative<std::string>(reported->second.value) &&
                reported->second.string().starts_with("Parsing failed.")) {
                std::string message = reported->second.string();
                const std::string hint = missing_include_hint(text) + value_member_hint(text);
                if (!hint.empty()) {
                    reported->second = message + hint;
                    reply["usage"] = true;  // the next call fixes it: no "tell the user" banner
                }
            }
            if (!rendered.empty()) {
                if (!text.empty() && text.back() != '\n') text += '\n';
                text += rendered;
            }
            reply["text"] = std::move(text);
            shgrep::repl_ipc::write(channel_out.value, reply);
        }
    } catch (const std::exception& error) {
#if defined(_WIN32)
        if (channel_out.value) {
#else
        if (channel_out.value >= 0) {
#endif
            try { shgrep::repl_ipc::write(channel_out.value, J::Object{
                {"kind", "fatal"}, {"ok", false}, {"error", error.what()}}); } catch (...) {}
        }
        return 1;
    }
}

namespace {
#if defined(_WIN32)
std::string crash_address(const void* pointer) {
    char formatted[64];
    std::snprintf(formatted, sizeof(formatted), "%p", pointer);
    std::string result = formatted;
    HMODULE module = nullptr;
    if (GetModuleHandleExW(GET_MODULE_HANDLE_EX_FLAG_FROM_ADDRESS |
                          GET_MODULE_HANDLE_EX_FLAG_UNCHANGED_REFCOUNT,
                          reinterpret_cast<LPCWSTR>(pointer), &module)) {
        wchar_t path[1024];
        const DWORD length = GetModuleFileNameW(module, path, 1024);
        const auto displacement = reinterpret_cast<uintptr_t>(pointer) -
                                  reinterpret_cast<uintptr_t>(module);
        std::snprintf(formatted, sizeof(formatted), "+0x%llX",
                      static_cast<unsigned long long>(displacement));
        result += " (";
        if (length && length < 1024)
            result += utf8_path(std::filesystem::path(std::wstring(path, length)).filename());
        else
            result += "module";
        result += formatted;
        result += ')';
    } else if (const std::string symbol = shgrep::coff_jit::describe_jit_address(pointer); !symbol.empty()) {
        result += " (JIT " + symbol + ')';  // cell code lies in no module
    }
    return result;
}

int report_worker_exception(EXCEPTION_POINTERS* exception) noexcept {
    // Let ordinary C++ exceptions reach the existing C++ boundary unchanged.
    if (!exception || !exception->ExceptionRecord ||
        exception->ExceptionRecord->ExceptionCode == 0xE06D7363u)
        return EXCEPTION_CONTINUE_SEARCH;
    try {
        const auto& record = *exception->ExceptionRecord;
        char code[32];
        std::snprintf(code, sizeof(code), "0x%08lX", record.ExceptionCode);
        std::string detail = std::string("Unhandled Windows exception ") + code +
                             "\nFault address: " + crash_address(record.ExceptionAddress);
        if ((record.ExceptionCode == EXCEPTION_ACCESS_VIOLATION ||
             record.ExceptionCode == EXCEPTION_GUARD_PAGE) && record.NumberParameters >= 2) {
            detail += "\nMemory access: " + std::to_string(record.ExceptionInformation[0]) +
                      "; address: " + crash_address(reinterpret_cast<const void*>(
                          record.ExceptionInformation[1]));
        }
        // Filters run before stack unwinding. Include the original fault address
        // separately because this best-effort trace also contains SEH frames.
        void* frames[32]{};
        const USHORT count = CaptureStackBackTrace(0, 32, frames, nullptr);
        detail += "\nException-filter stack (module offsets):";
        for (USHORT i = 0; i < count; ++i)
            detail += "\n  " + std::to_string(i) + ": " + crash_address(frames[i]);
        if (!count) detail += " unavailable";
        if (channel_out.value)
            shgrep::repl_ipc::write(channel_out.value, J::Object{
                {"kind", "fatal"}, {"ok", false}, {"error", std::move(detail)}});
    } catch (...) {
        // Diagnostics must never turn an unhandled failure into recovery.
    }
    return EXCEPTION_CONTINUE_SEARCH;
}

// Keep SEH in a function with no C++ objects requiring unwinding (/EHsc).
int run_guarded_worker_session() {
    __try {
        return run_repl_worker_session();
    } __except (report_worker_exception(GetExceptionInformation())) {
        return 1;
    }
}

#endif // Windows exception reporting
} // namespace

int shgrep::run_compiler_worker() {
#if defined(__linux__)
    // Limit each isolated worker before LLVM parses or executes user code.
    const rlimit memory{1ull << 30, 1ull << 30};
    const rlimit core{0, 0};
    if (::setrlimit(RLIMIT_AS, &memory) != 0 || ::setrlimit(RLIMIT_CORE, &core) != 0)
        throw std::runtime_error("cannot apply C++ worker resource limits");
#endif
    int result = 1;
    // The interpreter and both TLS/global teardown stay on this persistent execution thread. Parsing the bootstrap
    // headers needs Clang's requested compiler stack. The Cling SDK builds LLVM with LLVM_ENABLE_THREADS=OFF, where
    // llvm::thread runs its function inline on the caller's stack, so the thread is created here.
    struct Execution {
        int* result;
        static void run(Execution& self) {
            clang::noteBottomOfStack();
#if defined(_WIN32)
            *self.result = run_guarded_worker_session();
#else
            *self.result = run_repl_worker_session();
#endif
        }
    } execution{&result};
#if defined(_WIN32)
    const HANDLE thread = CreateThread(nullptr, clang::DesiredStackSize, [](void* context) -> DWORD {
        Execution::run(*static_cast<Execution*>(context));
        return 0;
    }, &execution, STACK_SIZE_PARAM_IS_A_RESERVATION, nullptr);
    if (!thread)
        throw std::runtime_error("cannot create C++ compiler execution thread (Windows error " +
                                 std::to_string(GetLastError()) + ")");
    WaitForSingleObject(thread, INFINITE);
    CloseHandle(thread);
#else
    pthread_attr_t attributes;
    if (int error = ::pthread_attr_init(&attributes))
        throw std::system_error(error, std::generic_category(), "cannot create C++ compiler execution thread");
    pthread_t thread;
    int error = ::pthread_attr_setstacksize(&attributes, clang::DesiredStackSize);
    if (!error)
        error = ::pthread_create(&thread, &attributes, [](void* context) -> void* {
            Execution::run(*static_cast<Execution*>(context));
            return nullptr;
        }, &execution);
    ::pthread_attr_destroy(&attributes);
    if (error) throw std::system_error(error, std::generic_category(), "cannot create C++ compiler execution thread");
    ::pthread_join(thread, nullptr);
#endif
    interpreter = nullptr;
    return result;
}
