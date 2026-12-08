#include "repl_coff_jit.hpp"
#include <cling/Interpreter/JITConfiguration.h>
#include <llvm/ExecutionEngine/JITLink/JITLink.h>
#include <llvm/ExecutionEngine/JITLink/JITLinkMemoryManager.h>
#include <llvm/ExecutionEngine/JITLink/x86_64.h>
#include <llvm/ExecutionEngine/Orc/ExecutionUtils.h>
#include <llvm/ExecutionEngine/Orc/IRCompileLayer.h>
#include <llvm/ExecutionEngine/Orc/IRTransformLayer.h>
#include <llvm/ExecutionEngine/Orc/JITTargetMachineBuilder.h>
#include <llvm/ExecutionEngine/Orc/LLJIT.h>
#include <llvm/ExecutionEngine/Orc/MapperJITLinkMemoryManager.h>
#include <llvm/ExecutionEngine/Orc/MemoryMapper.h>
#include <llvm/ExecutionEngine/Orc/ObjectLinkingLayer.h>
#include <llvm/ExecutionEngine/Orc/Shared/AllocationActions.h>
#include <llvm/ExecutionEngine/Orc/Shared/MemoryFlags.h>
#include <llvm/IR/Constants.h>
#include <llvm/IR/IRBuilder.h>
#include <llvm/IR/Module.h>
#include <llvm/BinaryFormat/Magic.h>
#include <llvm/Demangle/Demangle.h>
#include <llvm/Object/Archive.h>
#include <llvm/Object/COFF.h>
#include <llvm/Support/DynamicLibrary.h>
#include <llvm/Support/MemoryBuffer.h>
#include <llvm/Support/Endian.h>
#include <llvm/Support/Memory.h>
#include <llvm/Support/Process.h>
#include <llvm/Transforms/Utils/ModuleUtils.h>
#include <windows.h>
#include <malloc.h>
#include <algorithm>
#include <atomic>
#include <chrono>
#include <climits>
#include <condition_variable>
#include <cstddef>
#include <cstdio>
#include <cstdlib>
#include <cstring>
#include <iterator>
#include <map>
#include <memory>
#include <mutex>
#include <new>
#include <stdexcept>
#include <unordered_set>
#include <utility>
#include <vector>

namespace {
// MemProt's | and & live in namespace llvm, which argument-dependent lookup from llvm::orc does not search.
LLVM_ENABLE_BITMASK_ENUMS_IN_NAMESPACE();
using llvm::orc::ExecutorAddr;
using shgrep::coff_jit::CellFailure;
using shgrep::coff_jit::FailureKind;

llvm::Error jit_error(const std::string& message) {
    return llvm::createStringError(llvm::inconvertibleErrorCode(), "%s", message.c_str());
}
std::string windows_error(DWORD code) { return "Windows error " + std::to_string(code); }
std::string utf8(const std::filesystem::path& path) {
    const auto text = path.u8string();
    return {reinterpret_cast<const char*>(text.data()), text.size()};
}

// Root causes ORC reported through ExecutionSession::reportError, oldest first; see with_jit_errors.
std::mutex session_error_mutex;
std::string session_errors;  // session_error_mutex

void report_session_error(llvm::Error error) {
    const std::string text = llvm::toString(std::move(error));
    std::lock_guard lock(session_error_mutex);
    constexpr size_t limit = 16 * 1024;
    if (session_errors.size() >= limit) return;
    if (!session_errors.empty()) session_errors += '\n';
    session_errors += "JIT error: " + text.substr(0, limit - session_errors.size());
}

// ---- Thread-local storage -------------------------------------------------------------------------------------
// JITLink has no native COFF TLS, so the JIT target machine lowers every thread_local to emulated TLS. The worker
// provides the emulated-TLS runtime and the MSVC TLS hooks that Clang's MS ABI code calls; the msvcrt.lib versions
// use native TLS (_tls_index) and cannot be linked into JIT memory.

// SAFETY: the layout of compiler-rt's __emutls_control, which LLVM's emulated-TLS lowering emits for each variable.
struct EmutlsControl {
    size_t size;
    size_t align;
    uintptr_t index;      // 0 until first use, then a 1-based slot number
    const void* initial;  // template for a non-zero initializer, or null
};
static_assert(sizeof(EmutlsControl) == 32 && offsetof(EmutlsControl, initial) == 24);

std::mutex emutls_mutex;
uintptr_t emutls_slots = 0;  // emutls_mutex

// Dynamic initializers of thread_local variables (.CRT$XDU entries), in link order. Append-only: every thread keeps
// its position in this vector, so a removed entry becomes a null slot instead of shortening it.
std::mutex tls_initializer_mutex;
std::vector<void (*)()> tls_initializers;            // tls_initializer_mutex; null once its resource was removed
std::unordered_set<uint64_t> tls_initializer_seen;   // tls_initializer_mutex
std::map<llvm::orc::ResourceKey, std::vector<uint64_t>> tls_initializer_keys;  // tls_initializer_mutex
std::atomic<size_t> tls_initializer_count{0};

// One per thread that touched cell TLS. A thread's destructors run when it exits; the execution thread runs its own
// earlier, in CellPlatformSupport::deinitialize, while cell code is still mapped.
struct CellThread {
    std::vector<void*> objects;            // emulated TLS slots, index - 1
    std::vector<void (*)()> destructors;   // __tlregdtor registrations, run newest first
    size_t initializers_run = 0;           // prefix of tls_initializers already run on this thread
    bool initializing = false;
    void run_destructors() noexcept {
        while (!destructors.empty()) {
            const auto destructor = destructors.back();
            destructors.pop_back();
            destructor();
        }
    }
    CellThread() = default;
    CellThread(const CellThread&) = delete;
    CellThread& operator=(const CellThread&) = delete;
    ~CellThread() {
        run_destructors();
        for (void* object : objects) _aligned_free(object);
    }
};
thread_local CellThread cell_thread;

// The host functions below use the x64 C calling convention; JIT code reaches them through host_graph's stubs.
void* shgrep_emutls_get_address(EmutlsControl* control) {
    std::atomic_ref<uintptr_t> slot(control->index);
    uintptr_t index = slot.load(std::memory_order_acquire);
    if (!index) {
        std::lock_guard lock(emutls_mutex);
        index = slot.load(std::memory_order_relaxed);
        if (!index) {
            index = ++emutls_slots;
            slot.store(index, std::memory_order_release);
        }
    }
    auto& objects = cell_thread.objects;
    if (objects.size() < index) objects.resize(index, nullptr);
    void*& object = objects[index - 1];
    if (!object) {
        const size_t size = std::max<size_t>(control->size, 1);
        object = _aligned_malloc(size, std::max<size_t>(control->align, alignof(void*)));
        if (!object) throw std::bad_alloc();
        if (control->initial) std::memcpy(object, control->initial, control->size);
        else std::memset(object, 0, size);
    }
    return object;
}

// Clang declares __tlregdtor nounwind and the CRT contract returns non-zero on failure.
int shgrep_tlregdtor(void (*destructor)()) noexcept {
    try {
        cell_thread.destructors.push_back(destructor);
        return 0;
    } catch (const std::bad_alloc&) {
        return -1;
    }
}

// Every access to a dynamically initialized thread_local calls this (the cells' __tls_guard is never set, because
// later cells add initializers). It runs, on the calling thread, each registered initializer it has not run yet.
// A throwing initializer terminates the process, as it does under the MSVC runtime.
void shgrep_dyn_tls_on_demand_init() noexcept {
    auto& thread = cell_thread;
    if (thread.initializing) return;  // an initializer reading another thread_local
    thread.initializing = true;
    while (thread.initializers_run < tls_initializer_count.load(std::memory_order_acquire)) {
        void (*initializer)() = nullptr;
        {
            std::lock_guard lock(tls_initializer_mutex);
            initializer = tls_initializers[thread.initializers_run];
        }
        ++thread.initializers_run;
        if (initializer) initializer();  // null: the initializer code was unloaded
    }
    thread.initializing = false;
}

// Named by Clang's /include:__dyn_tls_init directive; dynamic TLS initialization runs on demand instead.
void shgrep_dyn_tls_init(void*, unsigned long, void*) noexcept {}

void register_tls_initializers(llvm::orc::ResourceKey key, const std::vector<uint64_t>& addresses) {
    std::lock_guard lock(tls_initializer_mutex);
    auto& registered = tls_initializer_keys[key];
    for (const auto address : addresses) {
        if (!tls_initializer_seen.insert(address).second) continue;
        tls_initializers.push_back(reinterpret_cast<void (*)()>(static_cast<uintptr_t>(address)));
        registered.push_back(address);
    }
    tls_initializer_count.store(tls_initializers.size(), std::memory_order_release);
}

// Cling unloads a rolled-back transaction's code; its initializers must not run for a thread that starts later.
void unregister_tls_initializers(llvm::orc::ResourceKey key) {
    std::lock_guard lock(tls_initializer_mutex);
    const auto found = tls_initializer_keys.find(key);
    if (found == tls_initializer_keys.end()) return;
    for (const auto address : found->second) {
        for (auto& initializer : tls_initializers)
            if (initializer && reinterpret_cast<uintptr_t>(initializer) == address) { initializer = nullptr; break; }
        tls_initializer_seen.erase(address);
    }
    tls_initializer_keys.erase(found);
}

void transfer_tls_initializers(llvm::orc::ResourceKey destination, llvm::orc::ResourceKey source) {
    std::lock_guard lock(tls_initializer_mutex);
    const auto found = tls_initializer_keys.find(source);
    if (found == tls_initializer_keys.end()) return;
    auto addresses = std::move(found->second);
    tls_initializer_keys.erase(found);
    auto& target = tls_initializer_keys[destination];
    target.insert(target.end(), addresses.begin(), addresses.end());
}

// ---- Thread-safe function-local statics -----------------------------------------------------------------------
// MS ABI guards compare the guard with the per-thread _Init_thread_epoch and call these on the slow path. The
// epoch stays INT_MIN on every thread, so every access to an initialized static takes the lock-free path below.
constexpr int static_uninitialized = 0;
constexpr int static_initializing = -1;
std::mutex static_mutex;
std::condition_variable static_changed;
int static_epoch = INT_MIN;  // static_mutex

void shgrep_init_thread_header(int* guard) noexcept {
    std::atomic_ref<int> state(*guard);
    if (const int value = state.load(std::memory_order_acquire);
        value != static_uninitialized && value != static_initializing) return;
    std::unique_lock lock(static_mutex);
    for (;;) {
        const int value = state.load(std::memory_order_relaxed);
        if (value == static_uninitialized) {
            state.store(static_initializing, std::memory_order_relaxed);
            return;  // the caller initializes, then calls the footer or abort
        }
        if (value != static_initializing) return;  // another thread finished it
        static_changed.wait(lock);
    }
}
void shgrep_init_thread_footer(int* guard) noexcept {
    {
        std::lock_guard lock(static_mutex);
        ++static_epoch;
        std::atomic_ref<int>(*guard).store(static_epoch, std::memory_order_release);
    }
    static_changed.notify_all();
}
void shgrep_init_thread_abort(int* guard) noexcept {
    {
        std::lock_guard lock(static_mutex);
        std::atomic_ref<int>(*guard).store(static_uninitialized, std::memory_order_release);
    }
    static_changed.notify_all();
}

// ---- C++ throw ------------------------------------------------------------------------------------------------
// Replaces the ORC runtime's _CxxThrowException, which aborts the worker for `throw;` (MS ABI rethrow passes no
// ThrowInfo) and takes its JITDylib lock on every throw. All cell code and its ThrowInfo records live in the main
// JITDylib, so their image-relative fields use its __ImageBase.
using RuntimeThrow = void (*)(void*, void*);
uintptr_t cell_image_base = 0;      // set once, before any cell runs
RuntimeThrow runtime_throw = nullptr;  // vcruntime140.dll!_CxxThrowException

[[noreturn]] void shgrep_cxx_throw_exception(void* object, void* info) {
    if (!info) {
        runtime_throw(nullptr, nullptr);  // rethrow: the runtime reraises its current exception
        std::abort();
    }
    constexpr DWORD msvc_exception = 0xE06D7363;      // 'msc' | 0xE0000000
    constexpr ULONG_PTR magic = 0x19930520, pure_magic = 0x01994000;
    constexpr uint32_t pure_attribute = 0x8;          // TI_IsPure
    uint32_t attributes = 0;
    std::memcpy(&attributes, info, sizeof(attributes));
    const ULONG_PTR parameters[] = {(attributes & pure_attribute) ? pure_magic : magic,
                                    reinterpret_cast<ULONG_PTR>(object), reinterpret_cast<ULONG_PTR>(info),
                                    static_cast<ULONG_PTR>(cell_image_base)};
    RaiseException(msvc_exception, EXCEPTION_NONCONTINUABLE, static_cast<DWORD>(std::size(parameters)), parameters);
    std::abort();  // a noncontinuable exception does not return
}

// ---- Cell initializers ----------------------------------------------------------------------------------------
// The ORC runtime runs .CRT$XC* initializers inside dlopen/dlupdate while holding its JITDylib lock, and any
// exception from them would unwind through ORC runtime and LLVM frames built without C++ exceptions. Cell modules
// therefore only queue their initializers there; CellPlatformSupport runs the queue after the ORC runtime returns,
// through the bootstrap's shgrep_cell_run, which catches every exception.
std::mutex cell_mutex;
std::vector<void (*)()> pending_initializers;  // cell_mutex
std::optional<CellFailure> cell_failure;       // cell_mutex
std::unordered_set<uintptr_t> started_initializers;  // the execution thread only
std::atomic<int (*)(void (*)())> cell_runner{nullptr};

// Called from orc_rt frames, which cannot unwind: an allocation failure here terminates the worker.
void shgrep_cell_enqueue(void (*initializer)()) noexcept {
    std::lock_guard lock(cell_mutex);
    pending_initializers.push_back(initializer);
}

void shgrep_cell_failed(int kind, const char* type, const char* message, const char* details) noexcept {
    try {
        std::lock_guard lock(cell_mutex);
        if (cell_failure) return;  // keep the first exception of the cell
        cell_failure = CellFailure{static_cast<FailureKind>(kind), type ? type : "", message ? message : "",
                                   details ? details : ""};
    } catch (const std::bad_alloc&) {
        // run_cell_initializers records a generic failure when the runner reports one without a record.
    }
}

llvm::Error run_cell_initializers() {
    try {
        std::vector<void (*)()> batch;
        {
            std::lock_guard lock(cell_mutex);
            batch.swap(pending_initializers);
        }
        const auto runner = cell_runner.load();
        for (const auto initializer : batch) {
            // A COMDAT initializer (inline or template variable) emitted again by a later cell binds to the first
            // definition; run it once.
            if (!started_initializers.insert(reinterpret_cast<uintptr_t>(initializer)).second) continue;
            if (!runner) {
                initializer();  // bootstrap: shgrep_cell_run is not linked yet
                continue;
            }
            if (runner(initializer) == 0) continue;
            std::lock_guard lock(cell_mutex);
            if (!cell_failure) cell_failure = CellFailure{FailureKind::unknown, {}, "C++ cell threw an exception", {}};
            break;  // the cell's later statements do not run
        }
        return llvm::Error::success();
    } catch (const std::exception& error) {
        return jit_error(std::string("C++ bootstrap initializer failed: ") + error.what());
    } catch (...) {
        return jit_error("C++ bootstrap initializer threw a non-standard exception");
    }
}

class CellPlatformSupport final : public llvm::orc::LLJIT::PlatformSupport {
    llvm::orc::ORCPlatformSupport native_;
public:
    explicit CellPlatformSupport(llvm::orc::LLJIT& jit) : native_(jit) {}
    llvm::Error initialize(llvm::orc::JITDylib& library) override {
        if (auto error = native_.initialize(library)) {
            std::lock_guard lock(cell_mutex);
            pending_initializers.clear();
            return error;
        }
        return run_cell_initializers();
    }
    llvm::Error deinitialize(llvm::orc::JITDylib& library) override {
        // The execution thread outlives the JIT; its TLS destructors must run while their code is mapped, also
        // those that cell globals' destructors register during deinitialization.
        cell_thread.run_destructors();
        auto error = native_.deinitialize(library);
        cell_thread.run_destructors();
        return error;
    }
};

// Replaces llvm.global_ctors with one default-priority initializer that queues the original ones in priority
// order. The ORC runtime indexes initializer subsections by the last letter of .CRT$XC*, so a prioritized section
// such as .CRT$XCT00101 would also be misfiled.
llvm::Error queue_initializers(llvm::Module& module) {
    auto* table = module.getNamedGlobal("llvm.global_ctors");
    if (!table) return llvm::Error::success();
    std::vector<std::pair<uint64_t, llvm::Constant*>> initializers;
    if (table->hasInitializer() && !table->getInitializer()->isNullValue()) {
        auto* entries = llvm::dyn_cast<llvm::ConstantArray>(table->getInitializer());
        if (!entries) return jit_error("unsupported C++ initializer table in " + module.getModuleIdentifier());
        for (const auto& operand : entries->operands()) {
            auto* entry = llvm::dyn_cast<llvm::ConstantStruct>(operand.get());
            auto* priority = entry && entry->getNumOperands() >= 2
                ? llvm::dyn_cast<llvm::ConstantInt>(entry->getOperand(0)) : nullptr;
            if (!priority)
                return jit_error("unsupported C++ initializer entry in " + module.getModuleIdentifier());
            auto* function = llvm::cast<llvm::Constant>(entry->getOperand(1));
            if (!function->isNullValue()) initializers.emplace_back(priority->getZExtValue(), function);
        }
    }
    // A table of null entries stays: ORC already announced an initializer symbol for this module, and the COFF
    // platform defines it only on an emitted .CRT$XC* section. The ORC runtime skips null entries.
    if (initializers.empty()) return llvm::Error::success();
    table->eraseFromParent();
    std::stable_sort(initializers.begin(), initializers.end(),
                     [](const auto& left, const auto& right) { return left.first < right.first; });
    auto& context = module.getContext();
    auto* void_type = llvm::Type::getVoidTy(context);
    const auto enqueue = module.getOrInsertFunction("shgrep_cell_enqueue",
        llvm::FunctionType::get(void_type, {llvm::PointerType::getUnqual(context)}, false));
    auto* queue = llvm::Function::Create(llvm::FunctionType::get(void_type, false),
                                         llvm::GlobalValue::InternalLinkage, "__shgrep_queue_initializers", module);
    llvm::IRBuilder<> builder(llvm::BasicBlock::Create(context, "entry", queue));
    for (const auto& initializer : initializers) builder.CreateCall(enqueue, {initializer.second});
    builder.CreateRetVoid();
    llvm::appendToGlobalCtors(module, queue, 65535);
    return llvm::Error::success();
}

// Two COFF link checks and fixes for every graph:
// 1. dllimport data. __imp_X must stay an external symbol, so COFFPlatform's DLLImportDefinitionGenerator defines it
//    as a pointer to the real X while direct calls get a jump stub. JITLink 22's COFF x86-64 linker adds no
//    post-prune pass. JITLink 23 added synthesizeIATEntries there, which defines each __imp_X as a slot holding X's
//    jump stub; the slot of a data import (std::cout, __orc_rt_jit_dispatch_ctx) then points at code (live under
//    LLVM 23: a crash in _Mtx_lock inside ExecutionSession::runJITDispatchHandler). Any post-prune pass therefore
//    fails the link with a message, instead of a crash, until this plugin is updated for that LLVM.
// 2. .CRT$XD* (thread_local dynamic initializer) pointers. JITLink would dead-strip these unreferenced sections, and
//    the ORC runtime does not run them; they are registered once the object is emitted.
class CoffLinkPlugin final : public llvm::orc::LinkGraphLinkingLayer::Plugin {
    std::mutex mutex_;
    std::map<const llvm::orc::MaterializationResponsibility*, std::vector<uint64_t>> found_;  // mutex_

    static bool tls_initializer_section(llvm::StringRef name) { return name.starts_with(".CRT$XD"); }

public:
    void modifyPassConfig(llvm::orc::MaterializationResponsibility& responsibility, llvm::jitlink::LinkGraph& graph,
                          llvm::jitlink::PassConfiguration& config) override {
        // This plugin is added before any other, so the post-prune list holds only link_COFF_x86_64's passes.
        if (graph.getTargetTriple().isOSBinFormatCOFF() && !config.PostPrunePasses.empty())
            config.PrePrunePasses.insert(config.PrePrunePasses.begin(), [](llvm::jitlink::LinkGraph& failed) {
                return jit_error("unexpected JITLink COFF post-prune passes in " + failed.getName() +
                                 "; src/repl_coff_jit.cpp CoffLinkPlugin must be updated for this LLVM");
            });
        config.PrePrunePasses.push_back([](llvm::jitlink::LinkGraph& graph) -> llvm::Error {
            for (auto& section : graph.sections()) {
                if (!tls_initializer_section(section.getName())) continue;
                std::vector<llvm::jitlink::Block*> blocks(section.blocks().begin(), section.blocks().end());
                for (auto* block : blocks) graph.addAnonymousSymbol(*block, 0, block->getSize(), false, true);
            }
            return llvm::Error::success();
        });
        config.PostFixupPasses.push_back([this, &responsibility](llvm::jitlink::LinkGraph& graph) -> llvm::Error {
            std::vector<llvm::jitlink::Block*> blocks;
            for (auto& section : graph.sections())
                if (tls_initializer_section(section.getName()))
                    blocks.insert(blocks.end(), section.blocks().begin(), section.blocks().end());
            if (blocks.empty()) return llvm::Error::success();
            std::sort(blocks.begin(), blocks.end(),
                      [](const auto* left, const auto* right) { return left->getAddress() < right->getAddress(); });
            std::vector<uint64_t> addresses;
            for (const auto* block : blocks) {
                if (block->isZeroFill()) continue;
                const auto content = block->getContent();
                for (size_t offset = 0; offset + 8 <= content.size(); offset += 8)
                    if (const uint64_t address = llvm::support::endian::read64le(content.data() + offset))
                        addresses.push_back(address);
            }
            std::lock_guard lock(mutex_);
            found_[&responsibility] = std::move(addresses);
            return llvm::Error::success();
        });
    }
    llvm::Error notifyEmitted(llvm::orc::MaterializationResponsibility& responsibility) override {
        std::vector<uint64_t> addresses;
        {
            std::lock_guard lock(mutex_);
            const auto found = found_.find(&responsibility);
            if (found == found_.end()) return llvm::Error::success();
            addresses = std::move(found->second);
            found_.erase(found);
        }
        return responsibility.withResourceKeyDo([&](llvm::orc::ResourceKey key) {
            register_tls_initializers(key, addresses);
        });
    }
    llvm::Error notifyFailed(llvm::orc::MaterializationResponsibility& responsibility) override {
        std::lock_guard lock(mutex_);
        found_.erase(&responsibility);
        return llvm::Error::success();
    }
    llvm::Error notifyRemovingResources(llvm::orc::JITDylib&, llvm::orc::ResourceKey key) override {
        unregister_tls_initializers(key);
        return llvm::Error::success();
    }
    void notifyTransferringResources(llvm::orc::JITDylib&, llvm::orc::ResourceKey destination,
                                     llvm::orc::ResourceKey source) override {
        transfer_tls_initializers(destination, source);
    }
};

// ---- Crash symbols --------------------------------------------------------------------------------------------
// Named defined symbols of every emitted graph, by address, for describe_jit_address. Entries follow ORC resource
// keys, so code that Cling unloads (a rolled-back transaction) leaves the table with its memory.
struct JitSymbol {
    uint64_t end = 0;
    std::string name;
    std::shared_ptr<const std::string> object;
    llvm::orc::ResourceKey key = 0;
};
std::mutex jit_symbol_mutex;
std::map<uint64_t, JitSymbol> jit_symbols;                            // jit_symbol_mutex; by start address
std::map<llvm::orc::ResourceKey, std::vector<uint64_t>> jit_symbol_keys;  // jit_symbol_mutex; starts per key

class CrashSymbolPlugin final : public llvm::orc::LinkGraphLinkingLayer::Plugin {
    struct Pending {
        std::shared_ptr<const std::string> object;
        std::vector<std::pair<uint64_t, JitSymbol>> symbols;
    };
    std::mutex mutex_;
    std::map<const llvm::orc::MaterializationResponsibility*, Pending> pending_;  // mutex_

public:
    void modifyPassConfig(llvm::orc::MaterializationResponsibility& responsibility, llvm::jitlink::LinkGraph&,
                          llvm::jitlink::PassConfiguration& config) override {
        config.PostFixupPasses.push_back([this, &responsibility](llvm::jitlink::LinkGraph& graph) -> llvm::Error {
            Pending found{std::make_shared<const std::string>(graph.getName()), {}};
            for (const auto* symbol : graph.defined_symbols()) {
                if (!symbol->hasName() || !symbol->getSize()) continue;
                const uint64_t start = symbol->getAddress().getValue();
                found.symbols.emplace_back(start, JitSymbol{start + symbol->getSize(), (*symbol->getName()).str(),
                                                            found.object, 0});
            }
            std::lock_guard lock(mutex_);
            pending_[&responsibility] = std::move(found);
            return llvm::Error::success();
        });
    }
    llvm::Error notifyEmitted(llvm::orc::MaterializationResponsibility& responsibility) override {
        Pending found;
        {
            std::lock_guard lock(mutex_);
            const auto it = pending_.find(&responsibility);
            if (it == pending_.end()) return llvm::Error::success();
            found = std::move(it->second);
            pending_.erase(it);
        }
        return responsibility.withResourceKeyDo([&](llvm::orc::ResourceKey key) {
            std::lock_guard lock(jit_symbol_mutex);
            auto& starts = jit_symbol_keys[key];
            for (auto& [start, symbol] : found.symbols) {
                symbol.key = key;
                jit_symbols.insert_or_assign(start, std::move(symbol));
                starts.push_back(start);
            }
        });
    }
    llvm::Error notifyFailed(llvm::orc::MaterializationResponsibility& responsibility) override {
        std::lock_guard lock(mutex_);
        pending_.erase(&responsibility);
        return llvm::Error::success();
    }
    llvm::Error notifyRemovingResources(llvm::orc::JITDylib&, llvm::orc::ResourceKey key) override {
        std::lock_guard lock(jit_symbol_mutex);
        const auto starts = jit_symbol_keys.find(key);
        if (starts == jit_symbol_keys.end()) return llvm::Error::success();
        for (const uint64_t start : starts->second)
            if (const auto it = jit_symbols.find(start); it != jit_symbols.end() && it->second.key == key)
                jit_symbols.erase(it);
        jit_symbol_keys.erase(starts);
        return llvm::Error::success();
    }
    void notifyTransferringResources(llvm::orc::JITDylib&, llvm::orc::ResourceKey destination,
                                     llvm::orc::ResourceKey source) override {
        std::lock_guard lock(jit_symbol_mutex);
        const auto starts = jit_symbol_keys.find(source);
        if (starts == jit_symbol_keys.end()) return;
        std::vector<uint64_t> moved = std::move(starts->second);
        jit_symbol_keys.erase(starts);
        auto& target = jit_symbol_keys[destination];
        for (const uint64_t start : moved)
            if (const auto it = jit_symbols.find(start); it != jit_symbols.end() && it->second.key == source) {
                it->second.key = destination;
                target.push_back(start);
            }
    }
};

// ---- COFF objects ---------------------------------------------------------------------------------------------
// JITLink registers a COMDAT section's symbol only when an external symbol of that section exports it
// (COFFLinkGraphBuilder::exportCOMDATSymbol, also on LLVM main). MSVC builds the runtime libraries with /Gy, so each
// static function sits in a COMDAT with only static symbols; a relocation against such a section symbol fails with
// "Could not find symbol at given index". Such a COMDAT never merges with another object, so it links as an ordinary
// section: this clears its COMDAT flag in a copy of the object. Sections that export a symbol keep COMDAT, so their
// definitions stay weak, as ORC's object interface (computed from the original object) declares them.
// winnt.h defines the IMAGE_* names as macros, so the COFF values are spelled out here.
constexpr uint32_t coff_comdat_section = 0x00001000;  // IMAGE_SCN_LNK_COMDAT
constexpr uint8_t coff_static_symbol = 3;             // IMAGE_SYM_CLASS_STATIC
constexpr uint8_t coff_associative = 5;               // IMAGE_COMDAT_SELECT_ASSOCIATIVE

llvm::Expected<std::unique_ptr<llvm::MemoryBuffer>> prepare_coff_object(std::unique_ptr<llvm::MemoryBuffer> object) {
    if (llvm::identify_magic(object->getBuffer()) != llvm::file_magic::coff_object) return std::move(object);
    auto parsed = llvm::object::COFFObjectFile::create(object->getMemBufferRef());
    if (!parsed) return parsed.takeError();
    const auto& file = **parsed;
    const uint32_t symbols = file.getNumberOfSymbols();
    // JITLink registers a COMDAT section symbol when a later external symbol of that section exports it; ORC's
    // object interface marks that same symbol weak. Only sections with no external symbol at all stay unregistered,
    // and those export nothing, so clearing their COMDAT flag leaves the object's interface unchanged.
    std::vector<bool> exported(file.getNumberOfSections() + 1, false);
    std::vector<int32_t> candidates;  // non-associative COMDAT sections, by section number
    for (uint32_t index = 0; index < symbols;) {
        auto symbol = file.getSymbol(index);
        if (!symbol) return symbol.takeError();
        const int32_t section_number = symbol->getSectionNumber();
        if (section_number > 0 && static_cast<size_t>(section_number) < exported.size()) {
            const auto* definition = symbol->getSectionDefinition();
            if (definition && symbol->getStorageClass() == coff_static_symbol &&
                definition->Selection != coff_associative)
                candidates.push_back(section_number);
            else if (symbol->isExternal())
                exported[static_cast<size_t>(section_number)] = true;
        }
        index += 1 + symbol->getNumberOfAuxSymbols();
    }
    std::vector<size_t> header_offsets;  // section headers whose COMDAT flag is cleared
    for (const int32_t section_number : candidates) {
        if (exported[static_cast<size_t>(section_number)]) continue;
        auto section = file.getSection(section_number);
        if (!section) return section.takeError();
        if ((*section)->Characteristics & coff_comdat_section)
            header_offsets.push_back(static_cast<size_t>(
                reinterpret_cast<const char*>(*section) - object->getBufferStart()));
    }
    if (header_offsets.empty()) return std::move(object);
    auto copy = llvm::WritableMemoryBuffer::getNewUninitMemBuffer(object->getBufferSize(),
                                                                  object->getBufferIdentifier());
    if (!copy) return jit_error("cannot copy " + object->getBufferIdentifier().str() + " for the C++ JIT");
    std::memcpy(copy->getBufferStart(), object->getBufferStart(), object->getBufferSize());
    for (const size_t header : header_offsets) {
        char* field = copy->getBufferStart() + header + offsetof(llvm::object::coff_section, Characteristics);
        llvm::support::endian::write32le(field, llvm::support::endian::read32le(field) & ~coff_comdat_section);
    }
    return std::unique_ptr<llvm::MemoryBuffer>(std::move(copy));
}

// Links every object, including MSVC runtime archive members the COFF platform loads, through prepare_coff_object.
// Graph errors name the object, which ORC's own message does not.
class CellObjectLinkingLayer final : public llvm::orc::ObjectLinkingLayer {
public:
    using ObjectLinkingLayer::ObjectLinkingLayer;
    void emit(std::unique_ptr<llvm::orc::MaterializationResponsibility> responsibility,
              std::unique_ptr<llvm::MemoryBuffer> object) override {
        const std::string name = object->getBufferIdentifier().str();
        auto failed = [&](llvm::Error error) {
            getExecutionSession().reportError(jit_error(name + ": " + llvm::toString(std::move(error))));
            responsibility->failMaterialization();
        };
        auto prepared = prepare_coff_object(std::move(object));
        if (!prepared) return failed(prepared.takeError());
        auto graph = llvm::jitlink::createLinkGraphFromObject((*prepared)->getMemBufferRef(),
                                                              getExecutionSession().getSymbolStringPool());
        if (!graph) return failed(graph.takeError());
        LinkGraphLinkingLayer::emit(std::move(responsibility), std::move(*graph), std::move(*prepared));
    }
};

// ---- POSIX names ----------------------------------------------------------------------------------------------
// The UCRT exports _strdup, _fileno and so on; the headers also declare strdup, fileno and the other old POSIX names,
// which MSVC links through oldnames.lib, whose members are weak externals such as strdup -> _strdup. JITLink cannot
// use those members (a weak external to an external is unsupported), so this reads the alias table from the toolset's
// oldnames.lib and resolves each old name to the exported address of its CRT name.
using AliasMap = std::map<std::string, std::string, std::less<>>;

llvm::Expected<AliasMap> read_oldnames(const std::filesystem::path& library) {
    auto buffer = llvm::MemoryBuffer::getFile(utf8(library), false, false);
    if (!buffer)
        return jit_error("cannot read " + utf8(library) + ": " + buffer.getError().message());
    auto archive = llvm::object::Archive::create((*buffer)->getMemBufferRef());
    if (!archive) return archive.takeError();
    AliasMap aliases;
    llvm::Error failure = llvm::Error::success();
    for (const auto& child : (*archive)->children(failure)) {
        auto member = child.getMemoryBufferRef();
        if (!member) return member.takeError();
        if (llvm::identify_magic(member->getBuffer()) != llvm::file_magic::coff_object) continue;
        auto parsed = llvm::object::COFFObjectFile::create(*member);
        if (!parsed) return parsed.takeError();
        const auto& file = **parsed;
        for (uint32_t index = 0; index < file.getNumberOfSymbols();) {
            auto symbol = file.getSymbol(index);
            if (!symbol) return symbol.takeError();
            index += 1 + symbol->getNumberOfAuxSymbols();
            if (!symbol->isWeakExternal()) continue;
            // A weak external without its auxiliary record names no target; toolset oldnames.lib always stores one.
            const auto* weak = symbol->getAux<llvm::object::coff_aux_weak_external>();
            if (!weak) continue;
            auto target = file.getSymbol(weak->TagIndex);
            if (!target) return target.takeError();
            auto name = file.getSymbolName(*symbol);
            auto target_name = file.getSymbolName(*target);
            if (!name) return name.takeError();
            if (!target_name) return target_name.takeError();
            // main's import generator strips __imp_ before it looks a name up, so plain names suffice.
            if (!name->starts_with("__imp_")) aliases.emplace(name->str(), target_name->str());
        }
    }
    if (failure) return std::move(failure);
    return aliases;
}

// Placed in main's link order right after main. Its lookup skips main and itself, so an old name resolves to the
// real export of its CRT name in the runtime DLLs; main's import generator then adds the stub and __imp_ pointer.
class OldNamesGenerator final : public llvm::orc::DefinitionGenerator {
    AliasMap aliases_;
    llvm::orc::JITDylib& main_;
public:
    OldNamesGenerator(AliasMap aliases, llvm::orc::JITDylib& main) : aliases_(std::move(aliases)), main_(main) {}
    llvm::Error tryToGenerate(llvm::orc::LookupState&, llvm::orc::LookupKind, llvm::orc::JITDylib& self,
                              llvm::orc::JITDylibLookupFlags, const llvm::orc::SymbolLookupSet& symbols) override {
        auto& session = self.getExecutionSession();
        std::vector<std::pair<llvm::orc::SymbolStringPtr, llvm::orc::SymbolStringPtr>> wanted;  // old name, CRT name
        llvm::orc::SymbolLookupSet targets;
        for (const auto& [name, flags] : symbols) {
            (void)flags;
            const auto alias = aliases_.find(*name);
            if (alias == aliases_.end()) continue;
            auto target = session.intern(alias->second);
            targets.add(target, llvm::orc::SymbolLookupFlags::WeaklyReferencedSymbol);
            wanted.emplace_back(name, std::move(target));
        }
        if (wanted.empty()) return llvm::Error::success();
        llvm::orc::JITDylibSearchOrder order;
        main_.withLinkOrderDo([&](const llvm::orc::JITDylibSearchOrder& current) {
            for (const auto& entry : current)
                if (entry.first != &main_ && entry.first != &self) order.push_back(entry);
        });
        auto resolved = session.lookup(order, std::move(targets), llvm::orc::LookupKind::Static,
                                       llvm::orc::SymbolState::Resolved);
        if (!resolved) return resolved.takeError();
        llvm::orc::SymbolMap definitions;
        for (const auto& [name, target] : wanted)
            if (const auto found = resolved->find(target); found != resolved->end())
                definitions[name] = {found->second.getAddress(), llvm::JITSymbolFlags::Exported};
        if (definitions.empty()) return llvm::Error::success();  // the next JITDylib in main's order reports it
        return self.define(llvm::orc::absoluteSymbols(std::move(definitions)));
    }
};

// ---- JIT memory -----------------------------------------------------------------------------------------------
// COFF image-relative (ADDR32NB) references in unwind, exception and RTTI tables must stay within 4 GiB of each
// JITDylib's __ImageBase. One reservation of address space holds all JIT memory; pages are committed only when a
// segment is prepared, so the worker's job memory limit counts what is used, not what is reserved.
constexpr size_t jit_reservation_bytes = size_t{1} << 30;

class ReservedMemoryMapper final : public llvm::orc::MemoryMapper {
    struct Allocation {
        size_t size = 0;
        std::vector<llvm::orc::shared::WrapperFunctionCall> deinitialize;
    };
    std::mutex mutex_;
    std::map<uintptr_t, size_t> reservations_;     // mutex_
    std::map<uintptr_t, Allocation> allocations_;  // mutex_
    unsigned page_size_;
    void (*fatal_)(const char*);

    // Caller holds mutex_.
    llvm::Error deinitialize_locked(uintptr_t base) {
        const auto found = allocations_.find(base);
        if (found == allocations_.end()) return llvm::Error::success();
        llvm::Error result = llvm::orc::shared::runDeallocActions(found->second.deinitialize);
        if (const auto failure = llvm::sys::Memory::protectMappedMemory(
                {reinterpret_cast<void*>(base), found->second.size},
                llvm::sys::Memory::MF_READ | llvm::sys::Memory::MF_WRITE))
            result = llvm::joinErrors(std::move(result), llvm::errorCodeToError(failure));
        allocations_.erase(found);
        return result;
    }

    // Caller holds mutex_.
    llvm::Error release_locked(uintptr_t base) {
        const auto reservation = reservations_.find(base);
        if (reservation == reservations_.end())
            return jit_error("unknown C++ JIT memory reservation");
        llvm::Error result = llvm::Error::success();
        std::vector<uintptr_t> inside;
        for (auto it = allocations_.lower_bound(base);
             it != allocations_.end() && it->first < base + reservation->second; ++it)
            inside.push_back(it->first);
        for (auto it = inside.rbegin(); it != inside.rend(); ++it)
            result = llvm::joinErrors(std::move(result), deinitialize_locked(*it));
        if (!VirtualFree(reinterpret_cast<void*>(base), 0, MEM_RELEASE))
            result = llvm::joinErrors(std::move(result),
                jit_error("cannot release C++ JIT memory (" + windows_error(GetLastError()) + ")"));
        reservations_.erase(reservation);
        return result;
    }

public:
    ReservedMemoryMapper(unsigned page_size, void (*fatal)(const char*)) : page_size_(page_size), fatal_(fatal) {}
    ReservedMemoryMapper(const ReservedMemoryMapper&) = delete;
    ReservedMemoryMapper& operator=(const ReservedMemoryMapper&) = delete;
    ~ReservedMemoryMapper() override {
        std::lock_guard lock(mutex_);
        while (!reservations_.empty())
            // The worker is exiting and LLJIT has already deallocated every graph; nothing can receive this error.
            llvm::consumeError(release_locked(reservations_.begin()->first));
    }

    unsigned int getPageSize() override { return page_size_; }

    void reserve(size_t bytes, OnReservedFunction reserved) override {
        void* base = VirtualAlloc(nullptr, bytes, MEM_RESERVE, PAGE_NOACCESS);
        if (!base)
            return reserved(jit_error("cannot reserve " + std::to_string(bytes) + " bytes of C++ JIT address space (" +
                                      windows_error(GetLastError()) + ")"));
        {
            std::lock_guard lock(mutex_);
            reservations_[reinterpret_cast<uintptr_t>(base)] = bytes;
        }
        reserved(llvm::orc::ExecutorAddrRange(ExecutorAddr::fromPtr(base), llvm::orc::ExecutorAddrDiff(bytes)));
    }

    // JITLink writes segment content here before initialize(); in-process the working memory is the target.
    char* prepare(llvm::jitlink::LinkGraph&, ExecutorAddr address, size_t size) override {
        if (size && !VirtualAlloc(address.toPtr<void*>(), size, MEM_COMMIT, PAGE_READWRITE)) {
            const std::string message = "cannot commit " + std::to_string(size) +
                " bytes of C++ JIT memory; the worker memory limit is reached (" + windows_error(GetLastError()) + ")";
            fatal_(message.c_str());
        }
        return address.toPtr<char*>();
    }

    void initialize(AllocInfo& allocation, OnInitializedFunction initialized) override {
        ExecutorAddr first(~0ULL), last(0);
        for (auto& segment : allocation.Segments) {
            const auto base = allocation.MappingBase + segment.Offset;
            const size_t size = segment.ContentSize + segment.ZeroFillSize;
            first = std::min(first, base);
            last = std::max(last, base + size);
            std::memset((base + segment.ContentSize).toPtr<void*>(), 0, segment.ZeroFillSize);
            if (!size) continue;
            if (const auto failure = llvm::sys::Memory::protectMappedMemory(
                    {base.toPtr<void*>(), size}, llvm::orc::toSysMemoryProtectionFlags(segment.AG.getMemProt())))
                return initialized(llvm::errorCodeToError(failure));
            if ((segment.AG.getMemProt() & llvm::orc::MemProt::Exec) == llvm::orc::MemProt::Exec)
                llvm::sys::Memory::InvalidateInstructionCache(base.toPtr<void*>(), size);
        }
        auto deinitialize = llvm::orc::shared::runFinalizeActions(allocation.Actions);
        if (!deinitialize) return initialized(deinitialize.takeError());
        {
            std::lock_guard lock(mutex_);
            auto& entry = allocations_[first.getValue()];
            entry.size = last - first;
            entry.deinitialize = std::move(*deinitialize);
        }
        initialized(first);
    }

    void deinitialize(llvm::ArrayRef<ExecutorAddr> bases, OnDeinitializedFunction deinitialized) override {
        llvm::Error result = llvm::Error::success();
        {
            std::lock_guard lock(mutex_);
            for (auto it = bases.rbegin(); it != bases.rend(); ++it)
                result = llvm::joinErrors(std::move(result), deinitialize_locked(it->getValue()));
        }
        deinitialized(std::move(result));
    }

    void release(llvm::ArrayRef<ExecutorAddr> bases, OnReleasedFunction released) override {
        llvm::Error result = llvm::Error::success();
        {
            std::lock_guard lock(mutex_);
            for (const auto base : bases)
                result = llvm::joinErrors(std::move(result), release_locked(base.getValue()));
        }
        released(std::move(result));
    }
};

// ---- Host symbols ---------------------------------------------------------------------------------------------
// Worker functions and TLS control data, linked into JIT memory: a direct call from a cell is a 32-bit PC-relative
// reference, so each function gets a jump stub inside the JIT reservation, as DLL imports do.
std::unique_ptr<llvm::jitlink::LinkGraph> host_graph(llvm::orc::ExecutionSession& session, const void* bridge,
                                                     const void* cxa_atexit) {
    using llvm::jitlink::Linkage;
    using llvm::jitlink::Scope;
    using llvm::orc::MemProt;
    auto graph = std::make_unique<llvm::jitlink::LinkGraph>("<shgrep host>", session.getSymbolStringPool(),
        session.getTargetTriple(), llvm::SubtargetFeatures(), llvm::jitlink::getGenericEdgeKindName);
    auto& stubs = graph->createSection("$__SHGREP_HOST_STUBS", MemProt::Read | MemProt::Exec);
    auto& pointers = graph->createSection("$__SHGREP_HOST_POINTERS", MemProt::Read);
    auto& data = graph->createSection("$__SHGREP_HOST_DATA", MemProt::Read | MemProt::Write);

    const std::pair<const char*, const void*> functions[] = {
        {"shgrep_cpp_bridge", bridge},
        {"shgrep_cell_enqueue", reinterpret_cast<const void*>(&shgrep_cell_enqueue)},
        {"shgrep_cell_failed", reinterpret_cast<const void*>(&shgrep_cell_failed)},
        {"__emutls_get_address", reinterpret_cast<const void*>(&shgrep_emutls_get_address)},
        {"__tlregdtor", reinterpret_cast<const void*>(&shgrep_tlregdtor)},
        {"__dyn_tls_on_demand_init", reinterpret_cast<const void*>(&shgrep_dyn_tls_on_demand_init)},
        {"__dyn_tls_init", reinterpret_cast<const void*>(&shgrep_dyn_tls_init)},
        {"_Init_thread_header", reinterpret_cast<const void*>(&shgrep_init_thread_header)},
        {"_Init_thread_footer", reinterpret_cast<const void*>(&shgrep_init_thread_footer)},
        {"_Init_thread_abort", reinterpret_cast<const void*>(&shgrep_init_thread_abort)},
        {"_CxxThrowException", reinterpret_cast<const void*>(&shgrep_cxx_throw_exception)},
        // Cling's runtime prelude defines _onexit, __dllonexit and at_quick_exit on top of __cxa_atexit.
        {"__cxa_atexit", cxa_atexit},
    };
    for (const auto& [name, address] : functions) {
        auto& target = graph->addAbsoluteSymbol(std::string("__shgrep_host$") + name, ExecutorAddr::fromPtr(address),
                                                0, Linkage::Strong, Scope::Local, false);
        auto& slot = llvm::jitlink::x86_64::createAnonymousPointer(*graph, pointers, &target);
        auto& stub = llvm::jitlink::x86_64::createPointerJumpStubBlock(*graph, stubs, slot);
        graph->addDefinedSymbol(stub, 0, name, stub.getSize(), Linkage::Strong, Scope::Default, true, false);
    }

    // Emulated-TLS controls for the two runtime TLS variables Clang's MS ABI code reads. __tls_guard stays zero, so
    // every dynamic TLS access calls __dyn_tls_on_demand_init; _Init_thread_epoch stays INT_MIN.
    static constexpr char epoch_start[4] = {0, 0, 0, static_cast<char>(0x80)};
    auto& epoch_template = graph->addAnonymousSymbol(
        graph->createContentBlock(data, llvm::ArrayRef<char>(epoch_start, sizeof(epoch_start)), ExecutorAddr(), 4, 0),
        0, sizeof(epoch_start), false, false);
    const auto control = [&](const char* name, uint64_t size, uint64_t align, llvm::jitlink::Symbol* initial) {
        auto& block = graph->createMutableContentBlock(data, sizeof(EmutlsControl), ExecutorAddr(), 8, 0, true);
        auto content = block.getAlreadyMutableContent();
        llvm::support::endian::write64le(content.data() + offsetof(EmutlsControl, size), size);
        llvm::support::endian::write64le(content.data() + offsetof(EmutlsControl, align), align);
        if (initial)
            block.addEdge(llvm::jitlink::x86_64::Pointer64, offsetof(EmutlsControl, initial), *initial, 0);
        graph->addDefinedSymbol(block, 0, name, sizeof(EmutlsControl), Linkage::Strong, Scope::Default, false, false);
    };
    control("__emutls_v.__tls_guard", 1, 1, nullptr);
    control("__emutls_v._Init_thread_epoch", 4, 4, &epoch_template);

    // Cells can reference the precompiled MSVC STL inline timezone state without emitting its definition.
    // Place its zero-initialized storage in the JIT reservation so direct PC-relative data references can reach it.
    using TzdbState = std::atomic<std::chrono::tzdb_list*>;
    auto& tzdb = graph->createMutableContentBlock(data, sizeof(TzdbState), ExecutorAddr(), alignof(TzdbState), 0, true);
    graph->addDefinedSymbol(tzdb, 0, "?_Global_tzdb_list@chrono@std@@3U?$atomic@PEAVtzdb_list@chrono@std@@@2@A",
                            sizeof(TzdbState), Linkage::Strong, Scope::Default, false, false);
    return graph;
}

// The backend exports Cling's runtime (value capture and printing, cling::runtime) through the .def file the build
// generates from the Cling libraries (tools/cling_exports.cmake). Every exported name lives in namespace cling or
// is one of its C entry points; nothing of the backend's static C++ runtime is exported.
bool cling_runtime_name(llvm::StringRef name) {
    return name.contains("@cling@@") || name.starts_with("cling_") || name.starts_with("__cling_");
}

void configure_builder(llvm::orc::LLJITBuilder& builder, const shgrep::coff_jit::Options& options, HMODULE backend) {
    builder.setObjectLinkingLayerCreator([fatal = options.fatal](llvm::orc::ExecutionSession& session)
            -> llvm::Expected<std::unique_ptr<llvm::orc::ObjectLayer>> {
        auto page_size = llvm::sys::Process::getPageSize();
        if (!page_size) return page_size.takeError();
        auto memory = std::make_unique<llvm::orc::MapperJITLinkMemoryManager>(
            jit_reservation_bytes, std::make_unique<ReservedMemoryMapper>(*page_size, fatal));
        auto layer = std::make_unique<CellObjectLinkingLayer>(session, std::move(memory));
        layer->addPlugin(std::make_shared<CoffLinkPlugin>());  // first plugin: see CoffLinkPlugin
        layer->addPlugin(std::make_shared<CrashSymbolPlugin>());
        return std::unique_ptr<llvm::orc::ObjectLayer>(std::move(layer));
    });
    // Cells see only Cling's runtime in the compiler backend. CRT and Windows names resolve through the MSVC import
    // libraries to the shared runtime DLLs, never to the worker's static runtime or another module. This replaces
    // Cling's whole-process search.
    builder.setProcessSymbolsJITDylibSetup([backend](llvm::orc::LLJIT& jit) -> llvm::Expected<llvm::orc::JITDylibSP> {
        auto& library = jit.getExecutionSession().createBareJITDylib("<Process Symbols>");
        library.addGenerator(std::make_unique<llvm::orc::DynamicLibrarySearchGenerator>(
            llvm::sys::DynamicLibrary(backend), '\0', [](const llvm::orc::SymbolStringPtr& name) {
                return cling_runtime_name(*name);
            }));
        return &library;
    });
    // Platform setup errors are kept for the startup error reply. Cling installs its own reporter after create();
    // it prints the remaining link errors to stderr, which is the cell output capture.
    builder.setPrePlatformSetup([](llvm::orc::LLJIT& jit) -> llvm::Error {
        jit.getExecutionSession().setErrorReporter(report_session_error);
        return llvm::Error::success();
    });
    llvm::orc::ExecutorNativePlatform native(utf8(options.orc_runtime));
    native.addVCRuntime(utf8(options.vc_runtime), false);
    builder.setPlatformSetUp([native = std::move(native)](llvm::orc::LLJIT& jit) mutable
            -> llvm::Expected<llvm::orc::JITDylibSP> {
        auto platform = native(jit);
        if (!platform)
            return jit_error(shgrep::coff_jit::with_jit_errors(
                "cannot start the Windows C++ JIT platform; it needs orc_rt-x86_64.lib beside shgrep.exe, the MSVC "
                "runtime import libraries and the x64 VC++ Redistributable: " + llvm::toString(platform.takeError())));
        return platform;
    });
    // Cling sets the compile layer's NotifyCompiled after create(); it owns each compiled module from then on.
    builder.setNotifyCreatedCallback([bridge = options.bridge, cxa_atexit = options.cxa_atexit,
                                      oldnames = options.oldnames, zlib = options.zlib_dll]
                                      (llvm::orc::LLJIT& jit) -> llvm::Error {
        jit.getIRTransformLayer().setTransform([](llvm::orc::ThreadSafeModule module,
                                                  llvm::orc::MaterializationResponsibility&)
                -> llvm::Expected<llvm::orc::ThreadSafeModule> {
            if (auto error = module.withModuleDo([](llvm::Module& code) { return queue_initializers(code); }))
                return std::move(error);
            return std::move(module);
        });
        auto* linker = llvm::dyn_cast<llvm::orc::ObjectLinkingLayer>(&jit.getObjLinkingLayer());
        if (!linker) return jit_error("the Windows C++ JIT requires the JITLink object layer");
        auto& session = jit.getExecutionSession();
        auto& main = jit.getMainJITDylib();
        // The platform loaded vcruntime140.dll for the cells' imports and gave main its __ImageBase.
        const HMODULE vcruntime = GetModuleHandleW(L"vcruntime140.dll");
        const auto rethrow = vcruntime ? GetProcAddress(vcruntime, "_CxxThrowException") : nullptr;
        if (!rethrow)
            return jit_error("cannot find _CxxThrowException in vcruntime140.dll; install the x64 VC++ Redistributable");
        runtime_throw = reinterpret_cast<RuntimeThrow>(rethrow);
        auto image_base = jit.lookupLinkerMangled(main, session.intern("__ImageBase"));
        if (!image_base) return image_base.takeError();
        cell_image_base = static_cast<uintptr_t>(image_base->getValue());
        // Replace COFFPlatform's _CxxThrowException alias (nothing has linked against it yet) with the host's.
        if (auto error = main.remove({session.intern("_CxxThrowException")})) return error;
        // Cling's runtime prelude defines _onexit itself, on top of __cxa_atexit (cling Interpreter.cpp, Initialize);
        // COFFPlatform's per-JITDylib _onexit alias would make Cling's first module a duplicate definition, which
        // also loses every inline function that module emitted. atexit stays COFFPlatform's.
        if (auto error = main.remove({session.intern("_onexit")})) return error;
        if (auto error = linker->add(main, host_graph(session, bridge, reinterpret_cast<const void*>(cxa_atexit))))
            return error;
        // main's import generator resolves __imp_X by looking X up in main's link order. The Platform JITDylib comes
        // first there and answers with its own jump stub, which is wrong for data imports (see CoffLinkPlugin).
        // Search the runtime DLLs' real exports before the Platform and process-symbol JITDylibs.
        auto* platform = jit.getPlatformJITDylib().get();
        auto* process = jit.getProcessSymbolsJITDylib().get();
        llvm::orc::JITDylibSearchOrder order, runtime;
        if (!oldnames.empty()) {
            auto aliases = read_oldnames(oldnames);
            if (!aliases) return aliases.takeError();
            auto& posix = session.createBareJITDylib("<oldnames>");
            posix.addGenerator(std::make_unique<OldNamesGenerator>(std::move(*aliases), main));
            order.emplace_back(&posix, llvm::orc::JITDylibLookupFlags::MatchExportedSymbolsOnly);
        }
        main.withLinkOrderDo([&](const llvm::orc::JITDylibSearchOrder& current) {
            for (const auto& entry : current) {
                if (entry.first == &main) continue;
                (entry.first == platform || entry.first == process ? runtime : order).push_back(entry);
            }
        });
        order.insert(order.end(), runtime.begin(), runtime.end());
#if defined(SHGREP_HAVE_ZLIB)
        // Cells call zlib by its C names; the DLL exports them, so no import library or __imp_ stub is involved.
        if (!zlib.empty()) {
            HMODULE module = LoadLibraryW(zlib.c_str());
            if (!module)
                return jit_error("cannot load " + utf8(zlib) + " for C++ cells (Windows error " +
                                 std::to_string(GetLastError()) + ")");
            auto& library = session.createBareJITDylib("<zlib>");
            library.addGenerator(std::make_unique<llvm::orc::DynamicLibrarySearchGenerator>(
                llvm::sys::DynamicLibrary(module), '\0'));
            order.emplace_back(&library, llvm::orc::JITDylibLookupFlags::MatchExportedSymbolsOnly);
        }
#endif
        main.setLinkOrder(std::move(order));
        jit.setPlatformSupport(std::make_unique<CellPlatformSupport>(jit));
        return llvm::Error::success();
    });
}

} // namespace

void shgrep::coff_jit::install_cling_jit(Options options) {
    if (!options.bridge || !options.fatal || !options.cxa_atexit)
        throw std::invalid_argument("C++ JIT options lack the bridge, __cxa_atexit or fatal hook");
    HMODULE backend = nullptr;
    if (!GetModuleHandleExW(GET_MODULE_HANDLE_EX_FLAG_FROM_ADDRESS | GET_MODULE_HANDLE_EX_FLAG_UNCHANGED_REFCOUNT,
                            reinterpret_cast<LPCWSTR>(options.bridge), &backend))
        throw std::runtime_error("cannot locate the loaded compiler backend (" + windows_error(GetLastError()) + ")");
    cling::JITConfiguration configuration;
    configuration.ForceJITLink = true;
    // Cling would drop an inline definition whose name any loaded DLL exports (BackendPasses.cpp,
    // ReuseExistingWeakSymbols); Windows' own msvcrt.dll exports type_info::name, which cells never link against.
    configuration.ReuseLibraryWeakSymbols = false;
    // Cling turns emulated TLS off for Windows; JITLink has no native COFF TLS, so thread_local stays emulated (see
    // "Thread-local storage" above). JITLink needs PIC in the small code model.
    configuration.ConfigureTargetMachine = [](llvm::orc::JITTargetMachineBuilder& machine) {
        machine.getOptions().EmulatedTLS = true;
        machine.setCodeModel(llvm::CodeModel::Small);
        machine.setRelocationModel(llvm::Reloc::PIC_);
    };
    configuration.ConfigureBuilder = [options, backend](llvm::orc::LLJITBuilder& builder) -> llvm::Error {
        configure_builder(builder, options, backend);
        return llvm::Error::success();
    };
    // Cling's session error reporter drops missing-symbol errors unless Cling runs verbose (IncrementalJIT.cpp,
    // ErrorReporter), so a failed link would leave only a missing address. Keep every root cause for with_jit_errors.
    configuration.Created = [](llvm::orc::LLJIT& jit) -> llvm::Error {
        jit.getExecutionSession().setErrorReporter(report_session_error);
        return llvm::Error::success();
    };
    cling::setJITConfiguration(std::move(configuration));
}

void shgrep::coff_jit::set_cell_runner(int (*runner)(void (*)())) { cell_runner.store(runner); }

std::optional<shgrep::coff_jit::CellFailure> shgrep::coff_jit::take_cell_failure() {
    std::lock_guard lock(cell_mutex);
    return std::exchange(cell_failure, std::nullopt);
}

std::string shgrep::coff_jit::describe_jit_address(const void* address) {
    const auto value = static_cast<uint64_t>(reinterpret_cast<uintptr_t>(address));
    std::string name, object;
    uint64_t offset = 0;
    {
        // The exception filter runs on the faulting thread; a crash inside a link may hold the table's lock.
        std::unique_lock lock(jit_symbol_mutex, std::try_to_lock);
        if (!lock.owns_lock()) return {};
        auto it = jit_symbols.upper_bound(value);
        if (it == jit_symbols.begin()) return {};
        --it;
        if (value >= it->second.end) return {};
        name = it->second.name;
        object = it->second.object ? *it->second.object : std::string();
        offset = value - it->first;
    }
    char suffix[32];
    std::snprintf(suffix, sizeof(suffix), "+0x%llX", static_cast<unsigned long long>(offset));
    std::string result = llvm::demangle(name) + suffix;
    if (!object.empty()) result += " in " + object;
    return result;
}

std::string shgrep::coff_jit::with_jit_errors(std::string error) {
    std::string causes;
    {
        std::lock_guard lock(session_error_mutex);
        causes = std::exchange(session_errors, std::string());
    }
    if (causes.empty()) return error;
    // "Failed to materialize symbols" lists every symbol that depended on the failure; the causes come first.
    constexpr size_t dependent_limit = 2000;
    if (error.size() > dependent_limit) {
        const size_t omitted = error.size() - dependent_limit;
        error.resize(dependent_limit);
        error += "... [" + std::to_string(omitted) + " more bytes of dependent symbols omitted]";
    }
    return causes + "\n" + error;
}
