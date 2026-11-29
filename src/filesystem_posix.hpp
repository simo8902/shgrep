#pragma once
#if defined(__linux__)
#include "repl_ipc_posix.hpp"
#include <chrono>
#include <cstdint>
#include <filesystem>
#include <functional>
#include <stdexcept>
#include <string>
#include <string_view>
#include <sys/stat.h>
#include <vector>

namespace shgrep { struct SearchContext; }
namespace shgrep::posix_fs {
using Descriptor = repl_ipc::Handle;
using Check = std::function<void()>;
struct Identity {
    dev_t device{};
    ino_t inode{};
    bool operator==(const Identity&) const = default;
};
struct Metadata {
    Identity identity;
    uint64_t size = 0;
    timespec accessed{}, modified{}, changed{};
    mode_t mode{};
    uid_t owner{};
    gid_t group{};
    bool same_snapshot(const Metadata& other) const noexcept;
    bool directory() const noexcept { return S_ISDIR(mode); }
    bool regular() const noexcept { return S_ISREG(mode); }
    bool link() const noexcept { return S_ISLNK(mode); }
};
struct Entry {
    std::string name;
    Metadata metadata;
};
struct Parent {
    Descriptor directory;
    std::string name;
};
Metadata metadata(int file);
Metadata metadata_at(int directory, std::string_view name);
Descriptor open_directory(const std::filesystem::path& path);
Descriptor child_directory(int parent, std::string_view name, bool create = false);
Descriptor child_file(int parent, std::string_view name, int access_flags);
Parent resolve_parent(int root, const std::filesystem::path& relative, bool create = false);
Parent context_parent(const SearchContext& context, const std::filesystem::path& path, bool create = false);
std::vector<Entry> entries(int directory, const Check& check = {});
std::string read_all(int file, uint64_t max_bytes, const Check& check = {});
void write_all(int file, std::string_view bytes, const Check& check = {});
void copy_permissions(int source, int destination);
std::string temporary_name();
// Anonymous scratch bytes; automatically removed even when the process exits.
Descriptor temporary_file(int directory);

struct CommitResult {
    std::string recovery;
    std::string durability_error;
};
struct NoReplaceUnsupported : std::runtime_error {
    using std::runtime_error::runtime_error;
};
// Move a verified regular file aside before removing it; preserve conflicts.
CommitResult remove_file(int directory, std::string_view name, const Metadata& expected);
CommitResult move_entry(int source_directory, std::string_view source, int destination_directory,
    std::string_view destination, const Metadata& expected_source, const Metadata* expected_destination = nullptr);
class StagedFile {
    Descriptor parent_;
    std::string name_;
    Descriptor file_;
    bool named_ = false;
public:
    explicit StagedFile(int directory, mode_t mode = 0600);
    ~StagedFile();
    StagedFile(const StagedFile&) = delete;
    StagedFile& operator=(const StagedFile&) = delete;
    int file() const noexcept { return file_.value; }
    // Publication is successful even when cleanup/durability needs a warning.
    CommitResult commit(std::string_view destination, const Identity* original = nullptr,
        const Metadata* expected = nullptr);
    void preserve() noexcept { named_ = false; }
};
}
#endif
