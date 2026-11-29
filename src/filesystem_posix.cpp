#if defined(__linux__)
#include "filesystem_posix.hpp"
#include "search.hpp"
#include <algorithm>
#include <cerrno>
#include <cstring>
#include <dirent.h>
#include <fcntl.h>
#include <linux/fs.h>
#include <linux/magic.h>
#include <memory>
#include <stdexcept>
#include <sys/random.h>
#include <sys/syscall.h>
#include <sys/vfs.h>
#include <sys/xattr.h>
#include <unistd.h>

namespace shgrep::posix_fs {
namespace {
[[noreturn]] void error(const char* operation, int code = errno) {
    throw std::runtime_error(std::string(operation) + ": " + std::strerror(code));
}
std::string component(std::string_view name) {
    if (name.empty() || name == "." || name == ".." ||
        name.find('/') != std::string_view::npos || name.find('\0') != std::string_view::npos)
        throw std::runtime_error("invalid relative filesystem component");
    return std::string(name);
}
Metadata convert(const struct stat& data) {
    Metadata result;
    result.identity = {data.st_dev, data.st_ino};
    if (data.st_size < 0) throw std::runtime_error("negative filesystem size");
    result.size = static_cast<uint64_t>(data.st_size);
    result.accessed = data.st_atim;
    result.modified = data.st_mtim;
    result.changed = data.st_ctim;
    result.mode = data.st_mode;
    result.owner = data.st_uid;
    result.group = data.st_gid;
    return result;
}
int open_relative(int directory, const char* name, int flags, mode_t mode = 0) {
    int file;
    do { file = openat(directory, name, flags | O_CLOEXEC | O_NOFOLLOW, mode); }
    while (file < 0 && errno == EINTR);
    return file;
}
int rename_new(int source_directory, const char* source, int destination_directory, const char* destination) {
    return static_cast<int>(syscall(SYS_renameat2, source_directory, source, destination_directory,
        destination, RENAME_NOREPLACE));
}
int rename_new(int directory, const char* source, const char* destination) {
    return rename_new(directory, source, directory, destination);
}
bool rejects_no_replace(int directory, int code) {
    struct statfs filesystem{};
    return code == EINVAL && fstatfs(directory, &filesystem) == 0 && filesystem.f_type == V9FS_MAGIC;
}
bool same_payload(const Metadata& a, const Metadata& b) {
    return a.identity == b.identity && a.size == b.size &&
        a.mode == b.mode && a.owner == b.owner && a.group == b.group &&
        a.modified.tv_sec == b.modified.tv_sec && a.modified.tv_nsec == b.modified.tv_nsec;
}
bool payload_at(int directory, std::string_view name, const Metadata& expected) noexcept {
    try { return same_payload(metadata_at(directory, name), expected); }
    catch (...) { return false; }
}
int flush(int file) {
    int result;
    do { result = fsync(file); } while (result != 0 && errno == EINTR);
    return result;
}
bool identity_at(int directory, const char* name, const Identity& identity) noexcept {
    struct stat data{};
    return fstatat(directory, name, &data, AT_SYMLINK_NOFOLLOW) == 0 &&
        data.st_dev == identity.device && data.st_ino == identity.inode;
}
bool remove_own(int directory, const char* name, const Identity& identity) noexcept {
    if (!identity_at(directory, name, identity)) return false;
    return unlinkat(directory, name, 0) == 0;
}
}

bool Metadata::same_snapshot(const Metadata& other) const noexcept {
    return identity == other.identity && size == other.size &&
        modified.tv_sec == other.modified.tv_sec && modified.tv_nsec == other.modified.tv_nsec &&
        changed.tv_sec == other.changed.tv_sec && changed.tv_nsec == other.changed.tv_nsec;
}

Metadata metadata(int file) {
    struct stat data{};
    if (fstat(file, &data) != 0) error("reading file metadata");
    return convert(data);
}

Metadata metadata_at(int directory, std::string_view name) {
    const auto entry = component(name);
    struct stat data{};
    if (fstatat(directory, entry.c_str(), &data, AT_SYMLINK_NOFOLLOW) != 0)
        error("reading directory entry metadata");
    return convert(data);
}

Descriptor open_directory(const std::filesystem::path& path) {
    if (path.native().find('\0') != std::string::npos)
        throw std::runtime_error("NUL in root path");
    // Links in a configured root's own path are the owner's explicit choice.
    int file;
    do { file = open(path.c_str(), O_RDONLY | O_DIRECTORY | O_CLOEXEC); }
    while (file < 0 && errno == EINTR);
    if (file < 0) error("opening configured root");
    return Descriptor(file);
}

Descriptor child_directory(int parent, std::string_view name, bool create) {
    const auto entry = component(name);
    bool created = false;
    if (create) {
        if (mkdirat(parent, entry.c_str(), 0700) == 0) created = true;
        else if (errno != EEXIST) error("creating metadata directory");
    }
    Descriptor result(open_relative(parent, entry.c_str(), O_RDONLY | O_DIRECTORY));
    if (result.value < 0) error("opening child directory without following links");
    if (created && entry == ".shgrep") {
        Descriptor ignore(open_relative(result.value, ".gitignore", O_WRONLY | O_CREAT | O_EXCL, 0600));
        if (ignore.value >= 0) write_all(ignore.value, "*\n");
        else if (errno != EEXIST) error("creating metadata ignore file");
    }
    return result;
}

Descriptor child_file(int parent, std::string_view name, int access_flags) {
    const auto entry = component(name);
    // Nonblocking open prevents a FIFO substituted after listing from hanging us.
    Descriptor result(open_relative(parent, entry.c_str(), access_flags | O_NONBLOCK));
    if (result.value < 0) error("opening child file without following links");
    if (!metadata(result.value).regular()) throw std::runtime_error("entry is not a regular file");
    return result;
}

Parent resolve_parent(int root, const std::filesystem::path& relative, bool create) {
    if (relative.empty() || relative.is_absolute() ||
        relative.native().find('\0') != std::string::npos)
        throw std::runtime_error("expected a path relative to the configured root");
    const auto normalized = relative.lexically_normal();
    std::vector<std::string> parts;
    for (const auto& part : normalized) {
        const auto name = part.native();
        if (name == ".") continue;
        parts.push_back(component(name));
    }
    if (parts.empty()) throw std::runtime_error("expected a file below the root");
    Parent result{repl_ipc::duplicate(root), parts.back()};
    for (size_t index = 0; index + 1 < parts.size(); ++index)
        result.directory = child_directory(result.directory.value, parts[index], create);
    return result;
}

Parent context_parent(const SearchContext& context, const std::filesystem::path& path, bool create) {
    namespace fs = std::filesystem;
    if (context.allowed_roots.empty()) throw std::runtime_error("no configured filesystem roots");
    if (path.native().find('\0') != std::string::npos) throw std::runtime_error("NUL in filesystem path");
    const auto requested = fs::absolute(path.is_absolute() ? path :
        context.allowed_roots.front() / path).lexically_normal();
    for (const auto& configured : context.allowed_roots) {
        const auto root = fs::absolute(configured).lexically_normal();
        const auto relative = requested.lexically_relative(root);
        if (relative.empty()) continue;
        const auto first = relative.begin();
        if (first != relative.end() && *first == "..") continue;
        auto directory = open_directory(root);
        return resolve_parent(directory.value, relative, create);
    }
    throw std::runtime_error("path is outside the configured roots");
}

std::vector<Entry> entries(int directory, const Check& check) {
    // openat(".") gives a fresh directory position; dup() would share it.
    Descriptor copy(open_relative(directory, ".", O_RDONLY | O_DIRECTORY));
    if (copy.value < 0) error("opening directory listing");
    DIR* raw = fdopendir(copy.value);
    if (!raw) error("creating directory listing");
    copy.release();
    std::unique_ptr<DIR, int (*)(DIR*)> owner(raw, closedir);
    std::vector<Entry> result;
    for (;;) {
        if (check) check();
        errno = 0;
        dirent* entry = readdir(raw);
        if (!entry) {
            if (errno) error("reading directory listing");
            break;
        }
        const std::string name(entry->d_name);
        if (name == "." || name == "..") continue;
        struct stat data{};
        if (fstatat(directory, name.c_str(), &data, AT_SYMLINK_NOFOLLOW) != 0) {
            if (errno == ENOENT) continue;  // An entry disappeared after readdir.
            error("reading listed entry metadata");
        }
        result.push_back({name, convert(data)});
    }
    return result;
}

std::string read_all(int file, uint64_t max_bytes, const Check& check) {
    if (check) check();
    const auto before = metadata(file);
    if (!before.regular()) throw std::runtime_error("entry is not a regular file");
    if (before.size > max_bytes || before.size > std::string{}.max_size())
        throw std::runtime_error("file exceeds the read size limit");
    std::string result(static_cast<size_t>(before.size), '\0');
    size_t offset = 0;
    while (offset < result.size()) {
        if (check) check();
        const ssize_t got = pread(file, result.data() + offset,
            std::min<size_t>(65536, result.size() - offset), static_cast<off_t>(offset));
        if (got < 0 && errno == EINTR) continue;
        if (got < 0) error("reading file bytes");
        if (got == 0) throw std::runtime_error("file changed while reading");
        offset += static_cast<size_t>(got);
    }
    if (check) check();
    char extra;
    ssize_t beyond;
    do { beyond = pread(file, &extra, 1, static_cast<off_t>(offset)); }
    while (beyond < 0 && errno == EINTR);
    if (beyond < 0) error("checking end of file");
    if (beyond || !before.same_snapshot(metadata(file)))
        throw std::runtime_error("file changed while reading");
    return result;
}

void write_all(int file, std::string_view bytes, const Check& check) {
    size_t offset = 0;
    while (offset < bytes.size()) {
        if (check) check();
        const ssize_t put = write(file, bytes.data() + offset,
            std::min<size_t>(65536, bytes.size() - offset));
        if (put < 0 && errno == EINTR) continue;
        if (put < 0) error("writing staged file");
        if (put == 0) throw std::runtime_error("staged file write made no progress");
        offset += static_cast<size_t>(put);
    }
}

void copy_permissions(int source, int destination) {
    const auto info = metadata(source);
    const auto target = metadata(destination);
    if ((target.owner != info.owner || target.group != info.group) &&
        fchown(destination, info.owner, info.group) != 0)
        error("preserving file ownership");
    // Replacing contents must not grant setuid/setgid or file capabilities.
    if (fchmod(destination, info.mode & 0777) != 0) error("preserving file permissions");
    const ssize_t length = fgetxattr(source, "system.posix_acl_access", nullptr, 0);
    if (length < 0) {
        if (errno == ENODATA || errno == ENOTSUP) {
            // A new temporary file can inherit its parent's default ACL.
            // If the source has no access ACL, remove that inherited grant.
            if (fremovexattr(destination, "system.posix_acl_access") != 0 &&
                errno != ENODATA && errno != ENOTSUP) error("clearing inherited file access ACL");
            return;
        }
        error("reading file access ACL");
    }
    if (length > 65536) throw std::runtime_error("file access ACL exceeds 64 KiB");
    std::vector<char> acl(static_cast<size_t>(length));
    const ssize_t copied = fgetxattr(source, "system.posix_acl_access", acl.data(), acl.size());
    if (copied < 0) error("reading file access ACL");
    if (copied != length) throw std::runtime_error("file access ACL changed while reading");
    if (fsetxattr(destination, "system.posix_acl_access", acl.data(), acl.size(), 0) != 0)
        error("preserving file access ACL");
}

std::string temporary_name() {
    unsigned char random[16];
    size_t used = 0;
    while (used < sizeof(random)) {
        const ssize_t got = getrandom(random + used, sizeof(random) - used, 0);
        if (got < 0 && errno == EINTR) continue;
        if (got < 0) error("creating unpredictable temporary name");
        if (!got) throw std::runtime_error("random source made no progress");
        used += static_cast<size_t>(got);
    }
    constexpr char digits[] = "0123456789abcdef";
    std::string name = ".shgrep-";
    for (const auto byte : random) {
        name += digits[byte >> 4];
        name += digits[byte & 15];
    }
    return name;
}

Descriptor temporary_file(int directory) {
    Descriptor file(openat(directory, ".", O_TMPFILE | O_RDWR | O_CLOEXEC, 0600));
    if (file.value >= 0) return file;
    for (unsigned attempt = 0; attempt < 16; ++attempt) {
        const auto name = temporary_name();
        file.reset(open_relative(directory, name.c_str(), O_RDWR | O_CREAT | O_EXCL, 0600));
        if (file.value < 0) {
            if (errno == EEXIST) continue;
            error("creating anonymous scratch file");
        }
        if (unlinkat(directory, name.c_str(), 0) != 0) error("unlinking anonymous scratch file");
        return file;
    }
    throw std::runtime_error("cannot allocate a unique scratch file");
}

StagedFile::StagedFile(int directory, mode_t mode) : parent_(repl_ipc::duplicate(directory)) {
    if (mode & ~0777) throw std::runtime_error("invalid staged-file permissions");
    for (unsigned attempt = 0; attempt < 16; ++attempt) {
        name_ = temporary_name();
        file_.reset(open_relative(parent_.value, name_.c_str(),
            O_WRONLY | O_CREAT | O_EXCL, mode));
        if (file_.value >= 0) { named_ = true; return; }
        if (errno != EEXIST) error("creating staged file");
    }
    throw std::runtime_error("cannot allocate a unique staged file");
}

StagedFile::~StagedFile() {
    if (!named_ || file_.value < 0) return;
    struct stat data{};
    if (fstat(file_.value, &data) == 0)
        remove_own(parent_.value, name_.c_str(), {data.st_dev, data.st_ino});
}

CommitResult remove_file(int directory, std::string_view name, const Metadata& expected) {
    const auto target = component(name);
    if (!expected.regular() || !expected.same_snapshot(metadata_at(directory, target)))
        throw std::runtime_error("file changed before deletion; nothing was deleted");
    std::string aside;
    for (unsigned attempt = 0;; ++attempt) {
        aside = temporary_name() + ".delete";
        if (rename_new(directory, target.c_str(), aside.c_str()) == 0) break;
        if (errno != EEXIST || attempt == 15) error("moving verified file aside for deletion");
    }
    Metadata moved;
    try { moved = metadata_at(directory, aside); }
    catch (const std::exception&) {
        if (rename_new(directory, aside.c_str(), target.c_str()) != 0)
            throw std::runtime_error("cannot verify deletion; original retained as " + aside);
        throw std::runtime_error("cannot verify deletion; original restored");
    }
    // Renaming updates ctime itself, so compare the remaining snapshot fields.
    if (!same_payload(moved, expected)) {
        if (rename_new(directory, aside.c_str(), target.c_str()) != 0)
            throw std::runtime_error("file changed during deletion; displaced file retained as " + aside);
        throw std::runtime_error("file changed during deletion; its contents were kept");
    }
    CommitResult result;
    if (!remove_own(directory, aside.c_str(), expected.identity)) result.recovery = aside;
    if (flush(directory) != 0) result.durability_error = std::strerror(errno);
    return result;
}

CommitResult move_entry(int source_directory, std::string_view source, int destination_directory,
    std::string_view destination, const Metadata& expected_source, const Metadata* expected_destination) {
    const auto from = component(source), to = component(destination);
    if ((!expected_source.regular() && !expected_source.directory()) ||
        !expected_source.same_snapshot(metadata_at(source_directory, from)))
        throw std::runtime_error("move source changed; nothing moved");
    if (metadata(source_directory).identity.device != metadata(destination_directory).identity.device)
        throw std::runtime_error("cannot move between filesystems; nothing moved");
    std::string aside;
    if (expected_destination) {
        if (!expected_destination->regular() || expected_source.directory())
            throw std::runtime_error("move cannot replace a directory or replace a file with a directory");
        if (expected_source.identity == expected_destination->identity)
            throw std::runtime_error("source and destination are the same file");
        if (!expected_destination->same_snapshot(metadata_at(destination_directory, to)))
            throw std::runtime_error("move destination changed; nothing moved");
        for (unsigned attempt = 0;; ++attempt) {
            aside = temporary_name() + ".old";
            if (rename_new(destination_directory, to.c_str(), aside.c_str()) == 0) break;
            if (errno != EEXIST || attempt == 15) error("retaining move destination");
        }
        if (!payload_at(destination_directory, aside, *expected_destination)) {
            if (rename_new(destination_directory, aside.c_str(), to.c_str()) != 0)
                throw std::runtime_error("destination changed; displaced file retained as " + aside);
            throw std::runtime_error("destination changed; its contents were kept");
        }
    }
    if (rename_new(source_directory, from.c_str(), destination_directory, to.c_str()) != 0) {
        const int code = errno;
        if (!aside.empty() && rename_new(destination_directory, aside.c_str(), to.c_str()) != 0)
            throw std::runtime_error("move failed; previous destination retained as " + aside);
        error("moving entry; source was not moved", code);
    }
    bool matches = false;
    try {
        const auto moved = metadata_at(destination_directory, to);
        matches = moved.identity == expected_source.identity &&
            (expected_source.directory() || same_payload(moved, expected_source));
    } catch (const std::runtime_error&) {}
    if (!matches) {
        if (rename_new(destination_directory, to.c_str(), source_directory, from.c_str()) != 0)
            throw std::runtime_error("source changed during move; inspect source and destination; previous destination backup: " + aside);
        if (!aside.empty() && rename_new(destination_directory, aside.c_str(), to.c_str()) != 0)
            throw std::runtime_error("source restored; previous destination retained as " + aside);
        throw std::runtime_error("source changed during move; moved entry restored");
    }
    CommitResult result;
    if (!aside.empty()) {
        bool unchanged = false;
        try { unchanged = same_payload(metadata_at(destination_directory, aside), *expected_destination); }
        catch (const std::runtime_error&) {}
        if (!unchanged || !remove_own(destination_directory, aside.c_str(), expected_destination->identity))
            result.recovery = aside;
    }
    if (flush(source_directory) != 0) result.durability_error = std::strerror(errno);
    if (flush(destination_directory) != 0) result.durability_error = std::strerror(errno);
    return result;
}

CommitResult StagedFile::commit(std::string_view destination, const Identity* original, const Metadata* expected) {
    const auto target = component(destination);
    if (!named_) throw std::runtime_error("staged file has already been committed");
    if (flush(file_.value) != 0) error("flushing staged file");
    std::string aside;
    if (original) {
        if (!identity_at(parent_.value, target.c_str(), *original) ||
            (expected && !expected->same_snapshot(metadata_at(parent_.value, target))))
            throw std::runtime_error("file was replaced or changed after reading; nothing was written");
        for (unsigned attempt = 0;; ++attempt) {
            aside = temporary_name() + ".old";
            if (rename_new(parent_.value, target.c_str(), aside.c_str()) == 0) break;
            const int code = errno;
            if (rejects_no_replace(parent_.value, code))
                throw NoReplaceUnsupported("moving previous file aside: 9P does not support RENAME_NOREPLACE");
            if (code != EEXIST || attempt == 15) error("moving previous file aside", code);
        }
        if (!identity_at(parent_.value, aside.c_str(), *original) ||
            (expected && !payload_at(parent_.value, aside, *expected))) {
            if (rename_new(parent_.value, aside.c_str(), target.c_str()) != 0)
                throw std::runtime_error("file changed during commit; displaced file retained as " + aside);
            throw std::runtime_error("file changed during commit; its contents were kept");
        }
    }
    if (rename_new(parent_.value, name_.c_str(), target.c_str()) != 0) {
        const int saved = errno;
        if (!aside.empty() && rename_new(parent_.value, aside.c_str(), target.c_str()) != 0)
            throw std::runtime_error("commit conflicted; previous file retained as " + aside);
        if (rejects_no_replace(parent_.value, saved))
            throw NoReplaceUnsupported("publishing staged file: 9P does not support RENAME_NOREPLACE");
        error("publishing staged file; nothing was written", saved);
    }
    named_ = false;
    CommitResult result;
    if (!aside.empty()) {
        bool unchanged = true;
        if (expected) {
            try { unchanged = same_payload(metadata_at(parent_.value, aside), *expected); }
            catch (const std::runtime_error&) { unchanged = false; }
        }
        if (!unchanged || !remove_own(parent_.value, aside.c_str(), *original)) result.recovery = aside;
    }
    if (flush(parent_.value) != 0) result.durability_error = std::strerror(errno);
    return result;
}
}
#endif
