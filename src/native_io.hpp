#pragma once
#include <cstdint>
#include <chrono>
#include <limits>
#if defined(_WIN32)
#include <windows.h>
#else
#include <cerrno>
#include <sys/stat.h>
#include <unistd.h>
#endif

namespace shgrep::native_io {
#if defined(_WIN32)
using File = HANDLE;
inline const File invalid = INVALID_HANDLE_VALUE;
#else
using File = int;
inline constexpr File invalid = -1;
#endif

inline uint32_t last_error() {
#if defined(_WIN32)
    return GetLastError();
#else
    return static_cast<uint32_t>(errno);
#endif
}
// Read up to the requested amount. On Linux a short read, including EINTR
// after progress, is not EOF; fill the request unless EOF or an error occurs.
inline bool read(File file, void* buffer, uint32_t wanted, uint32_t& got) {
    got = 0;
#if defined(_WIN32)
    DWORD count = 0;
    const bool ok = ReadFile(file, buffer, wanted, &count, nullptr) != 0;
    got = count;
    return ok;
#else
    while (got < wanted) {
        const ssize_t count = ::read(file, static_cast<char*>(buffer) + got, wanted - got);
        if (count < 0 && errno == EINTR) continue;
        if (count < 0) return false;
        if (!count) break;
        got += static_cast<uint32_t>(count);
    }
    return true;
#endif
}

inline bool seek(File file, uint64_t offset) {
#if defined(_WIN32)
    if (offset > static_cast<uint64_t>((std::numeric_limits<LONGLONG>::max)())) return false;
    LARGE_INTEGER position{};
    position.QuadPart = static_cast<LONGLONG>(offset);
    return SetFilePointerEx(file, position, nullptr, FILE_BEGIN) != 0;
#else
    if (offset > static_cast<uint64_t>(std::numeric_limits<off_t>::max())) {
        errno = EOVERFLOW;
        return false;
    }
    off_t result;
    do { result = lseek(file, static_cast<off_t>(offset), SEEK_SET); }
    while (result < 0 && errno == EINTR);
    return result >= 0;
#endif
}


inline bool write(File file, const void* buffer, uint32_t wanted, uint32_t& put) {
    put = 0;
#if defined(_WIN32)
    DWORD count = 0;
    const bool ok = WriteFile(file, buffer, wanted, &count, nullptr) != 0;
    put = count;
    return ok;
#else
    ssize_t count;
    do { count = ::write(file, buffer, wanted); }
    while (count < 0 && errno == EINTR);
    if (count < 0) return false;
    put = static_cast<uint32_t>(count);
    return true;
#endif
}
inline bool flush(File file) {
#if defined(_WIN32)
    return FlushFileBuffers(file) != 0;
#else
    int result;
    do { result = fsync(file); } while (result != 0 && errno == EINTR);
    return result == 0;
#endif
}
inline uint64_t filetime_now() {
#if defined(_WIN32)
    FILETIME time{};
    GetSystemTimeAsFileTime(&time);
    return (static_cast<uint64_t>(time.dwHighDateTime) << 32) | time.dwLowDateTime;
#else
    const auto elapsed = std::chrono::duration_cast<std::chrono::duration<int64_t, std::ratio<1, 10000000>>>(
        std::chrono::system_clock::now().time_since_epoch()).count();
    return static_cast<uint64_t>(elapsed + 116444736000000000ll);
#endif
}
inline bool size(File file, uint64_t& bytes) {
#if defined(_WIN32)
    LARGE_INTEGER value{};
    if (!GetFileSizeEx(file, &value) || value.QuadPart < 0) return false;
    bytes = static_cast<uint64_t>(value.QuadPart);
#else
    struct stat value{};
    if (fstat(file, &value) != 0 || value.st_size < 0 || !S_ISREG(value.st_mode)) return false;
    bytes = static_cast<uint64_t>(value.st_size);
#endif
    return true;
}
}
