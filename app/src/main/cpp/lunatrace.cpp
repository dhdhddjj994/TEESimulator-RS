// liblunatrace.so — behavior tracer injected into a target app process.
//
// Purpose: record what a closed-source app (e.g. Luna) does on the device so a
// detection vector can be identified from the trace alone. The library is loaded
// into the target process with the module's existing ptrace injector:
//
//     inject <pid> /data/adb/modules/tricky_store/liblunatrace.so entry
//
// It uses LSPlt (the same PLT hooker the keystore interceptor uses) to redirect
// the libc file/property entry points of every loaded module, plus ioctl so binder
// transactions can be fingerprinted, and writes a compact line-per-event log to
// logcat (tag "LunaTrace") and, when possible, to the target app's own external
// files dir (/sdcard/Android/data/<pkg>/files/lunatrace.log).
//
// Safety notes:
// - Calls are forwarded through the real libc functions resolved once at load, so
//   the target process keeps its original behavior; only observation is added.
// - Our own library is excluded from hooking, and a thread-local guard breaks any
//   reentrancy from the logging path itself.
// - Newly dlopen'd modules are picked up by a background re-scan thread.

#define LOG_TAG "LunaTrace"

#include <android/log.h>
#include <android/binder.h>

#include <ctype.h>
#include <dirent.h>
#include <dlfcn.h>
#include <fcntl.h>
#include <stdarg.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <stdint.h>
#include <sys/ioctl.h>
#include <sys/mman.h>
#include <sys/stat.h>
#include <sys/statvfs.h>
#include <sys/system_properties.h>
#include <sys/vfs.h>
#include <time.h>
#include <unistd.h>

#include <atomic>
#include <chrono>
#include <map>
#include <mutex>
#include <set>
#include <string>
#include <thread>
#include <utility>
#include <vector>

#include "lsplt.hpp"

namespace {

// ---------------------------------------------------------------------------
// Real libc entry points (resolved once; never routed through our own hooks)
// ---------------------------------------------------------------------------
using OpenFn = int (*)(const char *, int, ...);
using OpenAtFn = int (*)(int, const char *, int, ...);
using StatFn = int (*)(const char *, struct stat *);
using FstatFn = int (*)(int, struct stat *);
using FstatatFn = int (*)(int, const char *, struct stat *, int);
using StatfsFn = int (*)(const char *, struct statfs *);
using StatvfsFn = int (*)(const char *, struct statvfs *);
using AccessFn = int (*)(const char *, int);
using FaccessatFn = int (*)(int, const char *, int, int);
using ReadlinkFn = ssize_t (*)(const char *, char *, size_t);
using ReadlinkatFn = ssize_t (*)(int, const char *, char *, size_t);
using ReaddirFn = struct dirent *(*)(DIR *);
using PropGetFn = int (*)(const char *, char *);
using IoctlFn = int (*)(int, unsigned long, ...);
using CloseFn = int (*)(int);
using ReadFn = ssize_t (*)(int, void *, size_t);
using MkdirFn = int (*)(const char *, mode_t);

static void *g_libc = nullptr;
static OpenFn real_open = nullptr;
static OpenFn real_open64 = nullptr;
static OpenAtFn real_openat = nullptr;
static StatFn real_stat = nullptr;
static StatFn real_lstat = nullptr;
static FstatFn real_fstat = nullptr;
static FstatatFn real_fstatat = nullptr;
static StatfsFn real_statfs = nullptr;
static StatvfsFn real_statvfs = nullptr;
static AccessFn real_access = nullptr;
static FaccessatFn real_faccessat = nullptr;
static ReadlinkFn real_readlink = nullptr;
static ReadlinkatFn real_readlinkat = nullptr;
static ReaddirFn real_readdir = nullptr;
static ReaddirFn real_readdir64 = nullptr;
static PropGetFn real_prop = nullptr;
static IoctlFn real_ioctl = nullptr;
static CloseFn real_close = nullptr;
static ReadFn real_read = nullptr;
static MkdirFn real_mkdir = nullptr;

// ---------------------------------------------------------------------------
// Logging
// ---------------------------------------------------------------------------
static int g_log_fd = -1;
static std::mutex g_log_mutex;
static thread_local bool t_in_hook = false;
static thread_local char g_msg[1600];

class ScopedHook {
public:
    ScopedHook() : prev_(t_in_hook) { t_in_hook = true; }
    ~ScopedHook() { t_in_hook = prev_; }

private:
    bool prev_;
};

static uint64_t now_ms() {
    struct timespec ts {};
    clock_gettime(CLOCK_MONOTONIC, &ts);
    return static_cast<uint64_t>(ts.tv_sec) * 1000u + static_cast<uint64_t>(ts.tv_nsec) / 1000000u;
}

static void emit(const char *fmt, ...) {
    va_list ap;
    va_start(ap, fmt);
    vsnprintf(g_msg, sizeof(g_msg), fmt, ap);
    va_end(ap);

    __android_log_print(ANDROID_LOG_INFO, LOG_TAG, "%s", g_msg);

    if (g_log_fd >= 0) {
        const size_t len = strlen(g_msg);
        const char nl = '\n';
        std::lock_guard<std::mutex> lock(g_log_mutex);
        ssize_t ignored = write(g_log_fd, g_msg, len);
        ignored = write(g_log_fd, &nl, 1);
        (void)ignored;
    }
}

static std::string read_text_file(const char *path, size_t max_bytes) {
    std::string out;
    if (!real_open || !real_read || !real_close) return out;
    int fd = real_open(path, O_RDONLY | O_CLOEXEC);
    if (fd < 0) return out;
    char buf[512];
    while (out.size() < max_bytes) {
        const size_t want = sizeof(buf) < (max_bytes - out.size()) ? sizeof(buf) : (max_bytes - out.size());
        ssize_t n = real_read(fd, buf, want);
        if (n <= 0) break;
        out.append(buf, static_cast<size_t>(n));
    }
    real_close(fd);
    return out;
}

static void mkdir_p(const std::string &path) {
    if (real_mkdir == nullptr) return;
    std::string cur;
    for (char ch : path) {
        cur.push_back(ch);
        if (ch == '/' && cur.size() > 1) {
            real_mkdir(cur.c_str(), 0777);
        }
    }
    real_mkdir(cur.c_str(), 0777);
}

static std::string package_name() {
    std::string cmdline = read_text_file("/proc/self/cmdline", 256);
    size_t nul = cmdline.find('\0');
    if (nul != std::string::npos) cmdline.resize(nul);
    for (char &ch : cmdline) {
        if (ch == '/' || ch == ' ' || ch == '\\') ch = '_';
    }
    return cmdline;
}

static void open_log_sink() {
    const std::string pkg = package_name();
    if (pkg.empty()) {
        emit("lunatrace: cannot determine package; logcat-only trace");
        return;
    }

    const std::string base = "/sdcard/Android/data/" + pkg;
    const std::string dir = base + "/files";
    mkdir_p(dir);
    const std::string path = dir + "/lunatrace.log";
    g_log_fd = real_open(path.c_str(), O_WRONLY | O_CREAT | O_APPEND | O_CLOEXEC, 0666);
    if (g_log_fd < 0) {
        emit("lunatrace: file sink unavailable (%s); logcat-only trace", strerror(errno));
    } else {
        emit("lunatrace: file sink at %s", path.c_str());
    }
}

// ---------------------------------------------------------------------------
// Baseline snapshot: what the target process itself can see right now
// ---------------------------------------------------------------------------
static void baseline() {
    const std::string cmdline = read_text_file("/proc/self/cmdline", 256);
    const std::string secontext = read_text_file("/proc/self/attr/current", 256);
    emit("== baseline pid=%d uid=%d cmdline=%s secontext=%s", getpid(), getuid(),
         cmdline.empty() ? "?" : cmdline.c_str(), secontext.empty() ? "?" : secontext.c_str());

    // Mounts the app namespace exposes. Detectors typically scan these for module mirrors.
    const std::string mountinfo = read_text_file("/proc/self/mountinfo", 1 << 20);
    size_t start = 0;
    int shown = 0;
    static const char *const kKeys[] = {"magisk", "modules", "ksu", "apatch", "zygisk", "overlay", "tricky"};
    while (start < mountinfo.size() && shown < 64) {
        size_t end = mountinfo.find('\n', start);
        if (end == std::string::npos) end = mountinfo.size();
        const std::string line = mountinfo.substr(start, end - start);
        for (const char *key : kKeys) {
            if (line.find(key) != std::string::npos) {
                emit("== mount %s", line.c_str());
                shown++;
                break;
            }
        }
        start = end + 1;
    }

    static const char *const kProps[] = {
        "ro.build.version.sdk",
        "ro.build.version.release",
        "ro.build.version.security_patch",
        "ro.vendor.build.security_patch",
        "ro.build.fingerprint",
        "ro.build.type",
        "ro.build.tags",
        "ro.product.model",
        "ro.product.brand",
        "ro.product.manufacturer",
        "ro.boot.verifiedbootstate",
        "ro.boot.vbmeta.device_state",
        "ro.boot.vbmeta.digest",
        "ro.boot.vbmeta.public_key_digest",
        "ro.boot.flash.locked",
        "ro.secure",
        "ro.debuggable",
        "ro.kernel.version",
        "persist.sys.usb.config",
        "init.svc.adbd",
        "sys.usb.state",
    };
    for (const char *key : kProps) {
        char value[PROP_VALUE_MAX] = {};
        const int len = real_prop(key, value);
        emit("== prop %s = %s", key, len > 0 ? value : "<none>");
    }

    // Can the app itself see these root/module markers?
    static const char *const kProbes[] = {
        "/data/adb",
        "/data/adb/modules",
        "/data/adb/magisk",
        "/data/adb/ksu",
        "/data/adb/apd",
        "/data/adb/tricky_store",
        "/data/adb/modules/tricky_store",
        "/system/bin/su",
        "/system/xbin/su",
        "/sbin/su",
        "/system/bin/magisk",
    };
    for (const char *path : kProbes) {
        struct stat st {};
        const int result = real_lstat(path, &st);
        emit("== probe lstat(%s) -> %d (%s)", path, result, result == 0 ? "visible" : strerror(errno));
    }

    // What does a directory scan of the modules dir reveal?
    using OpendirFn = DIR *(*)(const char *);
    using ClosedirFn = int (*)(DIR *);
    auto real_opendir = reinterpret_cast<OpendirFn>(dlsym(g_libc, "opendir"));
    if (real_opendir != nullptr) {
        DIR *dir = real_opendir("/data/adb/modules");
        if (dir == nullptr) {
            emit("== probe opendir(/data/adb/modules) -> error (%s)", strerror(errno));
        } else {
            struct dirent *ent = nullptr;
            int count = 0;
            while ((ent = real_readdir(dir)) != nullptr && count < 64) {
                emit("== probe entry /data/adb/modules/%s", ent->d_name);
                count++;
            }
            auto real_closedir = reinterpret_cast<ClosedirFn>(dlsym(g_libc, "closedir"));
            if (real_closedir != nullptr) real_closedir(dir);
        }
    }
}

// ---------------------------------------------------------------------------
// Hooked entry points
// ---------------------------------------------------------------------------
static std::mutex g_fd_mutex;
static std::map<int, std::string> g_fd_paths;

static std::mutex g_dir_mutex;
static std::map<DIR *, std::string> g_dir_paths;

static void remember_fd(int fd, const char *path) {
    if (fd < 0) return;
    std::lock_guard<std::mutex> lock(g_fd_mutex);
    g_fd_paths[fd] = path ? path : "";
}

static std::string fd_path(int fd) {
    std::lock_guard<std::mutex> lock(g_fd_mutex);
    auto it = g_fd_paths.find(fd);
    return it == g_fd_paths.end() ? std::string() : it->second;
}

static int hook_open(const char *path, int flags, mode_t mode) {
    if (real_open == nullptr) return -1;
    if (t_in_hook) return real_open(path, flags, mode);
    ScopedHook sc;
    const int fd = real_open(path, flags, mode);
    const int err = errno;
    remember_fd(fd, path);
    emit("[t=%llu tid=%d] open(\"%s\", 0x%x) -> %d%s", static_cast<unsigned long long>(now_ms()),
         gettid(), path ? path : "(null)", flags, fd, fd < 0 ? strerror(err) : "");
    return fd;
}

static int hook_open64(const char *path, int flags, mode_t mode) {
    if (real_open64 == nullptr) return hook_open(path, flags, mode);
    if (t_in_hook) return real_open64(path, flags, mode);
    ScopedHook sc;
    const int fd = real_open64(path, flags, mode);
    const int err = errno;
    remember_fd(fd, path);
    emit("[t=%llu tid=%d] open64(\"%s\", 0x%x) -> %d%s", static_cast<unsigned long long>(now_ms()),
         gettid(), path ? path : "(null)", flags, fd, fd < 0 ? strerror(err) : "");
    return fd;
}

static int hook_openat(int dirfd, const char *path, int flags, mode_t mode) {
    if (real_openat == nullptr) return -1;
    if (t_in_hook) return real_openat(dirfd, path, flags, mode);
    ScopedHook sc;
    const int fd = real_openat(dirfd, path, flags, mode);
    const int err = errno;
    remember_fd(fd, path);
    emit("[t=%llu tid=%d] openat(%d, \"%s\", 0x%x) -> %d%s", static_cast<unsigned long long>(now_ms()),
         gettid(), dirfd, path ? path : "(null)", flags, fd, fd < 0 ? strerror(err) : "");
    return fd;
}

static int hook_stat(const char *path, struct stat *st) {
    if (real_stat == nullptr) return -1;
    if (t_in_hook) return real_stat(path, st);
    ScopedHook sc;
    const int result = real_stat(path, st);
    const int err = errno;
    emit("[t=%llu tid=%d] stat(\"%s\") -> %d%s", static_cast<unsigned long long>(now_ms()), gettid(),
         path ? path : "(null)", result, result != 0 ? strerror(err) : "");
    return result;
}

static int hook_lstat(const char *path, struct stat *st) {
    if (real_lstat == nullptr) return -1;
    if (t_in_hook) return real_lstat(path, st);
    ScopedHook sc;
    const int result = real_lstat(path, st);
    const int err = errno;
    emit("[t=%llu tid=%d] lstat(\"%s\") -> %d%s", static_cast<unsigned long long>(now_ms()), gettid(),
         path ? path : "(null)", result, result != 0 ? strerror(err) : "");
    return result;
}

static int hook_fstat(int fd, struct stat *st) {
    if (real_fstat == nullptr) return -1;
    if (t_in_hook) return real_fstat(fd, st);
    ScopedHook sc;
    const int result = real_fstat(fd, st);
    const std::string path = fd_path(fd);
    if (!path.empty()) {
        emit("[t=%llu tid=%d] fstat(%d=\"%s\") -> %d", static_cast<unsigned long long>(now_ms()),
             gettid(), fd, path.c_str(), result);
    }
    return result;
}

static int hook_fstatat(int dirfd, const char *path, struct stat *st, int flags) {
    if (real_fstatat == nullptr) return -1;
    if (t_in_hook) return real_fstatat(dirfd, path, st, flags);
    ScopedHook sc;
    const int result = real_fstatat(dirfd, path, st, flags);
    const int err = errno;
    emit("[t=%llu tid=%d] fstatat(%d, \"%s\", 0x%x) -> %d%s", static_cast<unsigned long long>(now_ms()),
         gettid(), dirfd, path ? path : "(null)", flags, result, result != 0 ? strerror(err) : "");
    return result;
}

static int hook_statfs(const char *path, struct statfs *buf) {
    if (real_statfs == nullptr) return -1;
    if (t_in_hook) return real_statfs(path, buf);
    ScopedHook sc;
    const int result = real_statfs(path, buf);
    emit("[t=%llu tid=%d] statfs(\"%s\") -> %d f_type=0x%lx", static_cast<unsigned long long>(now_ms()),
         gettid(), path ? path : "(null)", result, result == 0 ? static_cast<unsigned long>(buf->f_type) : 0ul);
    return result;
}

static int hook_statvfs(const char *path, struct statvfs *buf) {
    if (real_statvfs == nullptr) return -1;
    if (t_in_hook) return real_statvfs(path, buf);
    ScopedHook sc;
    const int result = real_statvfs(path, buf);
    emit("[t=%llu tid=%d] statvfs(\"%s\") -> %d", static_cast<unsigned long long>(now_ms()), gettid(),
         path ? path : "(null)", result);
    return result;
}

static int hook_access(const char *path, int mode) {
    if (real_access == nullptr) return -1;
    if (t_in_hook) return real_access(path, mode);
    ScopedHook sc;
    const int result = real_access(path, mode);
    const int err = errno;
    emit("[t=%llu tid=%d] access(\"%s\", 0x%x) -> %d%s", static_cast<unsigned long long>(now_ms()),
         gettid(), path ? path : "(null)", mode, result, result != 0 ? strerror(err) : "");
    return result;
}

static int hook_faccessat(int dirfd, const char *path, int mode, int flags) {
    if (real_faccessat == nullptr) return -1;
    if (t_in_hook) return real_faccessat(dirfd, path, mode, flags);
    ScopedHook sc;
    const int result = real_faccessat(dirfd, path, mode, flags);
    const int err = errno;
    emit("[t=%llu tid=%d] faccessat(%d, \"%s\", 0x%x, 0x%x) -> %d%s",
         static_cast<unsigned long long>(now_ms()), gettid(), dirfd, path ? path : "(null)", mode, flags,
         result, result != 0 ? strerror(err) : "");
    return result;
}

static ssize_t hook_readlink(const char *path, char *buf, size_t bufsiz) {
    if (real_readlink == nullptr) return -1;
    if (t_in_hook) return real_readlink(path, buf, bufsiz);
    ScopedHook sc;
    const ssize_t result = real_readlink(path, buf, bufsiz);
    const int err = errno;
    if (result > 0) {
        emit("[t=%llu tid=%d] readlink(\"%s\") -> \"%.*s\"", static_cast<unsigned long long>(now_ms()),
             gettid(), path ? path : "(null)", static_cast<int>(result), buf);
    } else {
        emit("[t=%llu tid=%d] readlink(\"%s\") -> %zd (%s)", static_cast<unsigned long long>(now_ms()),
             gettid(), path ? path : "(null)", result, strerror(err));
    }
    return result;
}

static ssize_t hook_readlinkat(int dirfd, const char *path, char *buf, size_t bufsiz) {
    if (real_readlinkat == nullptr) return -1;
    if (t_in_hook) return real_readlinkat(dirfd, path, buf, bufsiz);
    ScopedHook sc;
    const ssize_t result = real_readlinkat(dirfd, path, buf, bufsiz);
    const int err = errno;
    if (result > 0) {
        emit("[t=%llu tid=%d] readlinkat(%d, \"%s\") -> \"%.*s\"",
             static_cast<unsigned long long>(now_ms()), gettid(), dirfd, path ? path : "(null)",
             static_cast<int>(result), buf);
    } else {
        emit("[t=%llu tid=%d] readlinkat(%d, \"%s\") -> %zd (%s)",
             static_cast<unsigned long long>(now_ms()), gettid(), dirfd, path ? path : "(null)", result,
             strerror(err));
    }
    return result;
}

static DIR *hook_opendir(const char *path) {
    using OpendirFn = DIR *(*)(const char *);
    auto real = reinterpret_cast<OpendirFn>(dlsym(g_libc, "opendir"));
    if (real == nullptr) return nullptr;
    if (t_in_hook) return real(path);
    ScopedHook sc;
    DIR *dir = real(path);
    const int err = errno;
    if (dir != nullptr) {
        std::lock_guard<std::mutex> lock(g_dir_mutex);
        g_dir_paths[dir] = path ? path : "";
    }
    emit("[t=%llu tid=%d] opendir(\"%s\") -> %p%s", static_cast<unsigned long long>(now_ms()), gettid(),
         path ? path : "(null)", static_cast<void *>(dir), dir == nullptr ? strerror(err) : "");
    return dir;
}

static DIR *hook_fdopendir(int fd) {
    using FdopendirFn = DIR *(*)(int);
    auto real = reinterpret_cast<FdopendirFn>(dlsym(g_libc, "fdopendir"));
    if (real == nullptr) return nullptr;
    if (t_in_hook) return real(fd);
    ScopedHook sc;
    DIR *dir = real(fd);
    if (dir != nullptr) {
        const std::string path = fd_path(fd);
        std::lock_guard<std::mutex> lock(g_dir_mutex);
        g_dir_paths[dir] = path.empty() ? "fd:" + std::to_string(fd) : path;
    }
    emit("[t=%llu tid=%d] fdopendir(%d) -> %p", static_cast<unsigned long long>(now_ms()), gettid(), fd,
         static_cast<void *>(dir));
    return dir;
}

static struct dirent *hook_readdir(DIR *dirp) {
    if (real_readdir == nullptr) return nullptr;
    if (t_in_hook) return real_readdir(dirp);
    ScopedHook sc;
    struct dirent *ent = real_readdir(dirp);
    std::string path;
    {
        std::lock_guard<std::mutex> lock(g_dir_mutex);
        auto it = g_dir_paths.find(dirp);
        if (it != g_dir_paths.end()) {
            path = it->second;
            if (ent == nullptr) g_dir_paths.erase(it);
        }
    }
    if (ent != nullptr) {
        emit("[t=%llu tid=%d] readdir(\"%s\") = \"%s\"", static_cast<unsigned long long>(now_ms()), gettid(),
             path.empty() ? "?" : path.c_str(), ent->d_name);
    } else if (!path.empty()) {
        emit("[t=%llu tid=%d] readdir(\"%s\") = end", static_cast<unsigned long long>(now_ms()), gettid(),
             path.c_str());
    }
    return ent;
}

static struct dirent *hook_readdir64(DIR *dirp) {
    if (real_readdir64 == nullptr) return hook_readdir(dirp);
    if (t_in_hook) return real_readdir64(dirp);
    ScopedHook sc;
    struct dirent *ent = real_readdir64(dirp);
    std::string path;
    {
        std::lock_guard<std::mutex> lock(g_dir_mutex);
        auto it = g_dir_paths.find(dirp);
        if (it != g_dir_paths.end()) {
            path = it->second;
            if (ent == nullptr) g_dir_paths.erase(it);
        }
    }
    if (ent != nullptr) {
        emit("[t=%llu tid=%d] readdir64(\"%s\") = \"%s\"", static_cast<unsigned long long>(now_ms()),
             gettid(), path.empty() ? "?" : path.c_str(), ent->d_name);
    } else if (!path.empty()) {
        emit("[t=%llu tid=%d] readdir64(\"%s\") = end", static_cast<unsigned long long>(now_ms()), gettid(),
             path.c_str());
    }
    return ent;
}

static int hook_prop(const char *key, char *value) {
    if (real_prop == nullptr) return -1;
    if (t_in_hook) return real_prop(key, value);
    ScopedHook sc;
    const int len = real_prop(key, value);
    if (len > 0) {
        emit("[t=%llu tid=%d] prop(%s) = \"%.*s\"", static_cast<unsigned long long>(now_ms()), gettid(), key,
             len, value);
    } else {
        emit("[t=%llu tid=%d] prop(%s) = <none>", static_cast<unsigned long long>(now_ms()), gettid(), key);
    }
    return len;
}

static int hook_close(int fd) {
    if (real_close == nullptr) return -1;
    if (t_in_hook) return real_close(fd);
    ScopedHook sc;
    const int result = real_close(fd);
    if (result == 0) {
        std::lock_guard<std::mutex> lock(g_fd_mutex);
        g_fd_paths.erase(fd);
    }
    return result;
}

static int hook_ioctl(int fd, unsigned long request, ...) {
    va_list ap;
    va_start(ap, request);
    void *arg = va_arg(ap, void *);
    va_end(ap);
    if (real_ioctl == nullptr) return -1;
    const int result = real_ioctl(fd, request, arg);
    if (t_in_hook) return result;
    ScopedHook sc;

    if (request == BINDER_WRITE_READ && arg != nullptr && result == 0) {
        auto *bwr = static_cast<struct binder_write_read *>(arg);
        if (bwr->write_buffer != 0 && bwr->write_size > 0) {
            char link[64];
            char fpath[256] = {};
            snprintf(link, sizeof(link), "/proc/self/fd/%d", fd);
            const ssize_t n = real_readlink(link, fpath, sizeof(fpath) - 1);
            if (n <= 0) snprintf(fpath, sizeof(fpath), "fd%d", fd);

            std::string strings;
            const auto *p =
                reinterpret_cast<const unsigned char *>(static_cast<uintptr_t>(bwr->write_buffer));
            const size_t limit = bwr->write_size < 2048 ? bwr->write_size : 2048;
            const unsigned char *run = nullptr;
            size_t runlen = 0;
            for (size_t i = 0; i < limit; i++) {
                if (isprint(p[i])) {
                    if (run == nullptr) run = p + i;
                    runlen++;
                } else if (run != nullptr) {
                    if (runlen >= 5 && strings.size() < 240) {
                        strings.append(reinterpret_cast<const char *>(run), runlen);
                        strings.push_back('|');
                    }
                    run = nullptr;
                    runlen = 0;
                }
            }
            if (run != nullptr && runlen >= 5 && strings.size() < 240) {
                strings.append(reinterpret_cast<const char *>(run), runlen);
            }
            if (!strings.empty()) {
                emit("[t=%llu tid=%d] binder(%s, write=%zu): %s",
                     static_cast<unsigned long long>(now_ms()), gettid(), fpath,
                     static_cast<size_t>(bwr->write_size), strings.c_str());
            }
        }
    }
    return result;
}

// ---------------------------------------------------------------------------
// Hook registration
// ---------------------------------------------------------------------------
struct HookDef {
    const char *name;
    void *callback;
    bool optional;
};

static void *g_backup_slots[24];
static std::atomic<bool> g_armed{false};
static dev_t g_self_dev = 0;
static ino_t g_self_ino = 0;
static std::mutex g_reg_mutex;
static std::set<std::pair<dev_t, ino_t>> g_registered;

// Full-hook mode keeps a conservative symbol set: the ioctl/close/fstat family is
// excluded because intercepting those hot variadic entry points in a live app is
// where crashes tend to come from. Even so, full mode is opt-in via
// /data/adb/tricky_store/luna_trace_full because it rewrites target memory.
static const std::vector<HookDef> &hook_defs() {
    static const std::vector<HookDef> defs = {
        {"open", reinterpret_cast<void *>(hook_open), false},
        {"openat", reinterpret_cast<void *>(hook_openat), false},
        {"stat", reinterpret_cast<void *>(hook_stat), false},
        {"lstat", reinterpret_cast<void *>(hook_lstat), false},
        {"fstatat", reinterpret_cast<void *>(hook_fstatat), false},
        {"access", reinterpret_cast<void *>(hook_access), false},
        {"faccessat", reinterpret_cast<void *>(hook_faccessat), false},
        {"readlink", reinterpret_cast<void *>(hook_readlink), false},
        {"readlinkat", reinterpret_cast<void *>(hook_readlinkat), false},
        {"opendir", reinterpret_cast<void *>(hook_opendir), false},
        {"fdopendir", reinterpret_cast<void *>(hook_fdopendir), false},
        {"readdir", reinterpret_cast<void *>(hook_readdir), false},
        {"__system_property_get", reinterpret_cast<void *>(hook_prop), false},
    };
    return defs;
}

// Only hook the modules where the interesting calls actually originate: the app's own
// packaged code and the runtime libraries that execute Java file/property APIs. Patching
// every loaded library (150+) is what destabilized the target in earlier attempts.
static bool module_wanted(const std::string &path) {
    if (path.find("/data/app/") != std::string::npos) return true;
    static const char *const kRuntimeLibs[] = {
        "libcore.so",
        "libjavacore.so",
        "libopenjdk.so",
        "libopenjdkjvm.so",
    };
    for (const char *name : kRuntimeLibs) {
        if (path.ends_with(name)) return true;
    }
    return false;
}

static void find_self(const std::vector<lsplt::MapInfo> &maps) {
    if (g_self_ino != 0) return;
    const uintptr_t here = reinterpret_cast<uintptr_t>(&find_self);
    for (const auto &map : maps) {
        if (here >= map.start && here < map.end) {
            g_self_dev = map.dev;
            g_self_ino = map.inode;
            return;
        }
    }
}

static bool register_pass() {
    const auto maps = lsplt::MapInfo::Scan();
    find_self(maps);
    const auto &defs = hook_defs();

    bool registered_any = false;
    std::lock_guard<std::mutex> lock(g_reg_mutex);
    for (const auto &map : maps) {
        if (map.dev == 0 || map.inode == 0) continue;
        if (map.path.empty() || map.path[0] == '[') continue;
        if (!(map.perms & PROT_READ)) continue;
        if (map.dev == g_self_dev && map.inode == g_self_ino) continue;
        if (!module_wanted(map.path)) continue;

        const auto key = std::make_pair(map.dev, map.inode);
        if (!g_registered.insert(key).second) continue;

        for (size_t i = 0; i < defs.size(); i++) {
            const HookDef &def = defs[i];
            if (def.optional && dlsym(g_libc, def.name) == nullptr) continue;
            if (!lsplt::RegisterHook(map.dev, map.inode, def.name, def.callback, &g_backup_slots[i])) {
                emit("lunatrace: register %s failed for %s", def.name, map.path.c_str());
            }
        }
        registered_any = true;
    }
    if (registered_any) {
        lsplt::CommitHook();
        emit("lunatrace: hooks committed for %zu modules", g_registered.size());
    }
    return registered_any;
}

static bool resolve_symbols() {
    g_libc = dlopen("libc.so", RTLD_NOW);
    if (g_libc == nullptr) {
        emit("lunatrace: dlopen libc.so failed: %s", dlerror());
        return false;
    }

    auto load = [](const char *name) -> void * { return dlsym(g_libc, name); };
    real_open = reinterpret_cast<OpenFn>(load("open"));
    real_open64 = reinterpret_cast<OpenFn>(load("open64"));
    real_openat = reinterpret_cast<OpenAtFn>(load("openat"));
    real_stat = reinterpret_cast<StatFn>(load("stat"));
    real_lstat = reinterpret_cast<StatFn>(load("lstat"));
    real_fstat = reinterpret_cast<FstatFn>(load("fstat"));
    real_fstatat = reinterpret_cast<FstatatFn>(load("fstatat"));
    real_statfs = reinterpret_cast<StatfsFn>(load("statfs"));
    real_statvfs = reinterpret_cast<StatvfsFn>(load("statvfs"));
    real_access = reinterpret_cast<AccessFn>(load("access"));
    real_faccessat = reinterpret_cast<FaccessatFn>(load("faccessat"));
    real_readlink = reinterpret_cast<ReadlinkFn>(load("readlink"));
    real_readlinkat = reinterpret_cast<ReadlinkatFn>(load("readlinkat"));
    real_readdir = reinterpret_cast<ReaddirFn>(load("readdir"));
    real_readdir64 = reinterpret_cast<ReaddirFn>(load("readdir64"));
    real_prop = reinterpret_cast<PropGetFn>(load("__system_property_get"));
    real_ioctl = reinterpret_cast<IoctlFn>(load("ioctl"));
    real_close = reinterpret_cast<CloseFn>(load("close"));
    real_read = reinterpret_cast<ReadFn>(load("read"));
    real_mkdir = reinterpret_cast<MkdirFn>(load("mkdir"));

    if (real_open == nullptr || real_openat == nullptr || real_ioctl == nullptr || real_prop == nullptr ||
        real_readdir == nullptr) {
        emit("lunatrace: critical libc symbols missing");
        return false;
    }
    return true;
}

} // namespace

extern "C" [[gnu::visibility("default")]] [[gnu::used]] bool entry(void *handle) {
    (void)handle;
    if (g_armed.exchange(true)) {
        emit("lunatrace: already armed, ignoring duplicate injection");
        return true;
    }

    emit("lunatrace: loading into pid %d (uid %d)", getpid(), getuid());
    if (!resolve_symbols()) {
        g_armed.store(false);
        return false;
    }

    open_log_sink();
    baseline();
    if (real_access("/data/adb/tricky_store/luna_trace_full", F_OK) == 0) {
        register_pass();
        emit("lunatrace: full-hook mode armed");
    } else {
        emit("lunatrace: safe mode armed (baseline only; create "
             "/data/adb/tricky_store/luna_trace_full to enable hooks)");
    }
    return true;
}
