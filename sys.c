/* Minimal POSIX adapter for gprobe.
 *
 * Goose's stdlib `os.list_dir` sorts and joins names but does not expose
 * file type, symlink status, size or mtime.  This file only adds those
 * directory-walk primitives; all indexing, sketching, ranking and JSON
 * formatting live in gprobe.goose.
 */
#include <dirent.h>
#include <errno.h>
#include <fcntl.h>
#include <stdint.h>
#include <string.h>
#include <sys/file.h>
#include <sys/stat.h>
#include <unistd.h>

#ifndef O_CLOEXEC
#define O_CLOEXEC 0
#endif

typedef struct {
    const uint8_t *data;
    int64_t len;
} sl_u8;

static int copy_path(sl_u8 p, char *buf, size_t cap) {
    if (!p.data || p.len < 0 || (size_t)p.len >= cap) return 0;
    if (p.len) memcpy(buf, p.data, (size_t)p.len);
    buf[p.len] = 0;
    return 1;
}

uint64_t gs_dir_open(sl_u8 path) {
    char buf[4096];
    if (!copy_path(path, buf, sizeof buf)) return 0;
    DIR *d = opendir(buf);
    return (uint64_t)(uintptr_t)d;
}

int32_t gs_dir_next(uint64_t handle, sl_u8 out, int32_t *dtype) {
    DIR *d = (DIR *)(uintptr_t)handle;
    if (!d) return -1;
    for (;;) {
        errno = 0;
        struct dirent *e = readdir(d);
        if (!e) return errno == 0 ? 0 : -1;
        const char *name = e->d_name;
        if (name[0] == '.' && (name[1] == 0 || (name[1] == '.' && name[2] == 0))) continue;
        size_t n = strlen(name);
        if ((int64_t)n > out.len) return -2;
        if (n) memcpy((uint8_t *)out.data, name, n);
        if (dtype) *dtype = (int32_t)e->d_type;
        return (int32_t)n;
    }
}

void gs_dir_close(uint64_t handle) {
    if (handle) closedir((DIR *)(uintptr_t)handle);
}

/* kind: 0 regular, 1 directory, 2 symlink, 3 other. Returns 0 on success. */
int32_t gs_lstat(sl_u8 path, int64_t *size_out, int64_t *mtime_out_ns,
                 int64_t *ctime_out_ns, int32_t *kind_out, int32_t *err_out) {
    char buf[4096];
    if (!copy_path(path, buf, sizeof buf)) {
        if (err_out) *err_out = 22;
        return -1;
    }
    struct stat st;
    if (lstat(buf, &st) != 0) {
        if (err_out) *err_out = errno;
        return -1;
    }
    if (err_out) *err_out = 0;
    if (size_out) *size_out = (int64_t)st.st_size;
    if (mtime_out_ns) {
        *mtime_out_ns = (int64_t)st.st_mtim.tv_sec * 1000000000LL +
                        (int64_t)st.st_mtim.tv_nsec;
    }
    if (ctime_out_ns) {
        *ctime_out_ns = (int64_t)st.st_ctim.tv_sec * 1000000000LL +
                        (int64_t)st.st_ctim.tv_nsec;
    }
    if (kind_out) {
        if (S_ISREG(st.st_mode)) *kind_out = 0;
        else if (S_ISDIR(st.st_mode)) *kind_out = 1;
        else if (S_ISLNK(st.st_mode)) *kind_out = 2;
        else *kind_out = 3;
    }
    return 0;
}


/* ------------------------------------------------------------------------- */
/* Locked append / replace for the headless evidence graph (JSONL log).       */
/*                                                                           */
/* gs_graph_append returns 0 on success, 1 when appending would exceed         */
/* max_bytes (caller may compact and retry), and 2 on an I/O error.  The       */
/* file is opened O_APPEND with mode 0600 and protected by flock(LOCK_EX) so  */
/* concurrent gprobe processes never interleave JSON lines.                   */
/* ------------------------------------------------------------------------- */
int32_t gs_graph_append(sl_u8 path, sl_u8 line, int64_t max_bytes) {
    if (!path.data || path.len <= 0 || path.len > 4095) return 2;
    if (!line.data || line.len <= 0 || line.len > 1024 * 1024) return 2;
    if (max_bytes <= 0) max_bytes = 524288;
    char buf[4096];
    if (!copy_path(path, buf, sizeof buf)) return 2;
    int fd = open(buf, O_WRONLY | O_CREAT | O_APPEND | O_CLOEXEC, 0600);
    if (fd < 0) return 2;
    if (flock(fd, LOCK_EX) != 0) { close(fd); return 2; }
    struct stat st;
    if (fstat(fd, &st) != 0) { flock(fd, LOCK_UN); close(fd); return 2; }
    if ((int64_t)st.st_size + line.len > max_bytes) {
        flock(fd, LOCK_UN);
        close(fd);
        return 1;
    }
    size_t off = 0;
    const char *p = (const char *)line.data;
    size_t left = (size_t)line.len;
    int32_t rc = 0;
    while (left > 0) {
        ssize_t w = write(fd, p + off, left);
        if (w > 0) { off += (size_t)w; left -= (size_t)w; continue; }
        if (w < 0 && errno == EINTR) continue;
        rc = 2;
        break;
    }
    flock(fd, LOCK_UN);
    close(fd);
    return rc;
}

/* Replace the graph log atomically from the caller's point of view: lock the
 * existing inode, truncate, and rewrite under the same advisory lock so a
 * concurrent appender either saw the old bytes or waits for the compacted log.
 * Returns 0 on success, 2 on an I/O error. */
int32_t gs_graph_write(sl_u8 path, sl_u8 data) {
    if (!path.data || path.len <= 0 || path.len > 4095) return 2;
    if (!data.data && data.len > 0) return 2;
    if (data.len > 1024 * 1024) return 2;
    char buf[4096];
    if (!copy_path(path, buf, sizeof buf)) return 2;
    int fd = open(buf, O_WRONLY | O_CREAT | O_CLOEXEC, 0600);
    if (fd < 0) return 2;
    if (flock(fd, LOCK_EX) != 0) { close(fd); return 2; }
    int32_t rc = 0;
    if (ftruncate(fd, 0) != 0) {
        rc = 2;
    } else {
        size_t off = 0;
        const char *p = (const char *)data.data;
        size_t left = (size_t)data.len;
        while (left > 0) {
            ssize_t w = write(fd, p + off, left);
            if (w > 0) { off += (size_t)w; left -= (size_t)w; continue; }
            if (w < 0 && errno == EINTR) continue;
            rc = 2;
            break;
        }
    }
    flock(fd, LOCK_UN);
    close(fd);
    return rc;
}
