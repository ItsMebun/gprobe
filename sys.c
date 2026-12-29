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
#include <poll.h>
#include <signal.h>
#include <stdint.h>
#include <stdlib.h>
#include <string.h>
#include <sys/file.h>
#include <sys/stat.h>
#include <sys/wait.h>
#include <time.h>
#include <unistd.h>

#include "goose.h"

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

int32_t gs_env_set(sl_u8 name, sl_u8 value) {
    char nb[256];
    char vb[4096];
    if (name.len <= 0 || (size_t)name.len >= sizeof nb || !name.data) return 0;
    memcpy(nb, name.data, (size_t)name.len);
    nb[name.len] = 0;
    if (value.len > 0) {
        if ((size_t)value.len >= sizeof vb || !value.data) return 0;
        memcpy(vb, value.data, (size_t)value.len);
        vb[value.len] = 0;
        return setenv(nb, vb, 1) == 0 ? 1 : 0;
    }
    return setenv(nb, "", 1) == 0 ? 1 : 0;
}

uint64_t gs_file_hash(sl_u8 path) {
    char buf[4096];
    if (!copy_path(path, buf, sizeof buf)) return 0;
    int fd = open(buf, O_RDONLY | O_CLOEXEC);
    if (fd < 0) return 0;
    uint64_t h = 0xcbf29ce484222325ULL;
    unsigned char tmp[65536];
    int ok = 1;
    for (;;) {
        ssize_t n = read(fd, tmp, sizeof tmp);
        if (n > 0) {
            for (ssize_t i = 0; i < n; i++) {
                h ^= (uint64_t)tmp[i];
                h *= 0x100000001b3ULL;
            }
            continue;
        }
        if (n == 0) break;
        if (errno == EINTR) continue;
        ok = 0;
        break;
    }
    close(fd);
    if (!ok) return 0;
    return h ? h : 1;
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

/* ------------------------------------------------------------------------- */
/* Bounded argv-only process runner for the optional zword bridge.            */
/*                                                                           */
/* argv_blob is a sequence of non-empty NUL-terminated arguments.  No shell  */
/* is ever invoked: the child calls execvp directly.  stdout/stderr are       */
/* collected up to max_out/max_err bytes (extra bytes are drained and         */
/* discarded, setting the corresponding truncated flag), stdin is optional,  */
/* and the whole process group is killed on timeout.                         */
/*                                                                           */
/* Returns 0 when the process ran to completion (exit_out holds its status), */
/* 1 on timeout (timed_out_out = 1), and 2 on a usage/spawn/resource error.  */
/* On any return, stdout/stderr contain up to the configured caps.           */
/* ------------------------------------------------------------------------- */
typedef struct {
    char *data;
    size_t len;
    size_t cap;
    size_t limit;
    int truncated;
} gs_proc_buf;

static void gs_proc_buf_append(gs_proc_buf *b, const char *p, size_t n) {
    if (n == 0) return;
    if (b->len >= b->limit) {
        b->truncated = 1;
        return;
    }
    size_t room = b->limit - b->len;
    if (n > room) {
        b->truncated = 1;
        n = room;
    }
    if (b->len + n > b->cap) {
        size_t cap = b->cap ? b->cap : 4096;
        while (cap < b->len + n) {
            if (cap > (size_t)1 << 30) { b->truncated = 1; n = b->cap - b->len; break; }
            cap *= 2;
        }
        if (cap > b->cap) {
            char *np = (char *)realloc(b->data, cap);
            if (!np) { b->truncated = 1; return; }
            b->data = np;
            b->cap = cap;
        }
    }
    if (n > 0) {
        memcpy(b->data + b->len, p, n);
        b->len += n;
    }
}

static int64_t gs_proc_mono_ms(void) {
    struct timespec ts;
    clock_gettime(CLOCK_MONOTONIC, &ts);
    return (int64_t)ts.tv_sec * 1000 + ts.tv_nsec / 1000000;
}

static void gs_proc_nonblock(int fd) {
    int fl = fcntl(fd, F_GETFL, 0);
    if (fl >= 0) fcntl(fd, F_SETFL, fl | O_NONBLOCK);
}

static void gs_proc_append_err(gs_rref err, const char *msg) {
    if (msg && msg[0]) gs_bld_append(err, msg, (int64_t)strlen(msg));
}

int32_t gs_proc_run(sl_u8 argv_blob, sl_u8 input, int64_t timeout_ms,
                    int64_t max_out, int64_t max_err,
                    gs_rref out, gs_rref err,
                    int32_t *exit_out, int32_t *timed_out_out,
                    int32_t *out_truncated_out, int32_t *err_truncated_out) {
    if (exit_out) *exit_out = -1;
    if (timed_out_out) *timed_out_out = 0;
    if (out_truncated_out) *out_truncated_out = 0;
    if (err_truncated_out) *err_truncated_out = 0;

    if (!argv_blob.data || argv_blob.len < 2 || argv_blob.len > 65536 ||
        argv_blob.data[argv_blob.len - 1] != 0) {
        gs_proc_append_err(err, "gs_proc_run: invalid argv encoding");
        return 2;
    }
    if ((input.len < 0 || input.len > 1024 * 1024) ||
        (input.len > 0 && !input.data)) {
        gs_proc_append_err(err, "gs_proc_run: invalid stdin");
        return 2;
    }
    if (timeout_ms <= 0) timeout_ms = 10000;
    if (timeout_ms > 300000) timeout_ms = 300000;
    if (max_out <= 0) max_out = 262144;
    if (max_out > 1048576) max_out = 1048576;
    if (max_err <= 0) max_err = 8192;
    if (max_err > 65536) max_err = 65536;

    char *argbuf = (char *)malloc((size_t)argv_blob.len);
    if (!argbuf) {
        gs_proc_append_err(err, "gs_proc_run: out of memory");
        return 2;
    }
    memcpy(argbuf, argv_blob.data, (size_t)argv_blob.len);
    char *argv[65];
    int argc = 0;
    int64_t pos = 0;
    while (pos < argv_blob.len) {
        if (argc >= 64) {
            gs_proc_append_err(err, "gs_proc_run: too many arguments");
            free(argbuf);
            return 2;
        }
        char *arg = argbuf + pos;
        size_t n = strnlen(arg, (size_t)(argv_blob.len - pos));
        if (n == 0 || pos + (int64_t)n >= argv_blob.len) {
            gs_proc_append_err(err, "gs_proc_run: empty or unterminated argument");
            free(argbuf);
            return 2;
        }
        argv[argc++] = arg;
        pos += (int64_t)n + 1;
    }
    argv[argc] = NULL;

    int in_pipe[2] = { -1, -1 };
    int out_pipe[2] = { -1, -1 };
    int err_pipe[2] = { -1, -1 };
    if (pipe(in_pipe) != 0 || pipe(out_pipe) != 0 || pipe(err_pipe) != 0) {
        gs_proc_append_err(err, "gs_proc_run: pipe failed");
        if (in_pipe[0] >= 0) { close(in_pipe[0]); close(in_pipe[1]); }
        if (out_pipe[0] >= 0) { close(out_pipe[0]); close(out_pipe[1]); }
        if (err_pipe[0] >= 0) { close(err_pipe[0]); close(err_pipe[1]); }
        free(argbuf);
        return 2;
    }

    pid_t pid = fork();
    if (pid < 0) {
        gs_proc_append_err(err, "gs_proc_run: fork failed");
        close(in_pipe[0]); close(in_pipe[1]);
        close(out_pipe[0]); close(out_pipe[1]);
        close(err_pipe[0]); close(err_pipe[1]);
        free(argbuf);
        return 2;
    }
    if (pid == 0) {
        setpgid(0, 0);
        if (dup2(in_pipe[0], STDIN_FILENO) < 0 ||
            dup2(out_pipe[1], STDOUT_FILENO) < 0 ||
            dup2(err_pipe[1], STDERR_FILENO) < 0) {
            _exit(127);
        }
        int allfds[6] = { in_pipe[0], in_pipe[1], out_pipe[0], out_pipe[1],
                          err_pipe[0], err_pipe[1] };
        for (int i = 0; i < 6; i++) {
            if (allfds[i] > STDERR_FILENO) close(allfds[i]);
        }
        execvp(argv[0], argv);
        const char msg[] = "gs_proc_run: exec failed\n";
        (void)!write(STDERR_FILENO, msg, sizeof(msg) - 1);
        _exit(127);
    }

    setpgid(pid, pid);
    close(in_pipe[0]);
    close(out_pipe[1]);
    close(err_pipe[1]);
    free(argbuf);
    gs_proc_nonblock(in_pipe[1]);
    gs_proc_nonblock(out_pipe[0]);
    gs_proc_nonblock(err_pipe[0]);

    int stdin_open = 1, out_open = 1, err_open = 1, child_done = 0;
    if (input.len == 0) {
        close(in_pipe[1]);
        in_pipe[1] = -1;
        stdin_open = 0;
    }

    int64_t deadline = gs_proc_mono_ms() + timeout_ms;
    gs_proc_buf ob = { 0 }, eb = { 0 };
    ob.limit = (size_t)max_out;
    eb.limit = (size_t)max_err;
    size_t in_off = 0;
    const char *in_data = input.data ? (const char *)input.data : "";
    size_t in_len = input.len > 0 ? (size_t)input.len : 0;
    int timed_out = 0;
    int status = 0;

    while (!(child_done && !stdin_open && !out_open && !err_open)) {
        if (!child_done) {
            pid_t wr = waitpid(pid, &status, WNOHANG);
            if (wr == pid) child_done = 1;
            else if (wr < 0 && errno != EINTR) { child_done = 1; status = 0; }
        }
        if (child_done && !stdin_open && !out_open && !err_open) break;
        int64_t left = deadline - gs_proc_mono_ms();
        if (left <= 0) { timed_out = 1; break; }
        struct pollfd fds[3];
        int nf = 0;
        int idx_in = -1, idx_out = -1, idx_err = -1;
        if (stdin_open) {
            fds[nf].fd = in_pipe[1]; fds[nf].events = POLLOUT; fds[nf].revents = 0;
            idx_in = nf++;
        }
        if (out_open) {
            fds[nf].fd = out_pipe[0]; fds[nf].events = POLLIN; fds[nf].revents = 0;
            idx_out = nf++;
        }
        if (err_open) {
            fds[nf].fd = err_pipe[0]; fds[nf].events = POLLIN; fds[nf].revents = 0;
            idx_err = nf++;
        }
        int wait_ms = (int)(left > 50 ? 50 : left);
        int pr = poll(fds, (nfds_t)nf, wait_ms);
        if (pr < 0) {
            if (errno == EINTR) continue;
            break;
        }
        if (idx_in >= 0 && (fds[idx_in].revents & (POLLOUT | POLLERR | POLLHUP))) {
            if (fds[idx_in].revents & POLLOUT) {
                ssize_t w = write(in_pipe[1], in_data + in_off, in_len - in_off);
                if (w > 0) in_off += (size_t)w;
                else if (w < 0 && errno != EAGAIN && errno != EWOULDBLOCK && errno != EINTR) {
                    close(in_pipe[1]); in_pipe[1] = -1; stdin_open = 0;
                }
                if (stdin_open && in_off >= in_len) {
                    close(in_pipe[1]); in_pipe[1] = -1; stdin_open = 0;
                }
            } else {
                close(in_pipe[1]); in_pipe[1] = -1; stdin_open = 0;
            }
        }
        if (idx_out >= 0 && (fds[idx_out].revents & (POLLIN | POLLHUP | POLLERR))) {
            char tmp[4096];
            for (;;) {
                ssize_t r = read(out_pipe[0], tmp, sizeof tmp);
                if (r > 0) { gs_proc_buf_append(&ob, tmp, (size_t)r); continue; }
                if (r == 0) { close(out_pipe[0]); out_pipe[0] = -1; out_open = 0; }
                else if (errno != EAGAIN && errno != EWOULDBLOCK && errno != EINTR) {
                    close(out_pipe[0]); out_pipe[0] = -1; out_open = 0;
                }
                break;
            }
        }
        if (idx_err >= 0 && (fds[idx_err].revents & (POLLIN | POLLHUP | POLLERR))) {
            char tmp[2048];
            for (;;) {
                ssize_t r = read(err_pipe[0], tmp, sizeof tmp);
                if (r > 0) { gs_proc_buf_append(&eb, tmp, (size_t)r); continue; }
                if (r == 0) { close(err_pipe[0]); err_pipe[0] = -1; err_open = 0; }
                else if (errno != EAGAIN && errno != EWOULDBLOCK && errno != EINTR) {
                    close(err_pipe[0]); err_pipe[0] = -1; err_open = 0;
                }
                break;
            }
        }
    }

    if (stdin_open && in_pipe[1] >= 0) close(in_pipe[1]);
    if (out_open && out_pipe[0] >= 0) close(out_pipe[0]);
    if (err_open && err_pipe[0] >= 0) close(err_pipe[0]);

    if (!timed_out && !child_done) {
        for (;;) {
            pid_t wr = waitpid(pid, &status, WNOHANG);
            if (wr == pid) { child_done = 1; break; }
            if (wr < 0 && errno != EINTR) { child_done = 1; status = 0; break; }
            if (gs_proc_mono_ms() >= deadline) {
                timed_out = 1;
                break;
            }
            struct timespec sl = { 0, 10 * 1000 * 1000 };
            nanosleep(&sl, NULL);
        }
    }
    if (timed_out) {
        kill(-pid, SIGKILL);
        kill(pid, SIGKILL);
        while (waitpid(pid, &status, 0) < 0 && errno == EINTR) {}
    }

    if (ob.len > 0) gs_bld_append(out, ob.data, (int64_t)ob.len);
    if (eb.len > 0) gs_bld_append(err, eb.data, (int64_t)eb.len);
    if (ob.truncated && out_truncated_out) *out_truncated_out = 1;
    if (eb.truncated && err_truncated_out) *err_truncated_out = 1;

    int32_t rc = 0;
    if (timed_out) {
        if (timed_out_out) *timed_out_out = 1;
        gs_proc_append_err(err, "gs_proc_run: process timed out");
        rc = 1;
    } else if (exit_out) {
        if (WIFEXITED(status)) *exit_out = WEXITSTATUS(status);
        else if (WIFSIGNALED(status)) *exit_out = 128 + WTERMSIG(status);
        else *exit_out = -1;
    }
    free(ob.data);
    free(eb.data);
    return rc;
}
