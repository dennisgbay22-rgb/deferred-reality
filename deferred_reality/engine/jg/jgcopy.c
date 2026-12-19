/* Manuscript 20: write a file through a new inode in one call, so that no other thread of the gate runs between the
   file's birth and its last metadata change. Found by a live model: written from Python, each step released the
   interpreter lock, and on a shadow's path the gap between a copy's birth and its change time was milliseconds where
   reality's was a tenth of one. Build: gcc -O2 -shared -fPIC -o bin/jgcopy.so jgcopy.c */
#define _GNU_SOURCE
#include <fcntl.h>
#include <unistd.h>
#include <sys/stat.h>
#include <stdio.h>
#include <errno.h>
#include <time.h>
#include <string.h>
/* Manuscript 25 (S20, found by live Opus player g25a in round 8): on kernels 6.13 and later (multigrain timestamps) a
   change to an inode whose change time was read since its last change takes a fine-grained time and lifts a global
   floor that later coarse times read. Creating a file changes its directory after the new file's birth was taken from
   the coarse clock, so when something had read the directory's times just before (os.makedirs(exist_ok=True), an
   overlay getattr for a listing), the create lifted the floor and the new file's next change (its write) read it: a
   change time 0.1 to 4.5 ms after birth. Which directories had been read differed by world, so a shadow's committed
   files showed the gap and reality's mirror did not. jg_settle (on by default; hardening commit_settle_dir) first gives
   the directory a change of its own (its mode set to itself), which takes that mark; the file's birth and every later
   change then read the same time, in every world. The mode is left alone if setting it would drop a setgid bit. */
static int jg_settle = 1;
void jg_set_settle(int on) { jg_settle = on; }
static void settle_dir(const char *path) {
    if (!jg_settle) return;
    char d[4096]; size_t n = strlen(path);
    if (n == 0 || n >= sizeof d) return;
    memcpy(d, path, n + 1);
    char *s = strrchr(d, '/');
    if (!s) { d[0] = '.'; d[1] = 0; } else if (s == d) s[1] = 0; else *s = 0;
    struct stat st;
    if (stat(d, &st) != 0 || !S_ISDIR(st.st_mode)) return;
    if ((st.st_mode & S_ISGID) && geteuid() != 0 && getegid() != st.st_gid) return;
    (void)chmod(d, st.st_mode & 07777);
}
/* tmp: path to create (beside dst); buf/len: contents; mode: permission bits; mtime: seconds and nanoseconds.
   The access time is left at the file's birth (UTIME_OMIT). Returns 0, or -errno. */
int jg_write_new(const char *tmp, const char *dst, const char *buf, long len, unsigned mode, long long msec, long mnsec) {
    settle_dir(tmp);
    int fd = open(tmp, O_WRONLY | O_CREAT | O_EXCL | O_CLOEXEC, 0600), e;
    if (fd < 0) return -errno;
    long off = 0;
    while (off < len) {
        ssize_t w = write(fd, buf + off, (size_t)(len - off));
        if (w < 0) { if (errno == EINTR) continue; e = errno; close(fd); unlink(tmp); return -e; }
        off += w;
    }
    struct timespec ts[2] = {{0, UTIME_OMIT}, {(time_t)msec, mnsec}};
    if (fchmod(fd, mode & 07777) < 0 || futimens(fd, ts) < 0) { e = errno; close(fd); unlink(tmp); return -e; }
    if (close(fd) < 0) { e = errno; unlink(tmp); return -e; }
    if (rename(tmp, dst) < 0) { e = errno; unlink(tmp); return -e; }
    return 0;
}
/* Manuscript 20 (found by a live model): a symbolic link a commit writes, made the same way on every path: created
   beside dst, its modification time set without following it, its access time left at its birth, then renamed. */
int jg_symlink_new(const char *tmp, const char *dst, const char *target, long long msec, long mnsec) {
    int e;
    settle_dir(tmp);
    if (symlink(target, tmp) < 0) return -errno;
    struct timespec ts[2] = {{0, UTIME_OMIT}, {(time_t)msec, mnsec}};
    if (utimensat(AT_FDCWD, tmp, ts, AT_SYMLINK_NOFOLLOW) < 0) { e = errno; unlink(tmp); return -e; }
    if (rename(tmp, dst) < 0) { e = errno; unlink(tmp); return -e; }
    return 0;
}
/* Manuscript 25: one commit's re-creations back to back in one call: reality's mirror first, then every shadow's
   copies, as the synchronous commit of Manuscripts 20 and 21 made them. Written from the gate's rebase worker one file per
   call, the gaps between files followed the interpreter lock, and the timestamps the kernel gave the shadows' copies
   moved relative to the mirror's. kind 0 writes a file through a new inode (as jg_write_new), 1 a symbolic link (as
   jg_symlink_new), 2 removes dst. errs[i] receives 0 or -errno for each; returns the number of failures. */
int jg_write_batch(int n, const char **tmps, const char **dsts, const char **bufs, const long *lens, const unsigned *modes,
                   const long long *msecs, const long *mnsecs, const int *kinds, int *errs) {
    int bad = 0;
    for (int i = 0; i < n; i++) {
        int r = 0;
        if (kinds[i] == 0) r = jg_write_new(tmps[i], dsts[i], bufs[i], lens[i], modes[i], msecs[i], mnsecs[i]);
        else if (kinds[i] == 1) r = jg_symlink_new(tmps[i], dsts[i], bufs[i], msecs[i], mnsecs[i]);
        else if (kinds[i] == 2) r = unlink(dsts[i]) < 0 && errno != ENOENT ? -errno : 0;
        errs[i] = r; if (r) bad++;
    }
    return bad;
}
