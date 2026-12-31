#define _GNU_SOURCE
#include <stddef.h>
#include <stdio.h>
#include <stdlib.h>
#include <stdint.h>
#include <string.h>
#include <unistd.h>
#include <fcntl.h>
#include <dirent.h>
#include <errno.h>
#include <time.h>
#include <sys/stat.h>
#include <sys/types.h>
#include <sys/ioctl.h>
#include <sys/xattr.h>
#include <sys/sysmacros.h>
#include <linux/fs.h>
#include <linux/fscrypt.h>
#include <linux/dm-ioctl.h>

struct my_fscrypt_ex_arg {
    uint64_t policy_size;
    unsigned char policy[24];
};
#define MY_FS_IOC_GET_POLICY_EX _IOWR('f', 30, struct my_fscrypt_ex_arg)

/* ---------- Minimal SHA-256 ---------- */
typedef struct {
    uint32_t state[8];
    uint64_t bitlen;
    uint8_t data[64];
    uint32_t datalen;
} sha256_ctx;

static const uint32_t k256[64] = {
    0x428a2f98,0x71374491,0xb5c0fbcf,0xe9b5dba5,0x3956c25b,0x59f111f1,0x923f82a4,0xab1c5ed5,
    0xd807aa98,0x12835b01,0x243185be,0x550c7dc3,0x72be5d74,0x80deb1fe,0x9bdc06a7,0xc19bf174,
    0xe49b69c1,0xefbe4786,0x0fc19dc6,0x240ca1cc,0x2de92c6f,0x4a7484aa,0x5cb0a9dc,0x76f988da,
    0x983e5152,0xa831c66d,0xb00327c8,0xbf597fc7,0xc6e00bf3,0xd5a79147,0x06ca6351,0x14292967,
    0x27b70a85,0x2e1b2138,0x4d2c6dfc,0x53380d13,0x650a7354,0x766a0abb,0x81c2c92e,0x92722c85,
    0xa2bfe8a1,0xa81a664b,0xc24b8b70,0xc76c51a3,0xd192e819,0xd6990624,0xf40e3585,0x106aa070,
    0x19a4c116,0x1e376c08,0x2748774c,0x34b0bcb5,0x391c0cb3,0x4ed8aa4a,0x5b9cca4f,0x682e6ff3,
    0x748f82ee,0x78a5636f,0x84c87814,0x8cc70208,0x90befffa,0xa4506ceb,0xbef9a3f7,0xc67178f2
};
#define ROTR(x,n) (((x) >> (n)) | ((x) << (32-(n))))
static void sha256_transform(sha256_ctx *ctx, const uint8_t *data) {
    uint32_t a,b,c,d,e,f,g,h,t1,t2,m[64];
    for (int i=0,j=0;i<16;i++,j+=4)
        m[i] = (data[j]<<24) | (data[j+1]<<16) | (data[j+2]<<8) | (data[j+3]);
    for (int i=16;i<64;i++) {
        uint32_t s0 = ROTR(m[i-15],7) ^ ROTR(m[i-15],18) ^ (m[i-15]>>3);
        uint32_t s1 = ROTR(m[i-2],17) ^ ROTR(m[i-2],19) ^ (m[i-2]>>10);
        m[i] = m[i-16] + s0 + m[i-7] + s1;
    }
    a=ctx->state[0]; b=ctx->state[1]; c=ctx->state[2]; d=ctx->state[3];
    e=ctx->state[4]; f=ctx->state[5]; g=ctx->state[6]; h=ctx->state[7];
    for (int i=0;i<64;i++) {
        uint32_t S1 = ROTR(e,6) ^ ROTR(e,11) ^ ROTR(e,25);
        uint32_t ch = (e & f) ^ ((~e) & g);
        t1 = h + S1 + ch + k256[i] + m[i];
        uint32_t S0 = ROTR(a,2) ^ ROTR(a,13) ^ ROTR(a,22);
        uint32_t maj = (a & b) ^ (a & c) ^ (b & c);
        t2 = S0 + maj;
        h=g; g=f; f=e; e=d+t1; d=c; c=b; b=a; a=t1+t2;
    }
    ctx->state[0]+=a; ctx->state[1]+=b; ctx->state[2]+=c; ctx->state[3]+=d;
    ctx->state[4]+=e; ctx->state[5]+=f; ctx->state[6]+=g; ctx->state[7]+=h;
}
static void sha256_init(sha256_ctx *ctx) {
    ctx->datalen = 0; ctx->bitlen = 0;
    ctx->state[0]=0x6a09e667; ctx->state[1]=0xbb67ae85; ctx->state[2]=0x3c6ef372; ctx->state[3]=0xa54ff53a;
    ctx->state[4]=0x510e527f; ctx->state[5]=0x9b05688c; ctx->state[6]=0x1f83d9ab; ctx->state[7]=0x5be0cd19;
}
static void sha256_update(sha256_ctx *ctx, const uint8_t *data, size_t len) {
    for (size_t i=0;i<len;i++) {
        ctx->data[ctx->datalen++] = data[i];
        if (ctx->datalen == 64) {
            sha256_transform(ctx, ctx->data);
            ctx->bitlen += 512;
            ctx->datalen = 0;
        }
    }
}
static void sha256_final(sha256_ctx *ctx, uint8_t hash[32]) {
    uint32_t i = ctx->datalen;
    if (ctx->datalen < 56) {
        ctx->data[i++] = 0x80;
        while (i < 56) ctx->data[i++] = 0x00;
    } else {
        ctx->data[i++] = 0x80;
        while (i < 64) ctx->data[i++] = 0x00;
        sha256_transform(ctx, ctx->data);
        memset(ctx->data, 0, 56);
    }
    ctx->bitlen += (uint64_t)ctx->datalen * 8;
    for (int k=0;k<8;k++) ctx->data[63-k] = (uint8_t)(ctx->bitlen >> (8*k));
    sha256_transform(ctx, ctx->data);
    for (int k=0;k<8;k++) {
        hash[k*4] = (uint8_t)(ctx->state[k]>>24);
        hash[k*4+1] = (uint8_t)(ctx->state[k]>>16);
        hash[k*4+2] = (uint8_t)(ctx->state[k]>>8);
        hash[k*4+3] = (uint8_t)(ctx->state[k]);
    }
}

static void hex_encode(const unsigned char *in, int n, char *out) {
    const char *d = "0123456789abcdef";
    for (int i=0;i<n;i++) { out[2*i]=d[in[i]>>4]; out[2*i+1]=d[in[i]&15]; }
    out[2*n]=0;
}
static int hex_val(char c) {
    if (c>='0'&&c<='9') return c-'0';
    if (c>='a'&&c<='f') return c-'a'+10;
    if (c>='A'&&c<='F') return c-'A'+10;
    return -1;
}
static int hex_decode(const char *s, unsigned char *out, int n) {
    for (int i=0;i<n;i++) {
        int a=hex_val(s[2*i]), b=hex_val(s[2*i+1]);
        if (a<0||b<0) return -1;
        out[i]=(a<<4)|b;
    }
    return 0;
}

/* ---------- FBE policy helpers ---------- */
static int get_policy24_fd(int fd, unsigned char pol24[24]) {
    memset(pol24, 0, 24);
    struct my_fscrypt_ex_arg arg;
    memset(&arg, 0, sizeof(arg));
    arg.policy_size = sizeof(arg);
    if (ioctl(fd, MY_FS_IOC_GET_POLICY_EX, &arg) == 0) {
        unsigned char *pstart = arg.policy;
        if (pstart[0] == 0) return 0;
        memcpy(pol24, pstart, 24);
        return 1;
    }
    if (errno == ENOTTY || errno == EINVAL || errno == EOPNOTSUPP || errno == ENOSYS) {
        unsigned char buf[24];
        memset(buf, 0, 24);
        if (ioctl(fd, FS_IOC_GET_ENCRYPTION_POLICY, buf) == 0) {
            if (buf[0] == 0) return 0;
            memcpy(pol24, buf, 24);
            return 1;
        }
        return 0;
    }
    return -errno;
}

static int cmd_policy_get(const char *path) {
    int fd = open(path, O_RDONLY | O_DIRECTORY | O_CLOEXEC);
    if (fd < 0) { perror("open"); return 2; }
    struct my_fscrypt_ex_arg arg;
    memset(&arg, 0, sizeof(arg));
    arg.policy_size = sizeof(arg);
    int rc1 = ioctl(fd, MY_FS_IOC_GET_POLICY_EX, &arg);
    int e1 = errno;
    unsigned char buf[64]; memset(buf, 0, sizeof(buf));
    int rc2 = ioctl(fd, FS_IOC_GET_ENCRYPTION_POLICY, buf);
    int e2 = errno;
    close(fd);
    printf("EX sz=%zu num=0x%lx rc=%d errno=%d(%s) pol0=%02x | V1 num=0x%lx sz=%zu rc=%d errno=%d(%s) b0=%02x\n",
        sizeof(arg), (unsigned long)MY_FS_IOC_GET_POLICY_EX, rc1, e1, strerror(e1), arg.policy[0],
        (unsigned long)FS_IOC_GET_ENCRYPTION_POLICY, sizeof(struct fscrypt_policy), rc2, e2, strerror(e2), buf[0]);
    unsigned char pol[24];
    if (rc1 == 0 && arg.policy[0] != 0) {
        memcpy(pol, arg.policy, 24);
        char hex[49]; hex_encode(pol, 24, hex);
        char keyid[33]; hex_encode(pol+8, 16, keyid);
        printf("v=%u hex=%s keyid=%s\n", pol[0], hex, keyid);
        return 0;
    }
    if (rc2 == 0 && buf[0] != 0) {
        char hex[49]; hex_encode(buf, 24, hex);
        printf("v1 hex=%s\n", hex);
        return 0;
    }
    return 0;
}

static int set_policy24_fd(int fd, const unsigned char pol24[24]) {
    unsigned char cur[24];
    int r = get_policy24_fd(fd, cur);
    if (r == 1 && memcmp(cur, pol24, 24) == 0) return 0;
    if (ioctl(fd, FS_IOC_SET_ENCRYPTION_POLICY, pol24) == 0) return 0;
    if (errno == EEXIST) {
        r = get_policy24_fd(fd, cur);
        if (r == 1 && memcmp(cur, pol24, 24) == 0) return 0;
    }
    return -errno;
}

static int cmd_policy_set(const char *dir, const char *hex) {
    unsigned char pol[24];
    if (strlen(hex) != 48 || hex_decode(hex, pol, 24) != 0) { fprintf(stderr, "bad hex\n"); return 2; }
    int fd = open(dir, O_RDONLY | O_DIRECTORY | O_NOFOLLOW | O_CLOEXEC);
    if (fd < 0) { perror("open dir"); return 2; }
    int r = set_policy24_fd(fd, pol);
    close(fd);
    if (r != 0) { fprintf(stderr, "set_policy failed: %s (%d)\n", strerror(-r), r); return 1; }
    printf("OK\n");
    return 0;
}

/* ---------- Hardlink map & stats ---------- */
struct hlink { dev_t dev; ino_t ino; char *path; struct hlink *next; };
static struct hlink *hlinks = NULL;
static char *find_hardlink(dev_t d, ino_t i) {
    for (struct hlink *h = hlinks; h; h = h->next)
        if (h->dev == d && h->ino == i) return h->path;
    return NULL;
}
static void add_hardlink(dev_t d, ino_t i, const char *p) {
    struct hlink *h = calloc(1, sizeof(*h));
    h->dev = d; h->ino = i; h->path = strdup(p); h->next = hlinks; hlinks = h;
}

static uint64_t st_files=0, st_dirs=0, st_syms=0, st_hard=0, st_sock=0, st_other=0, st_bytes=0;
static uint64_t err_xattr=0, err_policy=0, err_io=0;

static void copy_xattrs(const char *s, const char *d, int is_symlink) {
    ssize_t sz = is_symlink ? llistxattr(s, NULL, 0) : llistxattr(s, NULL, 0);
    if (sz < 0) return;
    if (sz == 0) return;
    char *buf = malloc(sz);
    ssize_t got = llistxattr(s, buf, sz);
    if (got <= 0) { free(buf); return; }
    for (ssize_t off = 0; off < got; ) {
        const char *name = buf + off;
        size_t nlen = strlen(name);
        if (nlen == 0) { off += 1; continue; }
        off += nlen + 1;
        /* Skip fscrypt xattr if ever listed (it isn't), skip posix_acl handled by kernel or copy as xattr */
        ssize_t vsz = lgetxattr(s, name, NULL, 0);
        if (vsz < 0) { err_xattr++; continue; }
        void *vbuf = malloc(vsz ? vsz : 1);
        ssize_t vg = lgetxattr(s, name, vbuf, vsz ? vsz : 1);
        if (vg < 0) { free(vbuf); err_xattr++; continue; }
        /* Order: selinux/capability after chown; for symlinks lsetxattr with flags 0 uses AT_SYMLINK_NOFOLLOW via lsetxattr */
        int rc;
        if (is_symlink) {
            /* lsetxattr does not take flags on glibc? lsetxattr is non-following in Linux */
            rc = lsetxattr(d, name, vbuf, vg, 0);
        } else {
            rc = setxattr(d, name, vbuf, vg, 0);
        }
        if (rc != 0) {
            if (errno != EOPNOTSUPP && errno != ENOTSUP) {
                err_xattr++;
            }
        }
        free(vbuf);
    }
    free(buf);
}

static int copy_regular(const char *s, const char *d, const struct stat *st) {
    int fi = open(s, O_RDONLY | O_CLOEXEC | O_NOFOLLOW);
    if (fi < 0) { fprintf(stderr, "open src fail %s: %s\n", s, strerror(errno)); err_io++; return -1; }
    int fo = open(d, O_WRONLY | O_CREAT | O_EXCL | O_CLOEXEC | O_NOFOLLOW, 0600);
    if (fo < 0) { fprintf(stderr, "open dst fail %s: %s\n", d, strerror(errno)); close(fi); err_io++; return -1; }

    size_t cap = 1024 * 1024;
    unsigned char *buf = malloc(cap);
    int use_seek = 1;
    off_t pos = 0, end = st->st_size;
    if (end == 0) {
        /* nothing */
    } else {
        while (pos < end) {
            off_t data_off = pos, hole_off = end;
            if (use_seek) {
                data_off = lseek(fi, pos, SEEK_DATA);
                if (data_off < 0) {
                    if (errno == ENXIO) break;
                    if (errno == EINVAL || errno == EOPNOTSUPP) { use_seek = 0; data_off = pos; }
                    else { use_seek = 0; data_off = pos; }
                }
                if (use_seek) {
                    hole_off = lseek(fi, data_off, SEEK_HOLE);
                    if (hole_off < 0) hole_off = end;
                    if (hole_off > end) hole_off = end;
                    if (hole_off < data_off) hole_off = data_off;
                }
            }
            if (use_seek && data_off > pos) {
                if (ftruncate(fo, data_off) != 0) { /* sparse seek */ }
                lseek(fo, data_off, SEEK_SET);
                pos = data_off;
            }
            if (pos >= end) break;
            off_t limit = use_seek ? hole_off : end;
            if (lseek(fi, pos, SEEK_SET) < 0) {}
            off_t cur = pos;
            while (cur < limit) {
                ssize_t r = read(fi, buf, (limit - cur) > cap ? cap : (size_t)(limit - cur));
                if (r < 0) { if (errno == EINTR) continue; err_io++; fprintf(stderr, "read err %s: %s\n", s, strerror(errno)); break; }
                if (r == 0) break;
                ssize_t w = 0;
                while (w < r) {
                    ssize_t wr = write(fo, buf + w, r - w);
                    if (wr < 0) { if (errno == EINTR) continue; err_io++; fprintf(stderr, "write err %s: %s\n", d, strerror(errno)); break; }
                    w += wr;
                }
                cur += r;
                if (cur > end) cur = end;
            }
            pos = cur;
            if (!use_seek) break;
        }
        /* Ensure exact file size */
        struct stat dstst;
        if (fstat(fo, &dstst) == 0 && dstst.st_size != end) {
            ftruncate(fo, end);
        }
    }
    free(buf);
    st_bytes += (uint64_t)st->st_size;

    fchown(fo, st->st_uid, st->st_gid);
    copy_xattrs(s, d, 0);
    fchmod(fo, st->st_mode & 07777);
    struct timespec ts[2] = { st->st_atim, st->st_mtim };
    futimens(fo, ts);
    close(fi); close(fo);
    return 0;
}

static int walk_copy(const char *s, const char *d, int is_root) {
    struct stat st;
    if (lstat(s, &st) != 0) { fprintf(stderr, "lstat fail %s: %s\n", s, strerror(errno)); err_io++; return -1; }
    if (S_ISSOCK(st.st_mode)) { st_sock++; return 0; }

    if (st.st_nlink > 1 && !S_ISDIR(st.st_mode)) {
        char *ex = find_hardlink(st.st_dev, st.st_ino);
        if (ex) {
            if (link(ex, d) != 0) { err_io++; fprintf(stderr, "link fail %s: %s\n", d, strerror(errno)); }
            st_hard++;
            return 0;
        }
        add_hardlink(st.st_dev, st.st_ino, d);
    }

    if (S_ISDIR(st.st_mode)) {
        if (!is_root && mkdir(d, 0700) != 0) {
            if (errno != EEXIST) { err_io++; fprintf(stderr, "mkdir fail %s: %s\n", d, strerror(errno)); return -1; }
        }
        /* Set fscrypt policy on empty dir before populating */
        int fd = open(s, O_RDONLY | O_DIRECTORY | O_CLOEXEC | O_NOFOLLOW);
        if (fd >= 0) {
            unsigned char pol[24];
            int pr = get_policy24_fd(fd, pol);
            close(fd);
            if (pr < 0) { err_policy++; fprintf(stderr, "get_policy err %s\n", s); }
            else if (pr == 1) {
                int dfd = open(d, O_RDONLY | O_DIRECTORY | O_CLOEXEC | O_NOFOLLOW);
                if (dfd < 0) { err_policy++; }
                else {
                    int sr = set_policy24_fd(dfd, pol);
                    close(dfd);
                    if (sr != 0) {
                        err_policy++;
                        char hx[49]; hex_encode(pol, 24, hx);
                        fprintf(stderr, "SET_POLICY_FAIL %s -> %s hex=%s err=%s\n", s, d, hx, strerror(-sr));
                    }
                }
            }
        }
        DIR *dir = opendir(s);
        if (!dir) { err_io++; fprintf(stderr, "opendir fail %s: %s\n", s, strerror(errno)); return -1; }
        struct dirent *de;
        while ((de = readdir(dir)) != NULL) {
            if (strcmp(de->d_name, ".") == 0 || strcmp(de->d_name, "..") == 0) continue;
            char *sp = NULL, *dp = NULL;
            if (asprintf(&sp, "%s/%s", s, de->d_name) < 0) continue;
            if (asprintf(&dp, "%s/%s", d, de->d_name) < 0) { free(sp); continue; }
            walk_copy(sp, dp, 0);
            free(sp); free(dp);
            static time_t last_log = 0;
            time_t now = time(NULL);
            if (now != last_log) {
                last_log = now;
                fprintf(stderr, "PROGRESS dirs=%llu files=%llu GiB=%.2f\n",
                        (unsigned long long)st_dirs, (unsigned long long)st_files, (double)st_bytes/1073741824.0);
            }
        }
        closedir(dir);
        chown(d, st.st_uid, st.st_gid);
        lchown(d, st.st_uid, st.st_gid);
        copy_xattrs(s, d, 0);
        chmod(d, st.st_mode & 07777);
        struct timespec ts[2] = { st.st_atim, st.st_mtim };
        utimensat(AT_FDCWD, d, ts, 0);
        st_dirs++;
        return 0;
    } else if (S_ISREG(st.st_mode)) {
        st_files++;
        return copy_regular(s, d, &st);
    } else if (S_ISLNK(st.st_mode)) {
        char lbuf[4096];
        ssize_t n = readlink(s, lbuf, sizeof(lbuf)-1);
        if (n < 0) { err_io++; return -1; }
        lbuf[n] = 0;
        if (symlink(lbuf, d) != 0) { err_io++; fprintf(stderr, "symlink fail %s: %s\n", d, strerror(errno)); return -1; }
        lchown(d, st.st_uid, st.st_gid);
        copy_xattrs(s, d, 1);
        struct timespec ts[2] = { st.st_atim, st.st_mtim };
        utimensat(AT_FDCWD, d, ts, AT_SYMLINK_NOFOLLOW);
        st_syms++;
        return 0;
    } else {
        /* fifo / char / block */
        if (mknod(d, st.st_mode, st.st_rdev) != 0 && errno != EEXIST) { err_io++; st_other++; return -1; }
        chown(d, st.st_uid, st.st_gid);
        copy_xattrs(s, d, 0);
        chmod(d, st.st_mode & 07777);
        st_other++;
        return 0;
    }
}

static int cmd_copy_tree(const char *s, const char *d) {
    setvbuf(stderr, NULL, _IONBF, 0);
    if (walk_copy(s, d, 1) != 0) return 2;
    sync();
    printf("COPY_SUMMARY dirs=%llu files=%llu symlinks=%llu hardlinks=%llu sockets_skipped=%llu other=%llu bytes=%llu GiB=%.2f err_xattr=%llu err_policy=%llu err_io=%llu\n",
        (unsigned long long)st_dirs, (unsigned long long)st_files, (unsigned long long)st_syms,
        (unsigned long long)st_hard, (unsigned long long)st_sock, (unsigned long long)st_other,
        (unsigned long long)st_bytes, (double)st_bytes/1073741824.0,
        (unsigned long long)err_xattr, (unsigned long long)err_policy, (unsigned long long)err_io);
    return (err_policy || err_io) ? 1 : 0;
}

/* ---------- Verify ---------- */
static uint64_t v_files=0, v_dirs=0, v_bytes=0, v_mismatch=0, v_policy_mis=0, v_selinux_mis=0, v_sha_mis=0, v_missing=0, v_extra=0;

static int file_sha256(const char *p, unsigned char out[32]) {
    int fd = open(p, O_RDONLY | O_CLOEXEC | O_NOFOLLOW);
    if (fd < 0) return -1;
    sha256_ctx c; sha256_init(&c);
    unsigned char *b = malloc(1024*1024);
    ssize_t n;
    while ((n = read(fd, b, 1024*1024)) > 0) sha256_update(&c, b, n);
    free(b); close(fd);
    if (n < 0) return -1;
    sha256_final(&c, out);
    return 0;
}

static int get_selinux_norm(const char *p, char *buf, size_t cap) {
    ssize_t n = lgetxattr(p, "security.selinux", buf, cap - 1);
    if (n < 0) { if (errno == ENODATA || errno == EOPNOTSUPP) { buf[0]=0; return 0; } buf[0]=0; return -1; }
    while (n > 0 && buf[n-1] == 0) n--;
    buf[n] = 0;
    return (int)n;
}

static int walk_verify(const char *s, const char *d) {
    struct stat ss, ds;
    if (lstat(s, &ss) != 0) { v_missing++; return -1; }
    if (S_ISSOCK(ss.st_mode)) return 0;
    if (lstat(d, &ds) != 0) { v_missing++; fprintf(stderr, "MISSING %s\n", d); return -1; }
    if ((ss.st_mode & S_IFMT) != (ds.st_mode & S_IFMT)) {
        v_mismatch++; if (v_mismatch < 50) fprintf(stderr, "TYPE_MIS %s\n", s); return -1;
    }
    if (S_ISDIR(ss.st_mode)) {
        /* policy compare */
        int fs = open(s, O_RDONLY | O_DIRECTORY | O_CLOEXEC | O_NOFOLLOW);
        int fd = open(d, O_RDONLY | O_DIRECTORY | O_CLOEXEC | O_NOFOLLOW);
        unsigned char ps[24] = {0}, pd[24] = {0};
        int rs = fs>=0 ? get_policy24_fd(fs, ps) : -1;
        int rd = fd>=0 ? get_policy24_fd(fd, pd) : -1;
        if (fs>=0) close(fs); if (fd>=0) close(fd);
        if (rs != rd || (rs == 1 && memcmp(ps, pd, 24) != 0)) {
            v_policy_mis++;
            if (v_policy_mis <= 50) fprintf(stderr, "POLICY_MIS %s rs=%d rd=%d\n", s, rs, rd);
        }
    }
    if (ss.st_uid != ds.st_uid || ss.st_gid != ds.st_gid || (ss.st_mode & 07777) != (ds.st_mode & 07777)) {
        v_mismatch++;
        if (v_mismatch <= 50) fprintf(stderr, "MODE/UID_MIS %s (%o/%u/%u vs %o/%u/%u)\n", s, ss.st_mode&07777, ss.st_uid, ss.st_gid, ds.st_mode&07777, ds.st_uid, ds.st_gid);
    }
    char sel1[512], sel2[512];
    get_selinux_norm(s, sel1, sizeof(sel1));
    get_selinux_norm(d, sel2, sizeof(sel2));
    if (strcmp(sel1, sel2) != 0) {
        v_selinux_mis++;
        if (v_selinux_mis <= 30) fprintf(stderr, "SELINUX_MIS %s '%s' vs '%s'\n", s, sel1, sel2);
    }

    if (S_ISREG(ss.st_mode)) {
        v_files++;
        v_bytes += (uint64_t)ss.st_size;
        if (ss.st_size != ds.st_size) {
            v_sha_mis++; fprintf(stderr, "SIZE_MIS %s\n", s);
        } else {
            unsigned char h1[32], h2[32];
            if (file_sha256(s, h1) != 0 || file_sha256(d, h2) != 0 || memcmp(h1, h2, 32) != 0) {
                v_sha_mis++; if (v_sha_mis <= 50) fprintf(stderr, "SHA256_MIS %s\n", s);
            }
        }
        static time_t last_log = 0;
        time_t now = time(NULL);
        if (now != last_log) {
            last_log = now;
            fprintf(stderr, "VERIFY_PROGRESS files=%llu GiB=%.2f\n", (unsigned long long)v_files, (double)v_bytes/1073741824.0);
        }
    } else if (S_ISLNK(ss.st_mode)) {
        char a[4096], b[4096];
        ssize_t na = readlink(s, a, sizeof(a)-1); if (na>=0) a[na]=0; else a[0]=0;
        ssize_t nb = readlink(d, b, sizeof(b)-1); if (nb>=0) b[nb]=0; else b[0]=0;
        if (strcmp(a,b)!=0) v_mismatch++;
    } else if (S_ISDIR(ss.st_mode)) {
        v_dirs++;
        DIR *dir = opendir(s);
        if (dir) {
            struct dirent *de;
            while ((de = readdir(dir)) != NULL) {
                if (strcmp(de->d_name,".")==0 || strcmp(de->d_name,"..")==0) continue;
                char *sp=NULL, *dp=NULL;
                if (asprintf(&sp, "%s/%s", s, de->d_name) < 0) continue;
                if (asprintf(&dp, "%s/%s", d, de->d_name) < 0) { free(sp); continue; }
                walk_verify(sp, dp);
                free(sp); free(dp);
            }
            closedir(dir);
        }
        DIR *dd = opendir(d);
        if (dd) {
            struct dirent *de;
            while ((de = readdir(dd)) != NULL) {
                if (strcmp(de->d_name,".")==0 || strcmp(de->d_name,"..")==0) continue;
                struct stat tmp;
                char *sp = NULL;
                if (asprintf(&sp, "%s/%s", s, de->d_name) >= 0) {
                    if (lstat(sp, &tmp) != 0) {
                        if (!S_ISSOCK(tmp.st_mode)) {}
                        /* check if socket in dest instead */
                        struct stat dtmp;
                        char *dp=NULL;
                        if (asprintf(&dp, "%s/%s", d, de->d_name) >= 0) {
                            if (lstat(dp, &dtmp) == 0 && !S_ISSOCK(dtmp.st_mode)) {
                                /* Is src a socket? */
                                struct stat ssock;
                                if (lstat(sp, &ssock) != 0 || !S_ISSOCK(ssock.st_mode)) {
                                    v_extra++; if (v_extra <= 30) fprintf(stderr, "EXTRA_IN_DST %s\n", dp);
                                }
                            }
                            free(dp);
                        }
                    }
                    free(sp);
                }
            }
            closedir(dd);
        }
    }
    return 0;
}

static int cmd_verify_tree(const char *s, const char *d) {
    setvbuf(stderr, NULL, _IONBF, 0);
    walk_verify(s, d);
    printf("VERIFY_SUMMARY dirs=%llu files=%llu GiB=%.2f missing=%llu extra=%llu type_mode_mis=%llu policy_mis=%llu selinux_mis=%llu content_mis=%llu\n",
        (unsigned long long)v_dirs, (unsigned long long)v_files, (double)v_bytes/1073741824.0,
        (unsigned long long)v_missing, (unsigned long long)v_extra, (unsigned long long)v_mismatch,
        (unsigned long long)v_policy_mis, (unsigned long long)v_selinux_mis, (unsigned long long)v_sha_mis);
    return (v_missing || v_extra || v_mismatch || v_policy_mis || v_sha_mis) ? 1 : 0;
}

/* ---------- Device Mapper ioctls ---------- */
static int dm_ioctl_simple(unsigned long cmd, struct dm_ioctl *io) {
    int fd = open("/dev/mapper/control", O_RDWR | O_CLOEXEC);
    if (fd < 0) { perror("open /dev/mapper/control"); return -errno; }
    int r = ioctl(fd, cmd, io);
    int e = errno;
    close(fd);
    return r == 0 ? 0 : -e;
}

static int find_dm_devnum(const char *name, unsigned *maj, unsigned *min) {
    DIR *d = opendir("/sys/block");
    if (!d) return -1;
    struct dirent *de;
    int found = 0;
    while ((de = readdir(d)) != NULL) {
        if (strncmp(de->d_name, "dm-", 3) != 0) continue;
        char path[512], buf[256];
        snprintf(path, sizeof(path), "/sys/block/%s/dm/name", de->d_name);
        FILE *f = fopen(path, "r");
        if (!f) continue;
        if (!fgets(buf, sizeof(buf), f)) { fclose(f); continue; }
        fclose(f);
        buf[strcspn(buf, "\r\n")] = 0;
        if (strcmp(buf, name) == 0) {
            snprintf(path, sizeof(path), "/sys/block/%s/dev", de->d_name);
            FILE *f2 = fopen(path, "r");
            if (f2) { if (fscanf(f2, "%u:%u", maj, min) == 2) found = 1; fclose(f2); }
        }
    }
    closedir(d);
    return found ? 0 : -1;
}

static int cmd_dm_create_linear(const char *name, const char *major_minor, unsigned long long start512, unsigned long long len512, int readonly) {
    size_t base_sz = sizeof(struct dm_ioctl) + sizeof(struct dm_target_spec) + 256;
    size_t buf_sz = (base_sz + 7) & ~7ULL;
    char *buf = calloc(1, buf_sz);
    struct dm_ioctl *io = (struct dm_ioctl *)buf;
    snprintf(io->name, DM_NAME_LEN, "%s", name);
    io->data_start = sizeof(struct dm_ioctl);
    io->data_size = buf_sz;
    io->target_count = 1;
    io->flags = readonly ? DM_READONLY_FLAG : 0;
    struct dm_target_spec *ts = (struct dm_target_spec *)((char *)buf + io->data_start);
    ts->sector_start = start512;
    ts->length = len512;
    strcpy(ts->target_type, "linear");
    snprintf((char *)ts + sizeof(struct dm_target_spec), 200, "%s %llu", major_minor, start512);
    ts->next = (sizeof(struct dm_target_spec) + strlen((char *)ts + sizeof(struct dm_target_spec)) + 1 + 7) & ~7ULL;

    /* Open control fd to call version + create + load + resume on same fd */
    int fd = open("/dev/mapper/control", O_RDWR | O_CLOEXEC);
    if (fd < 0) { perror("open control"); free(buf); return 2; }
    struct dm_ioctl vio; memset(&vio, 0, sizeof(vio));
    vio.version[0] = 4; vio.version[1] = 0; vio.version[2] = 0;
    if (ioctl(fd, DM_VERSION, &vio) == 0) {
        memcpy(io->version, vio.version, sizeof(io->version));
    } else {
        perror("DM_VERSION"); close(fd); free(buf); return 2;
    }
    if (ioctl(fd, DM_DEV_CREATE, io) != 0) {
        perror("DM_DEV_CREATE"); close(fd); free(buf); return 2;
    }
    /* Reload table struct cleanly */
    memset(io, 0, sizeof(struct dm_ioctl));
    snprintf(io->name, DM_NAME_LEN, "%s", name);
    io->version[0] = vio.version[0]; io->version[1] = vio.version[1]; io->version[2] = vio.version[2];
    io->data_start = sizeof(struct dm_ioctl);
    io->data_size = buf_sz;
    io->target_count = 1;
    io->flags = readonly ? DM_READONLY_FLAG : 0;
    ts = (struct dm_target_spec *)(buf + io->data_start);
    ts->sector_start = 0;
    ts->length = len512;
    strcpy(ts->target_type, "linear");
    snprintf((char *)ts + sizeof(struct dm_target_spec), 200, "%s %llu", major_minor, start512);
    ts->next = (sizeof(struct dm_target_spec) + strlen((char *)ts + sizeof(struct dm_target_spec)) + 1 + 7) & ~7ULL;
    if (ioctl(fd, DM_TABLE_LOAD, io) != 0) {
        perror("DM_TABLE_LOAD");
        struct dm_ioctl ddel; memset(&ddel, 0, sizeof(ddel));
        memcpy(ddel.version, vio.version, 3);
        snprintf(ddel.name, DM_NAME_LEN, "%s", name);
        ioctl(fd, DM_DEV_REMOVE, &ddel);
        close(fd); free(buf); return 2;
    }
    struct dm_ioctl rio; memset(&rio, 0, sizeof(rio));
    memcpy(rio.version, vio.version, 3);
    snprintf(rio.name, DM_NAME_LEN, "%s", name);
    rio.flags = 0; /* resume */
    if (ioctl(fd, DM_DEV_SUSPEND, &rio) != 0) {
        perror("DM_DEV_SUSPEND(resume)");
    }
    close(fd);
    free(buf);

    unsigned maj=0, min=0;
    for (int i=0;i<50;i++) {
        if (find_dm_devnum(name, &maj, &min) == 0) break;
        usleep(100000);
    }
    if (maj == 0 && min == 0) { fprintf(stderr, "Could not find dm devnum for %s\n", name); return 3; }
    char node[256];
    snprintf(node, sizeof(node), "/dev/unixnu_%s", name);
    unlink(node);
    if (mknod(node, S_IFBLK | 0600, makedev(maj, min)) != 0) {
        perror("mknod"); return 4;
    }
    printf("CREATED %s major=%u minor=%u node=%s\n", name, maj, min, node);
    return 0;
}

static int cmd_dm_create_defaultkey(const char *name, const char *target_params, unsigned long long len512, int readonly) {
    size_t base_sz = sizeof(struct dm_ioctl) + sizeof(struct dm_target_spec) + strlen(target_params) + 64;
    size_t buf_sz = (base_sz + 7) & ~7ULL;
    char *buf = calloc(1, buf_sz);
    struct dm_ioctl *io = (struct dm_ioctl *)buf;

    int fd = open("/dev/mapper/control", O_RDWR | O_CLOEXEC);
    if (fd < 0) { perror("open control"); free(buf); return 2; }
    struct dm_ioctl vio; memset(&vio, 0, sizeof(vio));
    if (ioctl(fd, DM_VERSION, &vio) != 0) { perror("DM_VERSION"); close(fd); free(buf); return 2; }

    snprintf(io->name, DM_NAME_LEN, "%s", name);
    memcpy(io->version, vio.version, 3);
    io->data_start = sizeof(struct dm_ioctl);
    io->data_size = buf_sz;
    io->target_count = 1;
    io->flags = readonly ? DM_READONLY_FLAG : 0;
    struct dm_target_spec *ts = (struct dm_target_spec *)(buf + io->data_start);
    ts->sector_start = 0; ts->length = len512;
    strcpy(ts->target_type, "default-key");
    strcpy((char *)ts + sizeof(struct dm_target_spec), target_params);
    ts->next = (sizeof(struct dm_target_spec) + strlen(target_params) + 1 + 7) & ~7ULL;

    if (ioctl(fd, DM_DEV_CREATE, io) != 0) { perror("DM_DEV_CREATE"); close(fd); free(buf); return 2; }
    if (ioctl(fd, DM_TABLE_LOAD, io) != 0) { perror("DM_TABLE_LOAD"); close(fd); free(buf); return 2; }
    struct dm_ioctl rio; memset(&rio, 0, sizeof(rio));
    memcpy(rio.version, vio.version, 3);
    snprintf(rio.name, DM_NAME_LEN, "%s", name);
    rio.flags = 0;
    if (ioctl(fd, DM_DEV_SUSPEND, &rio) != 0) perror("DM_DEV_SUSPEND(resume)");
    close(fd);
    free(buf);

    unsigned maj=0, min=0;
    for (int i=0;i<50;i++) { if (find_dm_devnum(name, &maj, &min) == 0) break; usleep(100000); }
    char node[256];
    snprintf(node, sizeof(node), "/dev/unixnu_%s", name);
    unlink(node);
    if (mknod(node, S_IFBLK | 0600, makedev(maj, min)) != 0) { perror("mknod"); return 4; }
    printf("CREATED %s major=%u minor=%u node=%s\n", name, maj, min, node);
    return 0;
}

static int cmd_dm_remove(const char *name) {
    struct dm_ioctl io; memset(&io, 0, sizeof(io));
    io.version[0]=4; io.version[1]=0; io.version[2]=0;
    snprintf(io.name, DM_NAME_LEN, "%s", name);
    int r = dm_ioctl_simple(DM_DEV_REMOVE, &io);
    char node[256]; snprintf(node, sizeof(node), "/dev/unixnu_%s", name);
    unlink(node);
    printf("REMOVE %s rc=%d\n", name, r);
    return r == 0 ? 0 : 1;
}

int main(int argc, char **argv) {
    if (argc < 2) { fprintf(stderr, "usage: policy-get|policy-set|copy-tree|verify-tree|dm-linear|dm-defaultkey|dm-remove ...\n"); return 2; }
    if (strcmp(argv[1], "policy-get") == 0 && argc >= 3) return cmd_policy_get(argv[2]);
    if (strcmp(argv[1], "policy-set") == 0 && argc >= 4) return cmd_policy_set(argv[2], argv[3]);
    if (strcmp(argv[1], "copy-tree") == 0 && argc >= 4) return cmd_copy_tree(argv[2], argv[3]);
    if (strcmp(argv[1], "verify-tree") == 0 && argc >= 4) return cmd_verify_tree(argv[2], argv[3]);
    if (strcmp(argv[1], "dm-linear") == 0 && argc >= 7) return cmd_dm_create_linear(argv[2], argv[3], strtoull(argv[4],NULL,10), strtoull(argv[5],NULL,10), atoi(argv[6]));
    if (strcmp(argv[1], "dm-defaultkey") == 0 && argc >= 6) return cmd_dm_create_defaultkey(argv[2], argv[3], strtoull(argv[4],NULL,10), atoi(argv[5]));
    if (strcmp(argv[1], "dm-remove") == 0 && argc >= 3) return cmd_dm_remove(argv[2]);
    fprintf(stderr, "bad args\n");
    return 2;
}
