/*
 * fbe_tar.c - Minimal C wrapper around TWRP's libtar.so for lossless FBE /data
 * backup/restore across a filesystem rebuild (with key rotation via TWRP libtar
 * symbolic policy references: "2CE", "2DE", "2DK").
 *
 * Pure C (compiled with Android NDK clang, dynamically linked against TWRP's
 * libtar.so; runs inside TWRP recovery userspace as root with SELinux permissive).
 */
#define _GNU_SOURCE
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <stdint.h>
#include <stdbool.h>
#include <dirent.h>
#include <sys/stat.h>
#include <sys/types.h>
#include <sys/ioctl.h>
#include <sys/mount.h>
#include <fcntl.h>
#include <unistd.h>
#include <errno.h>
#include <time.h>

/* ---- libtar.so C API (verified exported symbols in TWRP 3.7.1_16 libtar.so) ---- */
typedef struct tar_s TAR;
extern int tar_open(TAR **t, const char *pathname, void *type, int oflags, int mode, int options);
extern int tar_close(TAR *t);
extern int tar_append_file(TAR *t, const char *realname, const char *savename);
extern int tar_append_eof(TAR *t);
extern int th_read(TAR *t);
extern char *th_get_pathname(TAR *t);
extern int tar_extract_file(TAR *t, const char *realname, const char *prefix, const int *progress_fd);
extern int tar_skip_regfile(TAR *t);
extern int tar_fd(TAR *t);
extern int Decrypt_DE(void); /* returns bool in w0: 1 on success */
typedef struct { uint64_t cap_flag; uint64_t size; char* ptr; } sstring;
extern uint8_t call_Decrypt_User(uint32_t user_id, const sstring* pw) __asm__("Decrypt_User");
extern uint8_t lookup_ref_tar(const void* fep, unsigned char* out_desc16);

static void remount_data(int ro) {
    unsigned long flags = MS_REMOUNT | (ro ? MS_RDONLY : 0);
    if (mount(NULL, "/data", NULL, flags, NULL) != 0) {
        printf("REMOUNT_WARN ro=%d errno=%d %s\n", ro, errno, strerror(errno));
    } else {
        printf("REMOUNT_OK ro=%d\n", ro);
    }
}

static void refresh_keystore_db(void) {
    system("setprop ctl.stop keystore2");
    sleep(2);
    unlink("/tmp/misc/keystore/persistent.sqlite");
    unlink("/tmp/misc/keystore/persistent.sqlite-wal");
    unlink("/tmp/misc/keystore/persistent.sqlite-shm");
    unlink("/tmp/misc/keystore/persistent.sqlite-journal");
    mkdir("/tmp/misc", 0755);
    mkdir("/tmp/misc/keystore", 0777);
    FILE *in = fopen("/data/misc/keystore/persistent.sqlite", "rb");
    FILE *out = fopen("/tmp/misc/keystore/persistent.sqlite", "wb");
    if (in && out) {
        unsigned char buf[65536]; size_t n;
        while ((n = fread(buf, 1, sizeof(buf), in)) > 0) fwrite(buf, 1, n, out);
        fflush(out);
    }
    if (in) fclose(in);
    if (out) { fclose(out); chmod("/tmp/misc/keystore/persistent.sqlite", 0600); }
    system("chown keystore:keystore /tmp/misc/keystore/persistent.sqlite 2>/dev/null");
    system("setprop ctl.start keystore2");
    sleep(5);
}

static void ensure_top_de_ce_parents(void) {
    /* fscrypt_prepare_user_storage uses non-recursive mkdir on <top>/<sub> paths;
     * fresh /data lacks these top-level parents until full tar restore creates them. */
    static const char *dirs[] = {
        "/data/data", "/data/user", "/data/user_de", "/data/system_ce",
        "/data/system_de", "/data/misc_ce", "/data/misc_de",
        "/data/vendor_ce", "/data/vendor_de", "/data/media",
        "/data/profiles_de", "/data/vendor",
        "/data/system/users", "/data/misc/profiles", "/data/misc/profiles/cur", NULL
    };
    for (int i = 0; dirs[i]; i++) {
        if (mkdir(dirs[i], 0770) != 0 && errno != EEXIST) {
            printf("PARENT_MKDIR_ERR %s errno=%d\n", dirs[i], errno);
        }
    }
}

extern unsigned char s_de_policies[24];
extern unsigned char s_ce_policies[24];
extern char de_key_raw_ref[24];

static uint64_t map24_size(const unsigned char* m) {
    uint64_t sz = 0; memcpy(&sz, m + 16, 8); return sz;
}
static size_t libtar_str_len(const char* s) {
    unsigned char b0 = (unsigned char)s[0];
    if (b0 & 1) { size_t n = 0; memcpy(&n, s + 8, 8); return n; }
    return b0 >> 1;
}

static void unmount_nested_data(void) {
    /* Decrypt_User/fscrypt_prepare_user_storage may bind-mount /data/user/0 etc. Unmount all nested mounts. */
    for (int pass = 0; pass < 6; pass++) {
        FILE *f = fopen("/proc/self/mountinfo", "r");
        if (!f) return;
        char line[4096], mnt[1024]; int found = 0;
        while (fgets(line, sizeof(line), f)) {
            /* field 5 (index 4) is mount point; paths in mountinfo escape spaces as \040 (not expected under /data) */
            int idx = 0, cur = 0; char *save = NULL;
            char *tok = strtok_r(line, " \n", &save); mnt[0] = 0;
            while (tok) {
                if (cur == 4) { snprintf(mnt, sizeof(mnt), "%s", tok); break; }
                cur++; tok = strtok_r(NULL, " \n", &save);
            }
            (void)idx;
            if (strncmp(mnt, "/data/", 6) == 0) {
                if (umount2(mnt, MNT_DETACH) != 0) printf("UMOUNT_WARN %s errno=%d\n", mnt, errno);
                else found = 1;
            }
        }
        fclose(f);
        if (!found) break;
    }
}

static int ensure_keys_loaded(const char* pw, int ro_after) {
    unmount_nested_data();
    remount_data(0);
    ensure_top_de_ce_parents();
    int r_de = Decrypt_DE();
    refresh_keystore_db();
    sstring s_pw; s_pw.cap_flag = 65ULL; s_pw.size = strlen(pw); s_pw.ptr = (char*)pw;
    uint8_t r_ce = call_Decrypt_User(0, &s_pw);
    uint64_t sz_de = map24_size(s_de_policies), sz_ce = map24_size(s_ce_policies);
    size_t ref_len = libtar_str_len(de_key_raw_ref);
    printf("ENSURE_KEYS Decrypt_DE=%d Decrypt_User=%u de_map=%llu ce_map=%llu ref_len=%zu\n",
           r_de, (unsigned)r_ce, (unsigned long long)sz_de, (unsigned long long)sz_ce, ref_len);
    /* Decrypt_DE may return 0 only because fscrypt_prepare_user_storage refuses to set a policy
     * on bootstrap-populated non-empty dirs; RC_STEP3 wipes all bootstrap files anyway. */
    if (ro_after) { unmount_nested_data(); remount_data(1); }
    return (sz_de >= 1 && sz_ce >= 1 && ref_len == 32 && r_ce == 1) ? 0 : -1;
}

/* libtar.h options */
#define TAR_GNU 1
#define TAR_STORE_SELINUX 128
#define TAR_USE_NUMERIC_ID 256
#define TAR_STORE_FSCRYPT_POL 512
#define TAR_STORE_POSIX_CAP 1024
#define TAR_STORE_ANDROID_USER_XATTR 2048
#define OPT_FLAGS (TAR_GNU | TAR_STORE_SELINUX | TAR_USE_NUMERIC_ID | TAR_STORE_FSCRYPT_POL | TAR_STORE_POSIX_CAP | TAR_STORE_ANDROID_USER_XATTR)

/* Verified by disassembly: TAR.th_buf at offset 32, th_buf.typeflag at 32+156 = 188 (0xbc) */
#define TAR_TYPEFLAG(t) (((const char *)(t))[188])

#define FS_IOC_GET_POL_EX 0xC0096616UL

static int get_policy24_fd(int fd, unsigned char pol24[24]) {
    memset(pol24, 0, 24);
    struct { uint64_t policy_size; unsigned char policy[24]; } arg;
    memset(&arg, 0, sizeof(arg));
    arg.policy_size = 24;
    if (ioctl(fd, FS_IOC_GET_POL_EX, &arg) == 0) {
        if (arg.policy[0] == 0) return 0;
        memcpy(pol24, arg.policy, 24);
        return 1;
    }
    int e = errno;
    if (e == ENODATA || e == EINVAL || e == ENOTTY || e == EOPNOTSUPP) return 0;
    return -e;
}

static void hex_enc(const unsigned char *in, int n, char *out) {
    static const char h[] = "0123456789abcdef";
    for (int i = 0; i < n; i++) { out[2*i] = h[in[i] >> 4]; out[2*i+1] = h[in[i] & 15]; }
    out[2*n] = 0;
}

static void print_pol(const char *p) {
    int fd = open(p, O_RDONLY | O_DIRECTORY | O_CLOEXEC);
    if (fd < 0) { printf("POLICY %s OPEN_ERR %s\n", p, strerror(errno)); return; }
    unsigned char pol[24];
    int r = get_policy24_fd(fd, pol);
    close(fd);
    if (r == 1) {
        char hex[49], kid[33]; hex_enc(pol, 24, hex); hex_enc(pol+8, 16, kid);
        printf("POLICY %s keyid=%s hex=%s\n", p, kid, hex);
    } else {
        printf("POLICY %s NO_POLICY_OR_ERR r=%d\n", p, r);
    }
}

/* ---- Exclusion / mountpoint rules ---- */
struct rule { char kind; char path[8192]; }; /* 'X' = skip entirely, 'M' = add entry only, no descend */
static struct rule *rules = NULL;
static int nrules = 0;

static int load_rules(const char *fn) {
    rules = NULL; nrules = 0;
    if (!fn) return 0;
    FILE *f = fopen(fn, "r");
    if (!f) { fprintf(stderr, "cannot open rules %s: %s\n", fn, strerror(errno)); return -1; }
    char line[8500];
    while (fgets(line, sizeof(line), f)) {
        char *s = line; while (*s == ' ' || *s == '\t') s++;
        if (*s != 'X' && *s != 'M') continue;
        if (s[1] != ' ') continue;
        char *p = s + 2;
        size_t L = strcspn(p, "\r\n \t");
        if (L == 0 || L >= sizeof(rules[0].path)) continue;
        struct rule r; memset(&r, 0, sizeof(r));
        r.kind = *s; memcpy(r.path, p, L); r.path[L] = 0;
        struct rule *nr = realloc(rules, sizeof(struct rule) * (nrules + 1));
        if (!nr) { fclose(f); return -1; }
        rules = nr; rules[nrules++] = r;
    }
    fclose(f);
    return 0;
}

static char match_rule(const char *path) {
    for (int i = 0; i < nrules; i++) {
        if (strcmp(path, rules[i].path) == 0) return rules[i].kind;
    }
    return 0;
}

/* ---- Directory listing helper (sorted for determinism) ---- */
struct name_list { char **v; size_t n, cap; };
static int name_cmp(const void *a, const void *b) { return strcmp(*(const char * const *)a, *(const char * const *)b); }

static int list_dir(const char *dir, struct name_list *out) {
    memset(out, 0, sizeof(*out));
    DIR *dp = opendir(dir);
    if (!dp) return -1;
    struct dirent *de;
    while ((de = readdir(dp)) != NULL) {
        if (strcmp(de->d_name, ".") == 0 || strcmp(de->d_name, "..") == 0) continue;
        if (out->n == out->cap) {
            out->cap = out->cap ? out->cap * 2 : 256;
            char **nv = realloc(out->v, out->cap * sizeof(char *));
            if (!nv) { closedir(dp); return -2; }
            out->v = nv;
        }
        out->v[out->n] = strdup(de->d_name);
        if (!out->v[out->n]) { closedir(dp); return -2; }
        out->n++;
    }
    closedir(dp);
    if (out->n > 1) qsort(out->v, out->n, sizeof(char *), name_cmp);
    return 0;
}

static void free_names(struct name_list *nl) {
    for (size_t i = 0; i < nl->n; i++) free(nl->v[i]);
    free(nl->v); memset(nl, 0, sizeof(*nl));
}

static double now_s(void) {
    struct timespec ts; clock_gettime(CLOCK_MONOTONIC, &ts);
    return ts.tv_sec + ts.tv_nsec / 1e9;
}

/* ---- BACKUP ---- */
static uint64_t b_entries = 0, b_files = 0, b_skipx = 0, b_mdirs = 0, b_socks = 0;
static uint64_t b_logical = 0;
static double b_t0 = 0;

static void progress_bkp(TAR *t) {
    if (b_entries > 0 && b_entries % 10000 == 0) {
        struct stat ts; fstat(tar_fd(t), &ts);
        double dt = now_s() - b_t0;
        printf("BKP_PROG entries=%llu files=%llu tar_GiB=%.2f src_logical_GiB=%.2f sec=%.0f\n",
               (unsigned long long)b_entries, (unsigned long long)b_files,
               ts.st_size/1073741824.0, b_logical/1073741824.0, dt);
    }
}

static int append_item(TAR *t, const char *realp, const char *savep) {
    char rk = match_rule(realp);
    if (rk == 'X') { b_skipx++; return 0; }
    struct stat st;
    if (lstat(realp, &st) != 0) {
        fprintf(stderr, "BACKUP_LSTAT_FAIL %s err=%s\n", realp, strerror(errno)); return -1;
    }
    if (S_ISSOCK(st.st_mode) || S_ISFIFO(st.st_mode) || S_ISCHR(st.st_mode) || S_ISBLK(st.st_mode)) {
        b_socks++;
        if (b_socks <= 100) printf("SKIP_SPECIAL %s mode=%o\n", realp, st.st_mode & S_IFMT);
        return 0;
    }
    if (rk == 'M') {
        if (tar_append_file(t, realp, savep) != 0) {
            fprintf(stderr, "BACKUP_APPEND_FAIL(M) %s\n", realp); return -1;
        }
        b_mdirs++; b_entries++;
        progress_bkp(t);
        return 0;
    }
    if (tar_append_file(t, realp, savep) != 0) {
        fprintf(stderr, "BACKUP_APPEND_FAIL %s err=%s\n", realp, strerror(errno)); return -1;
    }
    b_entries++;
    progress_bkp(t);
    if (S_ISDIR(st.st_mode)) {
        struct name_list nl;
        if (list_dir(realp, &nl) != 0) {
            fprintf(stderr, "BACKUP_OPENDIR_FAIL %s err=%s\n", realp, strerror(errno)); return -1;
        }
        for (size_t i = 0; i < nl.n; i++) {
            char rp[8192], sp[8192];
            snprintf(rp, sizeof(rp), "%s/%s", realp, nl.v[i]);
            snprintf(sp, sizeof(sp), "%s/%s", savep, nl.v[i]);
            int rc = append_item(t, rp, sp);
            if (rc != 0) { free_names(&nl); return rc; }
        }
        free_names(&nl);
    } else if (S_ISREG(st.st_mode)) {
        b_files++; b_logical += (uint64_t)st.st_size;
    }
    return 0;
}

static int cmd_backup(const char *tar_out, const char *src_root, const char *save_prefix, const char *rules_path) {
    if (load_rules(rules_path) != 0) return 2;
    if (ensure_keys_loaded("!", 1) != 0) { fprintf(stderr, "backup: ensure_keys_loaded failed\n"); return 3; }
    TAR *t = NULL;
    if (tar_open(&t, tar_out, NULL, O_WRONLY | O_CREAT | O_TRUNC | O_CLOEXEC, 0600, OPT_FLAGS) != 0) {
        fprintf(stderr, "tar_open for write failed: %s\n", strerror(errno)); return 2;
    }
    b_t0 = now_s();
    struct name_list nl;
    if (list_dir(src_root, &nl) != 0) { fprintf(stderr, "cannot list %s\n", src_root); tar_close(t); return 2; }
    int failed = 0;
    for (size_t i = 0; i < nl.n && !failed; i++) {
        char realp[8192], savep[8192];
        snprintf(realp, sizeof(realp), "%s/%s", src_root, nl.v[i]);
        snprintf(savep, sizeof(savep), "%s/%s", save_prefix, nl.v[i]);
        if (append_item(t, realp, savep) != 0) failed = 1;
    }
    free_names(&nl);
    if (!failed && tar_append_eof(t) != 0) failed = 1;
    off_t final_sz = 0;
    struct stat ts; if (fstat(tar_fd(t), &ts) == 0) final_sz = ts.st_size;
    tar_close(t);
    double dt = now_s() - b_t0;
    printf("BACKUP_%s entries=%llu files=%llu tar_bytes=%lld logical_bytes=%llu skipX=%llu M=%llu sock=%llu sec=%.1f\n",
           failed ? "FAIL" : "DONE", (unsigned long long)b_entries, (unsigned long long)b_files,
           (long long)final_sz, (unsigned long long)b_logical,
           (unsigned long long)b_skipx, (unsigned long long)b_mdirs, (unsigned long long)b_socks, dt);
    return failed ? 1 : 0;
}

/* ---- RESTORE ---- */
static int unsafe_name(const char *fn) {
    if (!fn || !fn[0]) return 1;
    if (strncmp(fn, "data/", 5) != 0 && strcmp(fn, "data") != 0) return 1;
    if (strstr(fn, "/../") || strncmp(fn, "../", 3) == 0) return 1;
    size_t L = strlen(fn);
    if (L >= 3 && strcmp(fn + L - 3, "/..") == 0) return 1;
    return 0;
}

static int do_restore_tar(const char *tar_in);
static int cmd_bootstrap(const char *tar_in);

static int rm_rf_rec(const char *path) {
    struct stat st;
    if (lstat(path, &st) != 0) return (errno == ENOENT) ? 0 : -1;
    if (!S_ISDIR(st.st_mode)) return unlink(path) == 0 ? 0 : -1;
    DIR *dp = opendir(path);
    if (!dp) return -1;
    struct dirent *de; int errs = 0;
    while ((de = readdir(dp)) != NULL) {
        if (strcmp(de->d_name, ".") == 0 || strcmp(de->d_name, "..") == 0) continue;
        char sub[8192]; snprintf(sub, sizeof(sub), "%s/%s", path, de->d_name);
        if (rm_rf_rec(sub) != 0) errs++;
    }
    closedir(dp);
    if (rmdir(path) != 0) errs++;
    return errs ? -1 : 0;
}

/* Restore onto a brand-new empty /data using ORIGINAL DE/CE keys loaded from bootstrap material.
 * Order in one process:
 *  1. Preconditions: /data must be completely empty (except . and ..).
 *  2. Bootstrap user_keys, spblob, keystore from tar onto plain empty /data.
 *  3. Decrypt_DE + Decrypt_User in-process -> loads original DE/CE master keys into kernel keyring
 *     and populates libtar.so s_de_policies / s_ce_policies / de_key_raw_ref.
 *  4. Delete all files/dirs under /data (keys remain in kernel keyring and libtar maps).
 *     Verify /data is empty again (and root has NO_POLICY) so every dir is created fresh by tar.
 *  5. Extract full tar -> every directory gets its policy at mkdir, every file is created encrypted.
 */
static int cmd_restore_clean(const char *tar_in) {
    unmount_nested_data();
    remount_data(0);
    struct name_list pre;
    if (list_dir("/data", &pre) != 0) { printf("RC_FAIL cannot list /data\n"); return 4; }
    size_t pn = pre.n; free_names(&pre);
    if (pn != 0) { printf("RC_FAIL /data not empty before start (%zu entries)\n", pn); return 4; }
    remount_data(0);
    printf("RC_STEP1 running bootstrap from tar...\n");
    if (cmd_bootstrap(tar_in) != 0) { printf("RC_FAIL bootstrap failed\n"); return 5; }
    printf("RC_STEP2 unlocking original DE/CE keys in-process...\n");
    if (ensure_keys_loaded("!", 0) != 0) { printf("RC_FAIL ensure_keys_loaded failed\n"); return 6; }
    unmount_nested_data();
    remount_data(0);
    printf("RC_STEP3 removing temporary bootstrap dirs from /data...\n");
    struct name_list dl;
    if (list_dir("/data", &dl) != 0) { printf("RC_FAIL list after bootstrap\n"); return 7; }
    int rm_err = 0;
    for (size_t i = 0; i < dl.n; i++) {
        char p[8192]; snprintf(p, sizeof(p), "/data/%s", dl.v[i]);
        if (rm_rf_rec(p) != 0) { rm_err++; printf("RC_RM_ERR %s\n", p); }
    }
    free_names(&dl);
    sync();
    struct name_list post;
    if (list_dir("/data", &post) != 0) { printf("RC_FAIL post-clean list\n"); return 7; }
    size_t qn = post.n; free_names(&post);
    if (rm_err != 0 || qn != 0) { printf("RC_FAIL cleanup incomplete rm_err=%d remaining=%zu\n", rm_err, qn); return 8; }
    printf("RC_STEP4 /data clean and empty, keys in kernel+libtar. Starting full restore...\n");
    int r = do_restore_tar(tar_in);
    sync();
    printf("RC_FINAL_RESULT rc=%d\n", r);
    return r;
}

static int cmd_restore(const char *tar_in) {
    if (ensure_keys_loaded("!", 0) != 0) { fprintf(stderr, "restore: ensure_keys_loaded failed\n"); return 3; }
    return do_restore_tar(tar_in);
}

static int do_restore_tar(const char *tar_in) {
    TAR *t = NULL;
    if (tar_open(&t, tar_in, NULL, O_RDONLY | O_CLOEXEC, 0600, OPT_FLAGS) != 0) {
        fprintf(stderr, "tar_open for read failed: %s\n", strerror(errno)); return 2;
    }
    int devnull = open("/dev/null", O_WRONLY | O_CLOEXEC);
    if (devnull < 0) devnull = 1;
    double t0 = now_s();
    uint64_t done = 0, dir_warn = 0, meta_errs = 0, reg_errs = 0, skipped = 0;
    int hr = th_read(t);
    int aborted = 0;
    while (hr == 0) {
        const char *fn = th_get_pathname(t);
        char typeflag = TAR_TYPEFLAG(t);
        if (unsafe_name(fn)) {
            skipped++;
            if (typeflag == '0' || typeflag == 0) tar_skip_regfile(t);
            hr = th_read(t); continue;
        }
        char dst[8192];
        snprintf(dst, sizeof(dst), "/%s", fn);
        errno = 0;
        int r = tar_extract_file(t, dst, "", &devnull);
        if (r != 0) {
            if (typeflag == '5') {
                struct stat st;
                if (lstat(dst, &st) == 0 && S_ISDIR(st.st_mode)) {
                    dir_warn++;
                    if (dir_warn <= 60) printf("DIR_WARN %s r=%d err=%s\n", dst, r, strerror(errno));
                } else {
                    printf("DIR_FATAL %s r=%d err=%s (dir missing after extract)\n", dst, r, strerror(errno));
                    aborted = 1; break;
                }
            } else if (typeflag == '0' || typeflag == 0) {
                reg_errs++;
                printf("REG_FAIL %s r=%d err=%s\n", dst, r, strerror(errno));
                aborted = 1; break;
            } else {
                meta_errs++;
                if (meta_errs <= 60) printf("META_ERR %s tf=%c r=%d err=%s\n", dst, typeflag, r, strerror(errno));
            }
        }
        done++;
        if (done % 10000 == 0) {
            off_t pos = lseek(tar_fd(t), 0, SEEK_CUR);
            printf("RST_PROG entries=%llu read_GiB=%.2f dir_warn=%llu meta_errs=%llu sec=%.0f\n",
                   (unsigned long long)done, pos/1073741824.0,
                   (unsigned long long)dir_warn, (unsigned long long)meta_errs, now_s()-t0);
        }
        hr = th_read(t);
    }
    if (devnull != 1) close(devnull);
    tar_close(t);
    double dt = now_s() - t0;
    int ok = !aborted && (hr == 1) && (reg_errs == 0);
    printf("RESTORE_%s entries=%llu skipped_unsafe=%llu dir_warn=%llu meta_errs=%llu reg_errs=%llu th_end=%d sec=%.1f\n",
           ok ? "DONE" : "FAIL", (unsigned long long)done, (unsigned long long)skipped,
           (unsigned long long)dir_warn, (unsigned long long)meta_errs, (unsigned long long)reg_errs, hr, dt);
    return ok ? 0 : 1;
}

/* ---- READALL verification ---- */
static uint64_t ra_files = 0, ra_bytes = 0, ra_errs = 0, ra_dirs = 0;
static double ra_t0 = 0;

static void walk_readall(const char *dir, int depth) {
    struct name_list nl;
    if (list_dir(dir, &nl) != 0) {
        ra_errs++; printf("RA_DIR_ERR %s err=%s\n", dir, strerror(errno));
        return;
    }
    for (size_t i = 0; i < nl.n; i++) {
        char p[8192];
        snprintf(p, sizeof(p), "%s/%s", dir, nl.v[i]);
        char rk = match_rule(p);
        if (rk == 'X' || rk == 'M') continue; /* for M mountpoint: skip contents (mounted elsewhere or bind dup) */
        struct stat st;
        if (lstat(p, &st) != 0) { ra_errs++; continue; }
        if (S_ISDIR(st.st_mode)) { ra_dirs++; walk_readall(p, depth + 1); }
        else if (S_ISREG(st.st_mode)) {
            int fd = open(p, O_RDONLY | O_NOFOLLOW | O_CLOEXEC);
            if (fd < 0) {
                ra_errs++;
                if (ra_errs <= 100) printf("RA_OPEN_ERR %s errno=%d %s\n", p, errno, strerror(errno));
                continue;
            }
            static unsigned char buf[4 * 1024 * 1024];
            int bad = 0;
            while (1) {
                ssize_t n = read(fd, buf, sizeof(buf));
                if (n == 0) break;
                if (n < 0) {
                    if (errno == EINTR) continue;
                    bad = 1; break;
                }
                ra_bytes += (uint64_t)n;
            }
            close(fd);
            if (bad) {
                ra_errs++;
                if (ra_errs <= 100) printf("RA_READ_ERR %s errno=%d %s\n", p, errno, strerror(errno));
            }
            ra_files++;
            if (ra_files % 10000 == 0) {
                printf("RA_PROG files=%llu read_GiB=%.2f errors=%llu sec=%.0f\n",
                       (unsigned long long)ra_files, ra_bytes/1073741824.0,
                       (unsigned long long)ra_errs, now_s()-ra_t0);
            }
        }
    }
    free_names(&nl);
}

static int cmd_readall(const char *root, const char *rules_path) {
    if (load_rules(rules_path) != 0) return 2;
    ra_t0 = now_s();
    walk_readall(root, 0);
    printf("READALL_%s files=%llu read_bytes=%llu read_GiB=%.2f errors=%llu sec=%.1f\n",
           ra_errs ? "FAIL" : "DONE", (unsigned long long)ra_files,
           (unsigned long long)ra_bytes, ra_bytes/1073741824.0, (unsigned long long)ra_errs, now_s()-ra_t0);
    return ra_errs ? 1 : 0;
}

/* ---- Key init + selftest ---- */
static int selftest_one(const char *parent) {
    char tdir[4096], tfile[4200];
    snprintf(tdir, sizeof(tdir), "%s/.fbetar_kt_%d", parent, (int)getpid());
    snprintf(tfile, sizeof(tfile), "%s/payload.bin", tdir);
    mkdir(tdir, 0700);
    unsigned char polp[24], polt[24];
    int fd0 = open(parent, O_RDONLY | O_DIRECTORY); if (fd0 >= 0) { get_policy24_fd(fd0, polp); close(fd0); }
    int fdd = open(tdir, O_RDONLY | O_DIRECTORY); if (fdd < 0) { printf("SELFTEST_DIR_FAIL %s %s\n", tdir, strerror(errno)); return 1; }
    int pr = get_policy24_fd(fdd, polt); close(fdd);
    if (pr == 1 && (memcmp(polp, polt, 24) != 0)) { printf("SELFTEST_INHERIT_MISMATCH %s\n", tdir); }
    size_t N = 1024 * 1024;
    unsigned char *wb = malloc(N), *rb = malloc(N);
    for (size_t i = 0; i < N; i++) wb[i] = (unsigned char)((i * 131) ^ (i >> 7));
    int fd = open(tfile, O_WRONLY | O_CREAT | O_TRUNC | O_CLOEXEC, 0600);
    if (fd < 0) { printf("SELFTEST_CREATE_FAIL %s errno=%d %s\n", tfile, errno, strerror(errno)); rmdir(tdir); return 1; }
    size_t w = 0; while (w < N) { ssize_t k = write(fd, wb + w, N - w); if (k <= 0) { break; } w += (size_t)k; }
    fsync(fd); close(fd);
    int fr = open(tfile, O_RDONLY | O_CLOEXEC);
    size_t r = 0; if (fr >= 0) { while (r < N) { ssize_t k = read(fr, rb + r, N - r); if (k <= 0) break; r += (size_t)k; } close(fr); }
    unlink(tfile); rmdir(tdir);
    int ok = (w == N && r == N && memcmp(wb, rb, N) == 0);
    printf("SELFTEST %s %s pol_pr=%d (written=%zu read=%zu)\n", parent, ok ? "OK" : "FAIL", pr, w, r);
    free(wb); free(rb);
    return ok ? 0 : 1;
}

static int cmd_init_keys(void) {
    int r = Decrypt_DE();
    printf("Decrypt_DE returned %d\n", r);
    print_pol("/data/data");
    print_pol("/data/misc");
    print_pol("/data/system_de/0");
    print_pol("/data/system_de");
    print_pol("/data/misc/vold");
    int bad = 0;
    bad += selftest_one("/data/misc");
    bad += selftest_one("/data/data");
    return (r && bad == 0) ? 0 : 1;
}

/* ---- scan-policies ---- */
struct key_ent { char kid[33]; uint64_t dirs; char ex1[4096]; char ex2[4096]; };
static struct key_ent ktab[256];
static int nkeys = 0;
static uint64_t no_pol_dirs = 0, pol_err_dirs = 0;

static void walk_scan(const char *dir) {
    DIR *dp = opendir(dir);
    if (!dp) { pol_err_dirs++; return; }
    int dfd = dirfd(dp);
    unsigned char pol[24];
    int r = get_policy24_fd(dfd, pol);
    if (r == 0) no_pol_dirs++;
    else if (r < 0) pol_err_dirs++;
    else {
        char kid[33]; hex_enc(pol+8, 16, kid);
        int idx = -1;
        for (int i = 0; i < nkeys; i++) if (strcmp(ktab[i].kid, kid) == 0) { idx = i; break; }
        if (idx < 0 && nkeys < 256) { idx = nkeys++; memset(&ktab[idx], 0, sizeof(ktab[idx])); snprintf(ktab[idx].kid, 33, "%s", kid); }
        if (idx >= 0) {
            if (ktab[idx].dirs == 0) snprintf(ktab[idx].ex1, sizeof(ktab[idx].ex1), "%s", dir);
            else if (ktab[idx].dirs == 1) snprintf(ktab[idx].ex2, sizeof(ktab[idx].ex2), "%s", dir);
            ktab[idx].dirs++;
        }
    }
    struct name_list nl;
    closedir(dp);
    if (list_dir(dir, &nl) != 0) return;
    for (size_t i = 0; i < nl.n; i++) {
        char p[8192]; snprintf(p, sizeof(p), "%s/%s", dir, nl.v[i]);
        if (match_rule(p)) continue;
        struct stat st;
        if (lstat(p, &st) == 0 && S_ISDIR(st.st_mode)) walk_scan(p);
    }
    free_names(&nl);
}

static int proc_keys_has(const char *kid) {
    FILE *f = fopen("/proc/keys", "r");
    if (!f) return -1;
    char line[512]; int found = 0;
    while (fgets(line, sizeof(line), f)) if (strstr(line, ".fscrypt") && strstr(line, kid)) { found = 1; break; }
    fclose(f);
    return found;
}

static int cmd_scan_policies(const char *root, const char *rules_path) {
    if (load_rules(rules_path) != 0) return 2;
    walk_scan(root);
    printf("SCAN_SUMMARY distinct_keyids=%d no_policy_dirs=%llu err_dirs=%llu\n", nkeys, (unsigned long long)no_pol_dirs, (unsigned long long)pol_err_dirs);
    for (int i = 0; i < nkeys; i++) {
        printf("KEYID %s dirs=%llu in_proc_keys=%d ex1=%s ex2=%s\n",
               ktab[i].kid, (unsigned long long)ktab[i].dirs, proc_keys_has(ktab[i].kid), ktab[i].ex1, ktab[i].ex2);
    }
    return 0;
}


/* ---- verifytar: extract each entry into scratch_dir and byte-compare with original /data file ---- */
static uint64_t vt_cmp_bytes = 0;

static int cmp_file_pair(const char *a, const char *b) {
    int fa = open(a, O_RDONLY | O_CLOEXEC);
    if (fa < 0) { printf("VT_OPEN_A_FAIL %s %s\n", a, strerror(errno)); return -1; }
    int fb = open(b, O_RDONLY | O_CLOEXEC);
    if (fb < 0) { printf("VT_OPEN_B_FAIL %s %s\n", b, strerror(errno)); close(fa); return -1; }
    size_t BS = 4 * 1024 * 1024;
    unsigned char *ba = malloc(BS), *bb = malloc(BS);
    int res = 0;
    while (1) {
        ssize_t na = 0;
        while ((size_t)na < BS) {
            ssize_t k = read(fa, ba + na, BS - (size_t)na);
            if (k < 0 && errno == EINTR) continue;
            if (k < 0) { res = -1; break; }
            if (k == 0) break;
            na += k;
        }
        if (res != 0) break;
        ssize_t gotb = 0;
        while ((size_t)gotb < (size_t)na) {
            ssize_t k = read(fb, bb + gotb, (size_t)na - (size_t)gotb);
            if (k < 0 && errno == EINTR) continue;
            if (k <= 0) break;
            gotb += k;
        }
        if (gotb != na || memcmp(ba, bb, (size_t)na) != 0) { res = -1; break; }
        if (na == 0) break;
        vt_cmp_bytes += (uint64_t)na;
    }
    close(fa); close(fb);
    free(ba); free(bb);
    return res;
}

static int cmd_verifytar(const char *tar_in, const char *scratch_dir) {
    TAR *t = NULL;
    if (tar_open(&t, tar_in, NULL, O_RDONLY | O_CLOEXEC, 0600, OPT_FLAGS) != 0) {
        fprintf(stderr, "verifytar open failed\n"); return 2;
    }
    int devnull = open("/dev/null", O_WRONLY | O_CLOEXEC);
    if (devnull < 0) devnull = 1;
    double t0 = now_s();
    uint64_t n = 0, files = 0, mismatches = 0, extract_errs = 0, skipped = 0;
    int hr = th_read(t);
    int aborted = 0;
    while (hr == 0) {
        const char *fn = th_get_pathname(t);
        char typeflag = TAR_TYPEFLAG(t);
        if (unsafe_name(fn)) {
            skipped++;
            if (typeflag == '0' || typeflag == 0) tar_skip_regfile(t);
            hr = th_read(t); continue;
        }
        char spath[8192], origp[8192];
        snprintf(spath, sizeof(spath), "%s/%s", scratch_dir, fn);
        snprintf(origp, sizeof(origp), "/%s", fn);
        int r = tar_extract_file(t, spath, (char *)scratch_dir, &devnull);
        if (r != 0 && typeflag != '5' && typeflag != '1') {
            extract_errs++;
            if (extract_errs <= 50) printf("VT_EXTRACT_ERR %s tf=%c r=%d err=%s\n", fn, typeflag, r, strerror(errno));
        }
        if (typeflag == '0' || typeflag == 0) {
            files++;
            if (cmp_file_pair(spath, origp) != 0) {
                mismatches++;
                if (mismatches <= 50) printf("VT_MISMATCH %s\n", origp);
            }
            unlink(spath);
        }
        n++;
        if (n % 10000 == 0) {
            printf("VT_PROG entries=%llu files=%llu cmp_GiB=%.2f mismatches=%llu ext_errs=%llu sec=%.0f\n",
                   (unsigned long long)n, (unsigned long long)files, vt_cmp_bytes/1073741824.0,
                   (unsigned long long)mismatches, (unsigned long long)extract_errs, now_s()-t0);
        }
        hr = th_read(t);
    }
    if (devnull != 1) close(devnull);
    tar_close(t);
    int ok = !aborted && hr == 1 && mismatches == 0 && extract_errs == 0;
    printf("VERIFYTAR_%s entries=%llu files=%llu cmp_bytes=%llu mismatches=%llu ext_errs=%llu skip=%llu th_end=%d sec=%.1f\n",
           ok ? "DONE" : "FAIL", (unsigned long long)n, (unsigned long long)files,
           (unsigned long long)vt_cmp_bytes, (unsigned long long)mismatches,
           (unsigned long long)extract_errs, (unsigned long long)skipped, hr, now_s()-t0);
    return ok ? 0 : 1;
}

/* ---- bootstrap: extract only user_keys, keystore dir, and spblob dirs without requiring key maps ---- */
static void ensure_parent_dirs(const char *dst) {
    char tmp[8192];
    snprintf(tmp, sizeof(tmp), "%s", dst);
    for (char *p = tmp + 1; *p; p++) {
        if (*p == '/') { *p = 0; mkdir(tmp, 0700); *p = '/'; }
    }
}

static int bootstrap_match(const char *fn) {
    if (!fn) return 0;
    size_t L = strlen(fn);
    size_t n = (L > 0 && fn[L-1] == '/') ? L - 1 : L; /* trim trailing slash for dir entries */
    if (n == 9  && strncmp(fn, "data/misc", 9) == 0) return 1;
    if (n == 14 && strncmp(fn, "data/system_de", 14) == 0) return 1;
    if (n == 16 && strncmp(fn, "data/system_de/0", 16) == 0) return 1;
    if (n == 14 && strncmp(fn, "data/misc/vold", 14) == 0) return 1;
    if (strncmp(fn, "data/misc/vold/", 15) == 0) return 1;
    if (n == 18 && strncmp(fn, "data/misc/keystore", 18) == 0) return 1;
    if (strncmp(fn, "data/misc/keystore/", 18) == 0) return 1;
    if (strncmp(fn, "data/system_de/", 15) == 0 && strstr(fn, "/spblob") != NULL) return 1;
    /* Device DE key + unencrypted key refs (de_key_raw_ref / 2DK policy mapping) */
    if (n == 16 && strncmp(fn, "data/unencrypted", 16) == 0) return 1;
    if (strncmp(fn, "data/unencrypted/", 17) == 0) return 1;
    /* KeystoreInfo reads /data/system/locksettings.db for synthetic password handle */
    if (n == 11 && strncmp(fn, "data/system", 11) == 0) return 1;
    if (strncmp(fn, "data/system/locksettings", 24) == 0) return 1;
    return 0;
}

static int cmd_bootstrap(const char *tar_in) {
    TAR *t = NULL;
    if (tar_open(&t, tar_in, NULL, O_RDONLY | O_CLOEXEC, 0600, OPT_FLAGS) != 0) {
        fprintf(stderr, "bootstrap tar_open failed\n"); return 2;
    }
    uint64_t n = 0, extracted = 0, errs = 0;
    int tfd = tar_fd(t);
    int hr = th_read(t);
    while (hr == 0) {
        const char *fn = th_get_pathname(t);
        char typeflag = TAR_TYPEFLAG(t);
        const char *th = (const char *)t + 32;
        if (typeflag == '0' || typeflag == 0) {
            const unsigned char *sb = (const unsigned char *)th + 124;
            uint64_t fsize = 0;
            if (sb[0] & 0x80) { for (int k=1;k<12;k++) fsize=(fsize<<8)|sb[k]; }
            else { for (int k=0;k<12;k++) { if (sb[k]>='0'&&sb[k]<='7') fsize=(fsize<<3)+(sb[k]-'0'); } }
            uint64_t padded = (fsize + 511ULL) & ~511ULL;
            int match = (!unsafe_name(fn) && bootstrap_match(fn));
            int fdout = -1;
            if (match) {
                char dst[8192]; snprintf(dst, sizeof(dst), "/%s", fn);
                ensure_parent_dirs(dst);
                fdout = open(dst, O_WRONLY | O_CREAT | O_TRUNC | O_NOFOLLOW | O_CLOEXEC, 0600);
                if (fdout < 0) { errs++; printf("BOOTSTRAP_OPEN_ERR %s errno=%d\n", dst, errno); }
            }
            /* Always consume exactly padded bytes from tar stream, regardless of open/write errors. */
            uint64_t rem_stream = padded, file_left = fsize;
            int io_err = 0;
            unsigned char buf[131072];
            while (rem_stream > 0) {
                size_t want = rem_stream > sizeof(buf) ? sizeof(buf) : (size_t)rem_stream;
                ssize_t got = read(tfd, buf, want);
                if (got < 0 && errno == EINTR) continue;
                if (got <= 0) { io_err = 1; break; }
                rem_stream -= (uint64_t)got;
                if (fdout >= 0 && file_left > 0) {
                    size_t wn = file_left < (uint64_t)got ? (size_t)file_left : (size_t)got;
                    size_t off = 0;
                    while (off < wn) { ssize_t w = write(fdout, buf + off, wn - off); if (w < 0 && errno==EINTR) continue; if (w <= 0) { io_err = 1; break; } off += (size_t)w; }
                    file_left -= wn;
                }
            }
            if (fdout >= 0) close(fdout);
            if (match) {
                if (io_err || rem_stream != 0) { errs++; printf("BOOTSTRAP_IO_ERR %s rem=%llu\n", fn, (unsigned long long)rem_stream); }
                extracted++;
            } else if (io_err) { errs++; printf("BOOTSTRAP_SKIP_IO_ERR %s\n", fn); }
        } else if (typeflag == '5') {
            if (!unsafe_name(fn) && bootstrap_match(fn)) {
                char dst[8192]; snprintf(dst, sizeof(dst), "/%s", fn);
                /* strip trailing slash if any for clean mkdir path */
                size_t L = strlen(dst); while (L > 1 && dst[L-1] == '/') dst[--L] = 0;
                ensure_parent_dirs(dst);
                if (mkdir(dst, 0700) != 0 && errno != EEXIST) { errs++; printf("BOOTSTRAP_MKDIR_ERR %s errno=%d\n", dst, errno); }
                extracted++;
            }
        } else if (typeflag != '1') {
            /* PAX/LongLink/etc: th_read normally handles; for safety skip any declared body */
            const unsigned char *sb = (const unsigned char *)th + 124;
            uint64_t fsize = 0;
            for (int k=0;k<12;k++) if (sb[k]>='0'&&sb[k]<='7') fsize=(fsize<<3)+(sb[k]-'0');
            uint64_t padded = (fsize + 511ULL) & ~511ULL;
            if (padded > 0) lseek(tfd, (off_t)padded, SEEK_CUR);
        }
        n++;
        hr = th_read(t);
    }
    tar_close(t);
    int ok = (errs == 0 && extracted >= 20 && (hr == 1));
    printf("BOOTSTRAP_%s scanned=%llu extracted=%llu errs=%llu th_end=%d\n", ok ? "DONE" : "FAIL",
           (unsigned long long)n, (unsigned long long)extracted, (unsigned long long)errs, hr);
    return ok ? 0 : 1;
}

/* ---- fix-policies: force-apply symbolic policy refs from tar onto all restored dirs (handles pre-existing dirs) ---- */
static int set_policy_24(const char *dir, const unsigned char pol24[24]) {
    int fd = open(dir, O_RDONLY | O_DIRECTORY | O_CLOEXEC);
    if (fd < 0) return -1;
    int r = ioctl(fd, 0x800c6613UL, pol24);
    int e = errno;
    close(fd);
    return r == 0 ? 0 : -e;
}

static int cmd_fix_policies(const char *tar_in, const char *rules_path) {
    if (load_rules(rules_path) != 0) return 2;
    if (ensure_keys_loaded("!", 1) != 0) { fprintf(stderr, "fix-policies: ensure_keys_loaded failed\n"); return 3; }
    TAR *t = NULL;
    if (tar_open(&t, tar_in, NULL, O_RDONLY | O_CLOEXEC, 0600, OPT_FLAGS) != 0) {
        fprintf(stderr, "fix-policies tar_open failed\n"); return 2;
    }
    uint64_t n = 0, dirs = 0, with_pol = 0, fixed = 0, set_err = 0, map_err = 0, skip_xm = 0;
    int hr = th_read(t);
    while (hr == 0) {
        const char *fn = th_get_pathname(t);
        char typeflag = TAR_TYPEFLAG(t);
        if (typeflag == '5' && !unsafe_name(fn)) {
            char dst[8192];
            snprintf(dst, sizeof(dst), "/%s", fn);
            char rk = match_rule(dst);
            dirs++;
            if (rk == 'X' || rk == 'M') { skip_xm++; }
            else {
                void *p24 = *(void **)((char *)t + 0x238); /* verified TAR offset of policy struct ptr */
                if (p24 != NULL) {
                    unsigned char mapped[16];
                    memset(mapped, 0, 16);
                    with_pol++;
                    uint8_t ok = lookup_ref_tar((const char *)p24 + 8, mapped);
                    if (!ok) {
                        map_err++;
                        if (map_err <= 40) printf("FP_MAP_ERR %s\n", dst);
                    } else {
                        unsigned char local[24];
                        memcpy(local, p24, 24);
                        memcpy(local + 8, mapped, 16);
                        int r = set_policy_24(dst, local);
                        if (r != 0) {
                            set_err++;
                            if (set_err <= 40) printf("FP_SET_ERR %s err=%d\n", dst, -r);
                        } else {
                            fixed++;
                        }
                    }
                }
            }
        } else if (typeflag == '0' || typeflag == 0) {
            tar_skip_regfile(t);
        }
        n++;
        if (n % 20000 == 0) {
            printf("FP_PROG entries=%llu dirs=%llu with_pol=%llu fixed=%llu map_err=%llu set_err=%llu\n",
                   (unsigned long long)n, (unsigned long long)dirs, (unsigned long long)with_pol,
                   (unsigned long long)fixed, (unsigned long long)map_err, (unsigned long long)set_err);
        }
        hr = th_read(t);
    }
    tar_close(t);
    int ok = (hr == 1 && map_err == 0 && set_err == 0);
    printf("FIXPOL_%s entries=%llu dirs=%llu with_pol=%llu fixed=%llu skipXM=%llu map_err=%llu set_err=%llu\n",
           ok ? "DONE" : "FAIL", (unsigned long long)n, (unsigned long long)dirs,
           (unsigned long long)with_pol, (unsigned long long)fixed, (unsigned long long)skip_xm,
           (unsigned long long)map_err, (unsigned long long)set_err);
    return ok ? 0 : 1;
}

int main(int argc, char **argv) {
    setvbuf(stdout, NULL, _IONBF, 0);
    setvbuf(stderr, NULL, _IONBF, 0);
    if (argc < 2) {
        fprintf(stderr, "usage: policy <p> | init-keys | backup <tar> <src> <save_prefix> <rules> | restore <tar> | readall <root> <rules> | scan-policies <root> <rules>\n");
        return 2;
    }
    if (strcmp(argv[1], "policy") == 0 && argc >= 3) { print_pol(argv[2]); return 0; }
    if (strcmp(argv[1], "verifytar") == 0 && argc >= 4) return cmd_verifytar(argv[2], argv[3]);
    if (strcmp(argv[1], "init-keys") == 0) return cmd_init_keys();
    if (strcmp(argv[1], "backup") == 0 && argc >= 6) return cmd_backup(argv[2], argv[3], argv[4], argv[5]);
    if (strcmp(argv[1], "restore") == 0 && argc >= 3) return cmd_restore(argv[2]);
    if (strcmp(argv[1], "restore-clean") == 0 && argc >= 3) return cmd_restore_clean(argv[2]);
    if (strcmp(argv[1], "keys-test") == 0) return ensure_keys_loaded("!", 1) == 0 ? 0 : 1;
    if (strcmp(argv[1], "bootstrap") == 0 && argc >= 3) return cmd_bootstrap(argv[2]);
    if (strcmp(argv[1], "fix-policies") == 0 && argc >= 4) return cmd_fix_policies(argv[2], argv[3]);
    if (strcmp(argv[1], "readall") == 0 && argc >= 4) return cmd_readall(argv[2], argv[3]);
    if (strcmp(argv[1], "scan-policies") == 0 && argc >= 4) return cmd_scan_policies(argv[2], argv[3]);
    fprintf(stderr, "bad args\n");
    return 2;
}
