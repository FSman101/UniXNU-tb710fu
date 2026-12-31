#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

/* libc++ (std::__1) 64-bit std::string layout: byte0 LSB=1 -> long {size_t cap|1, size_t size, char* ptr} */
typedef struct {
    uint64_t cap_flag;
    uint64_t size;
    char* ptr;
} sstring;

typedef struct {
    void* begin;
    void* end;
    void* end_cap;
} svector;

static sstring make_str(const char* s) {
    sstring r;
    r.cap_flag = 65ULL; /* odd -> long string, capacity 64 */
    r.size = strlen(s);
    r.ptr = (char*)s;
    return r;
}

extern uint8_t fscrypt_mount_meta(
    const sstring* block_device, const sstring* mount_point,
    uint8_t encrypt, uint8_t format, const sstring* fs_type, uint8_t zoned,
    const svector* fs_options, const svector* fs_options_flags,
    int64_t length, const sstring* additional_fstab)
    __asm__("_ZN7android4vold32fscrypt_mount_metadata_encryptedERKNSt3__112basic_stringIcNS1_11char_traitsIcEENS1_9allocatorIcEEEES9_bbS9_bRKNS1_6vectorIS7_NS5_IS7_EEEERKNSA_IbNS5_IbEEEElS7_");

int main(int argc, char** argv) {
    const char* blk = (argc > 1) ? argv[1] : "/dev/block/sda14";
    const char* mnt = (argc > 2) ? argv[2] : "/data";
    const char* fstab = (argc > 3) ? argv[3] : "/system/etc/recovery.fstab";
    printf("META_MOUNT calling blk=%s mnt=%s fstab=%s\n", blk, mnt, fstab);
    fflush(stdout);
    sstring s_blk = make_str(blk);
    sstring s_mnt = make_str(mnt);
    sstring s_fst = make_str(fstab);
    sstring s_fs  = make_str("f2fs");
    svector v_str = {NULL, NULL, NULL};
    svector v_bool = {NULL, NULL, NULL};
    uint8_t ok = fscrypt_mount_meta(&s_blk, &s_mnt, 0, 0, &s_fs, 0, &v_str, &v_bool, 0, &s_fst);
    printf("META_MOUNT_RESULT ok=%d\n", ok ? 1 : 0);
    fflush(stdout);
    return ok ? 0 : 1;
}
