#include <cstdio>
#include <cstring>
#include <string>
#include <vector>

namespace android {
namespace vold {
extern bool fscrypt_mount_metadata_encrypted(
    const std::string& block_device,
    const std::string& mount_point,
    bool encrypt,
    bool format,
    const std::string& fs_type,
    bool zoned,
    const std::vector<std::string>& fs_options,
    const std::vector<bool>& fs_options_flags,
    long length,
    const std::string& additional_fstab);
}  // namespace vold
}  // namespace android

int main(int argc, char** argv) {
    const char* blk = (argc > 1) ? argv[1] : "/dev/block/sda14";
    const char* mnt = (argc > 2) ? argv[2] : "/data";
    const char* fstab = (argc > 3) ? argv[3] : "/system/etc/recovery.fstab";
    printf("META_MOUNT calling blk=%s mnt=%s fstab=%s\n", blk, mnt, fstab);
    fflush(stdout);
    std::vector<std::string> empty_sv;
    std::vector<bool> empty_bv;
    bool ok = android::vold::fscrypt_mount_metadata_encrypted(
        std::string(blk), std::string(mnt), false, false, std::string("f2fs"),
        false, empty_sv, empty_bv, 0L, std::string(fstab));
    printf("META_MOUNT_RESULT ok=%d\n", ok ? 1 : 0);
    fflush(stdout);
    return ok ? 0 : 1;
}
