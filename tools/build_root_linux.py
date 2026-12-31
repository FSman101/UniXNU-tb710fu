#!/usr/bin/env python3
"""Build the TB710FU SHNGROOT userdata-root.img on an Ubuntu runner.

Identical output layout to scripts/unixnu/userdata.py build(), except:
- uses ipsw (pure-Go AEA decrypt on Linux) instead of macOS /usr/bin/aea;
- processes one window at a time and deletes downloaded AEA + decrypted dmg
  immediately after writing it, keeping peak disk usage under ~35 GB.
"""
import hashlib
import json
import os
import struct
import subprocess
import sys
from pathlib import Path

DEV = Path(os.environ["GITHUB_WORKSPACE"]).resolve()
SRC = DEV / ".work/UniXNU"
PROFILE = "macos-27.3-26C5035r"
MIB = 1 << 20

sys.path.insert(0, str(SRC / "scripts"))
# unixnu modules imported inside main() AFTER patch_decrypt_aea() writes ipsw.py


def sha256_file(path):
    h = hashlib.sha256()
    with open(path, "rb") as f:
        for chunk in iter(lambda: f.read(16 << 20), b""):
            h.update(chunk)
    return h.hexdigest()


def patch_decrypt_aea():
    """Patch framework ipsw.py decrypt_aea to use `ipsw fw aea` on Linux."""
    p = SRC / "scripts/unixnu/ipsw.py"
    s = p.read_text()
    start = s.index("def decrypt_aea(path):")
    end = s.index("def _der(")
    new_fn = '''def decrypt_aea(path):
    out = path.with_suffix('')
    record = out.with_suffix(out.suffix + '.json')
    if out.is_file() and record.is_file():
        data = json.loads(record.read_text())
        if data.get('aea_sha256') == json.loads(path.with_suffix(path.suffix + '.json').read_text()).get('sha256') \\
                and data.get('size') == out.stat().st_size:
            return out
    ipsw = tool('ipsw', 'blacktop/ipsw CLI')
    log(f'ipsw: fetching the AEA key of {path.name} via ipsw fw aea --key')
    result = subprocess.run([ipsw, 'fw', 'aea', '--key', str(path)], capture_output=True, text=True)
    keys = [line.strip() for line in result.stdout.splitlines() if line.strip().startswith('base64:')]
    if result.returncode or len(keys) != 1:
        raise Error(f'could not fetch the AEA key of {path.name}: {result.stderr.strip()[-300:]}')
    log(f'ipsw: decrypting {path.name} with pure-Go ipsw AEA')
    result = subprocess.run([ipsw, 'fw', 'aea', str(path), '-b', keys[0], '-o', str(path.parent)],
                            capture_output=True, text=True)
    if result.returncode or not out.is_file():
        raise Error(f'ipsw aea decrypt of {path.name} failed: {result.stderr.strip()[-500:]} {result.stdout[-200:]}')
    source = json.loads(path.with_suffix(path.suffix + '.json').read_text())
    record.write_text(json.dumps({'member': source.get('member'), 'aea_sha256': source.get('sha256'),
                                  'size': out.stat().st_size, 'sha256': sha256_file(out)}, indent=2) + '\\n')
    return out


'''
    p.write_text(s[:start] + new_fn + s[end:])
    print("patched ipsw.py decrypt_aea for Linux ipsw CLI", flush=True)


def cleanup_window_cache(source, dmg):
    """Delete extracted AEA, decrypted dmg and their sidecar json records."""
    aea = Path(str(dmg) + ".aea")
    for f in (dmg, aea):
        rec = f.with_suffix(f.suffix + ".json")
        for p in (f, rec):
            try:
                p.unlink(missing_ok=True)
            except OSError as e:
                print(f"cleanup warning {p}: {e}", flush=True)
    # Also drop any other leftover AEA/decrypted pair from earlier partial runs.
    for f in source.cache.glob("*.dmg*"):
        if f.suffix in (".dmg", ".aea") or str(f).endswith(".dmg.json") or str(f).endswith(".dmg.aea.json"):
            f.unlink(missing_ok=True)
    subprocess.run(["df", "-h", str(source.cache)], check=False)


def main():
    patch_decrypt_aea()
    from unixnu.cli import parser as cli_parser
    from unixnu.config import Context
    from unixnu.ipsw import Ipsw
    from unixnu import udif
    env = dict(os.environ, UNIXNU_UNIQUE_CHIP_ID="0xc84050bc")
    subprocess.run([sys.executable, str(SRC / "unixnu"), "defconfig", "tb710fu_macos_defconfig",
                    "-D", str(DEV), "--os", PROFILE], cwd=SRC, env=env, check=True)
    ctx = Context(cli_parser().parse_args(["status", "-D", str(DEV), "--os", PROFILE]))
    spec = ctx.board.get("userdata")
    if not spec:
        raise SystemExit("board.toml has no [userdata]")
    source = Ipsw(ctx)
    windows = []
    for w in spec.get("windows", []):
        try:
            name, size, csize = source.info(w["component"])
            print(f"window candidate {w['name']}: {name} zip_size={size} csize={csize}", flush=True)
            windows.append(w)
        except Exception as e:
            if not w.get("optional"):
                raise
            print(f"optional window {w['name']} skipped: {e}", flush=True)

    out_dir = DEV / ".work/rootimg"
    out_dir.mkdir(parents=True, exist_ok=True)
    image = out_dir / "userdata-root.img"
    entries = []
    cursor = MIB
    with image.open("wb") as target:
        for w in windows:
            wname = w["name"]
            print(f"=== extracting {wname} ({w['component']}) ===", flush=True)
            dmg = Path(source.disk_image(w["component"]))
            ud = udif.Image(dmg)
            size = ud.size
            offset = cursor
            cursor += (size + MIB - 1) // MIB * MIB
            digest = hashlib.sha256()
            target.seek(offset)
            done = 0
            with _closing_blocks(ud) as blocks:
                for data in blocks:
                    digest.update(data)
                    target.write(data)
                    done += len(data)
                    if done % (1 << 30) < (8 << 20):
                        print(f"  {wname}: wrote {done >> 20} / {size >> 20} MiB", flush=True)
            target.flush()
            if done != size:
                raise SystemExit(f"{wname}: short write {done} != {size}")
            h = digest.hexdigest()
            entries.append((wname, offset, size, h))
            print(f"  {wname} DONE size={size} offset={offset:#x} sha256={h}", flush=True)
            cleanup_window_cache(source, dmg)

        total = cursor
        capacity = (spec["last_lba"] - spec["first_lba"] + 1) * spec.get("lba_bytes", 4096)
        print(f"image total {total} bytes ({total / 2**30:.2f} GiB), board capacity {capacity}", flush=True)
        if total > capacity:
            raise SystemExit("root image exceeds userdata capacity")
        header = bytearray(4096)
        header[0:8] = b"SHNGROOT"
        struct.pack_into("<IIQ", header, 8, 1, len(entries), total)
        for index, (name, offset, size, digest_hex) in enumerate(entries):
            struct.pack_into("<32sQQII32s40s", header, 24 + 128 * index, name.encode(),
                             offset, size, 512, 1, bytes.fromhex(digest_hex), bytes(40))
        header[4064:4096] = hashlib.sha256(bytes(header[:4064])).digest()
        target.seek(0)
        target.write(header)
        target.truncate(total)
        target.flush()
        os.fsync(target.fileno())

    assert total > 15 * (1024 ** 3), f"unexpected tiny root image {total} bytes"
    assert image.stat().st_size == total
    # Verify whole-file sha256 on disk and cross-check against streaming hash.
    img_sha = sha256_file(image)
    h2 = hashlib.sha256()
    with image.open("rb") as f:
        for chunk in iter(lambda: f.read(16 << 20), b""):
            h2.update(chunk)
    assert h2.hexdigest() == img_sha
    report = {
        "image_bytes": total,
        "image_sha256": img_sha,
        "manifest_sha256": hashlib.sha256(bytes(header)).hexdigest(),
        "windows": [{"name": n, "offset": o, "size": s, "sha256": d} for n, o, s, d in entries],
        "objects": [],
        "userdata_bytes": capacity,
        "flash_command": f"flash unixnu partition at offset 0 with {image.name}",
        "source": "remote" if source.remote else "local",
        "hardware_tested": False,
        "builder": "ubuntu-ipsw-purego",
    }
    (out_dir / "userdata-root.json").write_text(json.dumps(report, indent=2) + "\n")
    print(json.dumps(report, indent=2), flush=True)
    print(f"ROOT_IMAGE_OK bytes={total} sha256={img_sha}", flush=True)


import contextlib


@contextlib.contextmanager
def _closing_blocks(ud):
    gen = ud.blocks()
    try:
        yield gen
    finally:
        gen.close()


if __name__ == "__main__":
    main()
