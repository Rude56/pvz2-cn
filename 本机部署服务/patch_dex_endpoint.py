from pathlib import Path
import hashlib
import struct
import sys
import zlib


# The deployed APK reserves exactly 103 bytes for this endpoint. The padding is
# intentional: its replacement must remain the same length to preserve DEX offsets.
OLD_URL = b"http://www.bgcol.cn:23323/obb/main.675.com.ea.game.pvz2_rfl.obb?private=0000000000000000000000000000000"
OLD_SIZE = struct.pack("<I", 0x4FFA7000)
NEW_SIZE = struct.pack("<I", 0x4FFFD000)


def main() -> int:
    if len(sys.argv) != 3:
        print("usage: patch_dex_endpoint.py <classes.dex> <new-url>")
        return 2

    target = Path(sys.argv[1])
    new_url = sys.argv[2].encode("ascii")
    if len(new_url) != len(OLD_URL):
        raise ValueError(f"new URL must be exactly {len(OLD_URL)} bytes")

    data = bytearray(target.read_bytes())
    if data.count(OLD_URL) != 1:
        raise RuntimeError(f"expected one URL occurrence, found {data.count(OLD_URL)}")
    if data.count(OLD_SIZE) != 1:
        raise RuntimeError(f"expected one size occurrence, found {data.count(OLD_SIZE)}")

    data[:] = data.replace(OLD_URL, new_url, 1)
    data[:] = data.replace(OLD_SIZE, NEW_SIZE, 1)

    data[12:32] = hashlib.sha1(data[32:]).digest()
    data[8:12] = struct.pack("<I", zlib.adler32(data[12:]) & 0xFFFFFFFF)
    target.write_bytes(data)
    print(f"patched {target} -> {sys.argv[2]}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
