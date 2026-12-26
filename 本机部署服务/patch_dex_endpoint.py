"""Patch the OBB endpoint in a DEX file using the shared rebuild logic."""

from pathlib import Path
import sys

from build_github_release_apk import OLD_URL, patch_dex

# The deployed APK reserves exactly 103 bytes for this endpoint. The padding is
# intentional: its replacement must remain the same length to preserve DEX offsets.


def main() -> int:
    if len(sys.argv) != 3:
        print("usage: patch_dex_endpoint.py <classes.dex> <new-url>")
        return 2

    target = Path(sys.argv[1])
    new_url = sys.argv[2].encode("ascii")
    patched = patch_dex(target.read_bytes(), new_url)
    tmp = target.with_name(target.name + ".tmp")
    tmp.write_bytes(patched)
    tmp.replace(target)
    print(f"patched {target} -> {sys.argv[2]}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
