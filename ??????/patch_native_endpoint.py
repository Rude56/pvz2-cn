from pathlib import Path
import sys


OLD_ENDPOINT = b"https://reflourished.ducnguyen.org/cdn"


def main() -> int:
    if len(sys.argv) != 3:
        print("usage: patch_native_endpoint.py <libRFLib.so> <new-endpoint>")
        return 2

    target = Path(sys.argv[1])
    endpoint = sys.argv[2].encode("ascii")
    if len(endpoint) > len(OLD_ENDPOINT):
        raise ValueError("new endpoint is longer than the embedded endpoint")

    data = target.read_bytes()
    matches = data.count(OLD_ENDPOINT)
    if matches != 1:
        raise RuntimeError(f"expected one endpoint occurrence, found {matches}")

    replacement = endpoint + (b"\0" * (len(OLD_ENDPOINT) - len(endpoint)))
    target.write_bytes(data.replace(OLD_ENDPOINT, replacement, 1))
    print(f"patched {target} -> {sys.argv[2]}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
