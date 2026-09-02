#!/usr/bin/env python3
"""Publish the current Git tree through GitHub's UTF-8 Git Data API."""

from __future__ import annotations

import argparse
import base64
import json
import os
import subprocess
import urllib.request
from pathlib import Path


def request(url: str, token: str, method: str = "GET", payload: object | None = None) -> dict:
    data = None if payload is None else json.dumps(payload, ensure_ascii=False).encode("utf-8")
    req = urllib.request.Request(
        url,
        data=data,
        method=method,
        headers={
            "Accept": "application/vnd.github+json",
            "Authorization": f"Bearer {token}",
            "Content-Type": "application/json",
            "User-Agent": "Codex-PvZ2-Release",
            "X-GitHub-Api-Version": "2022-11-28",
        },
    )
    with urllib.request.urlopen(req) as response:
        return json.loads(response.read().decode("utf-8"))


def tracked_paths() -> list[str]:
    raw = subprocess.check_output(["git", "ls-tree", "-r", "-z", "--name-only", "HEAD"])
    return [entry.decode("utf-8") for entry in raw.split(b"\0") if entry]


def main() -> int:
    parser = argparse.ArgumentParser()
    parser.add_argument("repository", help="owner/repository")
    parser.add_argument("--branch", default="main")
    parser.add_argument("--message", default="release: publish GitHub OBB build v1.4.2-zh-cn")
    args = parser.parse_args()
    token = os.environ.get("GITHUB_TOKEN")
    if not token:
        raise SystemExit("GITHUB_TOKEN is required")

    root = Path.cwd()
    api = f"https://api.github.com/repos/{args.repository}"
    ref = request(f"{api}/git/ref/heads/{args.branch}", token)
    parent = ref["object"]["sha"]
    entries = []
    for relative in tracked_paths():
        content = base64.b64encode((root / relative).read_bytes()).decode("ascii")
        blob = request(f"{api}/git/blobs", token, "POST", {"content": content, "encoding": "base64"})
        entries.append({"path": relative, "mode": "100644", "type": "blob", "sha": blob["sha"]})

    tree = request(f"{api}/git/trees", token, "POST", {"tree": entries})
    commit = request(
        f"{api}/git/commits",
        token,
        "POST",
        {"message": args.message, "tree": tree["sha"], "parents": [parent]},
    )
    request(f"{api}/git/refs/heads/{args.branch}", token, "PATCH", {"sha": commit["sha"], "force": False})
    print(json.dumps({"files": len(entries), "commit": commit["sha"], "tree": tree["sha"]}))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
