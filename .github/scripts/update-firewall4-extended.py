#!/usr/bin/env python3
import argparse
import json
import os
from pathlib import Path
import re
import subprocess
import sys
import urllib.parse
import urllib.request

REPO_ROOT = Path(__file__).resolve().parents[2]
PKG_DIR = REPO_ROOT / "packages" / "firewall4-extended"
MAKEFILE = PKG_DIR / "Makefile"
GITHUB_REPO = "Francynox/firewall4-extended"
SDK_IMAGE = os.environ.get("SDK_IMAGE", "openwrt/sdk:x86_64-25.12.7")
API_BASE = "https://api.github.com"


def fetch_commit(ref: str) -> tuple[str, str]:
    headers = {
        "Accept": "application/vnd.github+json",
        "X-GitHub-Api-Version": "2022-11-28",
        "User-Agent": "openwrt-packages-extended-updater",
    }
    token = os.environ.get("GITHUB_TOKEN") or os.environ.get("GH_TOKEN")
    if token:
        headers["Authorization"] = f"Bearer {token}"

    encoded_ref = urllib.parse.quote(ref, safe="/")
    req = urllib.request.Request(
        f"{API_BASE}/repos/{GITHUB_REPO}/commits/{encoded_ref}",
        headers=headers,
    )
    with urllib.request.urlopen(req, timeout=30) as resp:
        data = json.load(resp)

    return data["sha"], data["commit"]["committer"]["date"][:10]


def replace_var(content: str, name: str, value: str) -> str:
    updated, count = re.subn(
        rf"(?m)^{re.escape(name)}:=.*$",
        lambda _: f"{name}:={value}",
        content,
    )
    if count != 1:
        raise RuntimeError(f"Expected 1 occurrence of {name}:= in {MAKEFILE}, found {count}")
    return updated


def compute_mirror_hash() -> str:
    script = "\n".join([
        "set -euo pipefail",
        "cp -r /src-pkg /builder/package/firewall4-extended",
        "make defconfig >/dev/null",
        "make package/firewall4-extended/download >&2",
        "sha256sum /builder/dl/firewall4-extended-*.tar.* | awk '{print $1}'",
    ])
    result = subprocess.run(
        [
            "docker",
            "run",
            "--rm",
            "-v",
            f"{PKG_DIR}:/src-pkg:ro",
            SDK_IMAGE,
            "bash",
            "-c",
            script,
        ],
        check=True,
        stdout=subprocess.PIPE,
        text=True,
    )
    mirror_hash = result.stdout.strip()
    if not re.fullmatch(r"[0-9a-f]{64}", mirror_hash):
        raise RuntimeError(f"Unexpected SHA-256 hash output: {mirror_hash!r}")
    return mirror_hash


def main() -> int:
    parser = argparse.ArgumentParser(
        description="Update packages/firewall4-extended/Makefile to an upstream ref."
    )
    parser.add_argument(
        "ref",
        nargs="?",
        default="main",
        help="Branch, tag, or commit SHA (default: main)",
    )
    args = parser.parse_args()
    ref = args.ref or "main"

    commit, date = fetch_commit(ref)

    original = MAKEFILE.read_text(encoding="utf-8")
    current_match = re.search(r"(?m)^PKG_SOURCE_VERSION:=(.+)$", original)
    if current_match and current_match.group(1).strip() == commit:
        print(f"Already up to date ({commit}).")
        return 0

    staged = replace_var(original, "PKG_SOURCE_DATE", date)
    staged = replace_var(staged, "PKG_SOURCE_VERSION", commit)
    staged = replace_var(staged, "PKG_MIRROR_HASH", "skip")

    try:
        MAKEFILE.write_text(staged, encoding="utf-8")
        mirror_hash = compute_mirror_hash()
        final = replace_var(staged, "PKG_MIRROR_HASH", mirror_hash)
        MAKEFILE.write_text(final, encoding="utf-8")
    except BaseException:
        MAKEFILE.write_text(original, encoding="utf-8")
        raise

    print(f"Updated to {commit} ({date}) with hash {mirror_hash}")
    return 0


if __name__ == "__main__":
    sys.exit(main())
