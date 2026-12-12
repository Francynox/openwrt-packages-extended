#!/usr/bin/env python3
import json
import os
from pathlib import Path
import sys
import urllib.parse
import urllib.request

REPO_ROOT = Path(__file__).resolve().parents[2]
API_BASE = "https://api.github.com"


def gh_api(endpoint: str):
    headers = {
        "Accept": "application/vnd.github+json",
        "X-GitHub-Api-Version": "2022-11-28",
        "User-Agent": "openwrt-packages-extended-upstream-check",
    }
    token = os.environ.get("GITHUB_TOKEN") or os.environ.get("GH_TOKEN")
    if token:
        headers["Authorization"] = f"Bearer {token}"

    req = urllib.request.Request(f"{API_BASE}{endpoint}", headers=headers)
    with urllib.request.urlopen(req, timeout=30) as resp:
        return json.load(resp)


def under_prefix(filepath: str, prefix: str) -> bool:
    prefix = prefix.rstrip("/")
    return filepath == prefix or filepath.startswith(f"{prefix}/")


def is_relevant(files: list[str], path: str, excludes: list[str]) -> bool:
    return any(
        under_prefix(f, path) and not any(under_prefix(f, ex) for ex in excludes)
        for f in files
    )


def check_package(pkg: str, cfg: dict) -> list[str]:
    repo = cfg["repo"]
    branch = cfg["branch"]
    path = cfg["path"]
    base_commit = cfg["commit"]
    excludes = cfg.get("exclude_paths", [])

    query = urllib.parse.urlencode({"sha": branch, "path": path, "per_page": 100})
    commits = gh_api(f"/repos/{repo}/commits?{query}")

    pending = []
    found_base = False

    for entry in commits:
        sha = entry["sha"]
        if sha == base_commit:
            found_base = True
            break

        if excludes:
            detail = gh_api(f"/repos/{repo}/commits/{sha}")
            files = [f["filename"] for f in detail.get("files", [])]
            if not is_relevant(files, path, excludes):
                continue

        date = entry["commit"]["committer"]["date"][:10]
        subject = entry["commit"]["message"].splitlines()[0]
        pending.append(f"- [`{sha[:10]}`](https://github.com/{repo}/commit/{sha}) ({date}) {subject}")

    if not found_base:
        print(
            f"WARNING: Base commit {base_commit} for {pkg} not found in latest 100 commits of {repo} ({path}).",
            file=sys.stderr,
        )

    return pending


def main() -> int:
    upstream_file = Path(os.environ.get("UPSTREAM_FILE", REPO_ROOT / "UPSTREAM.json"))
    data = json.loads(upstream_file.read_text(encoding="utf-8"))

    sections = []
    for pkg, cfg in data.get("packages", {}).items():
        pending = check_package(pkg, cfg)
        if pending:
            repo = cfg["repo"]
            branch = cfg["branch"]
            path = cfg["path"]
            base = cfg["commit"]
            header = (
                f"### `{pkg}` (`{repo}@{branch}` — `{path}`)\n"
                f"Tracked commit: [`{base[:10]}`](https://github.com/{repo}/commit/{base})\n\n"
            )
            sections.append(header + "\n".join(pending) + "\n")
        else:
            print(f"{pkg}: up to date with {cfg['repo']}@{cfg['branch']} ({cfg['commit'][:10]})")

    if sections:
        summary = "\n".join(sections)
        sys.stdout.write(summary)
        summary_out = os.environ.get("SUMMARY_OUT")
        if summary_out:
            Path(summary_out).write_text(summary, encoding="utf-8")
        return 2

    return 0


if __name__ == "__main__":
    sys.exit(main())
