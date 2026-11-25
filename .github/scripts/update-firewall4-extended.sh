#!/usr/bin/env bash
set -euo pipefail

REPO_ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/../.." && pwd)"
MAKEFILE="$REPO_ROOT/packages/firewall4-extended/Makefile"
GITHUB_REPO="Francynox/firewall4-extended"
SDK_IMAGE="openwrt/sdk:x86_64-25.12.5"
REF="${1:-main}"

AUTH_HEADER=()
if [[ -n "${GITHUB_TOKEN:-}" ]]; then
  AUTH_HEADER=(-H "Authorization: Bearer $GITHUB_TOKEN")
fi

read -r COMMIT DATE < <(
  curl -fsSL "${AUTH_HEADER[@]}" "https://api.github.com/repos/$GITHUB_REPO/commits/$REF" \
    | jq -r '[.sha, .commit.committer.date[0:10]] | @tsv'
)

CURRENT_COMMIT="$(sed -n 's/^PKG_SOURCE_VERSION:=//p' "$MAKEFILE")"
if [[ "$CURRENT_COMMIT" == "$COMMIT" ]]; then
  echo "Already up to date ($COMMIT)."
  exit 0
fi

sed -i -E \
  -e "s/^PKG_SOURCE_DATE:=.*/PKG_SOURCE_DATE:=$DATE/" \
  -e "s/^PKG_SOURCE_VERSION:=.*/PKG_SOURCE_VERSION:=$COMMIT/" \
  -e "s/^PKG_MIRROR_HASH:=.*/PKG_MIRROR_HASH:=skip/" \
  "$MAKEFILE"

HASH="$(docker run --rm -v "$REPO_ROOT/packages/firewall4-extended:/src-pkg:ro" "$SDK_IMAGE" bash -c '
  set -euo pipefail
  cp -r /src-pkg /builder/package/firewall4-extended
  make defconfig >/dev/null
  make package/firewall4-extended/download >&2
  sha256sum /builder/dl/firewall4-extended-*.tar.* | awk "{print \$1}"
')"

sed -i -E "s/^PKG_MIRROR_HASH:=.*/PKG_MIRROR_HASH:=$HASH/" "$MAKEFILE"
echo "Updated to $COMMIT ($DATE) with hash $HASH"
