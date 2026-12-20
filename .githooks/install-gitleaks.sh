#!/bin/sh
# Installs the pinned gitleaks for Linux x64 into the folder given as $1, after a SHA-256 check.
# Used by CI and by the Claude SessionStart hook, so the version and checksum live only here.
set -eu
version=8.30.1
sha256=551f6fc83ea457d62a0d98237cbad105af8d557003051f41f3e7ca7b3f2470eb
dest=$1
archive="gitleaks_${version}_linux_x64.tar.gz"
tmp=$(mktemp -d)
trap 'rm -rf "$tmp"' EXIT
curl -fsSL --proto '=https' -o "$tmp/$archive" \
  "https://github.com/gitleaks/gitleaks/releases/download/v${version}/$archive"
echo "$sha256  $tmp/$archive" | sha256sum -c -
mkdir -p "$dest"
tar -xzf "$tmp/$archive" -C "$dest" gitleaks
