#!/bin/sh
# Runs a downloaded installer script only if it matches a pinned SHA-256.
#
# The cargo-dist and cargo-auditable installers embed a SHA-256 for every
# archive they fetch, so pinning the installer's hash also pins the binary it
# installs.
#
# usage: verified-installer.sh <url> <sha256>

set -eu

url="$1"
expected_sha256="$2"

installer="$(mktemp)"
trap 'rm -f "$installer"' EXIT

curl --proto '=https' --tlsv1.2 -LsSf --output "$installer" "$url"
echo "$expected_sha256  $installer" | sha256sum --check --strict -
sh "$installer"
