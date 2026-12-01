#!/usr/bin/env bash
set -euo pipefail
if [ "$#" -ne 3 ]; then echo 'Usage: install.sh NATIVE_BINARY SHA256 ABSOLUTE_PREFIX' >&2;exit 1;fi
source_binary=$1
expected=$2
prefix=$3
[[ "$expected" =~ ^[0-9a-f]{64}$ ]] || { echo 'Invalid checksum' >&2;exit 1; }
case "$prefix" in /*) ;; *) echo 'Absolute owner-controlled prefix required' >&2;exit 1;; esac
case "$prefix" in *$'\n'*|*$'\r'*) echo 'Invalid prefix' >&2;exit 1;; esac
digest() {
 if command -v sha256sum >/dev/null 2>&1; then sha256sum "$1" | cut -d ' ' -f 1
 else shasum -a 256 "$1" | cut -d ' ' -f 1;fi
}
test -f "$source_binary" && test ! -L "$source_binary"
test "$(digest "$source_binary")" = "$expected" || { echo 'Checksum mismatch' >&2;exit 1; }
test ! -L "$prefix" && test ! -L "$prefix/bin" && test ! -L "$prefix/share" && test ! -L "$prefix/share/anv"
mkdir -p "$prefix/bin" "$prefix/share/anv"
lock="$prefix/.anv-install-lock"
mkdir "$lock" || { echo 'Installation already active; inspect its exact lock' >&2;exit 1; }
trap 'rmdir "$lock"' EXIT
binary="$prefix/bin/anv"
receipt="$prefix/share/anv/install-receipt"
if [ -e "$binary" ] || [ -L "$binary" ] || [ -e "$receipt" ] || [ -L "$receipt" ]; then echo 'Existing installation refused; uninstall it first' >&2;exit 1;fi
set -C
cat "$source_binary" > "$binary"
chmod 0755 "$binary"
test "$(digest "$binary")" = "$expected"
printf '%s\n' 'ANV-INSTALL-1' "$expected" "$binary" > "$receipt"
echo "Installed $binary. Add $prefix/bin to PATH if desired. Vaults and originals are separate."
