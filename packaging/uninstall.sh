#!/usr/bin/env bash
set -euo pipefail
if [ "$#" -ne 1 ]; then echo 'Usage: uninstall.sh ABSOLUTE_PREFIX' >&2;exit 1;fi
prefix=$1
case "$prefix" in /*) ;; *) exit 1;; esac
case "$prefix" in *$'\n'*|*$'\r'*) exit 1;; esac
test ! -L "$prefix" && test ! -L "$prefix/bin" && test ! -L "$prefix/share" && test ! -L "$prefix/share/anv"
receipt="$prefix/share/anv/install-receipt"
test -f "$receipt" && test ! -L "$receipt"
exec 3< "$receipt"
IFS= read -r format <&3
IFS= read -r expected <&3
IFS= read -r binary <&3
if IFS= read -r extra <&3; then echo 'Invalid receipt' >&2;exit 1;fi
exec 3<&-
test "$format" = ANV-INSTALL-1
[[ "$expected" =~ ^[0-9a-f]{64}$ ]]
test "$binary" = "$prefix/bin/anv"
test ! -L "$binary"
if [ -e "$binary" ]; then
 test -f "$binary"
 if command -v sha256sum >/dev/null 2>&1; then actual=$(sha256sum "$binary" | cut -d ' ' -f 1)
 else actual=$(shasum -a 256 "$binary" | cut -d ' ' -f 1);fi
 test "$actual" = "$expected" || { echo 'Installed binary changed; refusing removal' >&2;exit 1; }
 rm -- "$binary"
fi
rm -- "$receipt"
echo 'Removed the verified installed binary and receipt. All other files, vaults and originals were retained.'
