#!/usr/bin/env bash
set -euo pipefail
DIR="$(cd "$(dirname "$0")" && pwd)"
cd "$DIR"
mkdir -p "$DIR/build/native_connections"
/usr/bin/xcrun clang -dynamiclib -O2 -Wall -Wextra -Werror -fobjc-arc -fblocks -mmacosx-version-min=11.0 \
  "$@" desktop_window.m -framework Cocoa -framework WebKit -o "$DIR/build/native_connections/_desktop_window.dylib"
