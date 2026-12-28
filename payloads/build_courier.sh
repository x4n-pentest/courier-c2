#!/usr/bin/env bash
# Baut den Courier-Client (x64 + x86) nach payloads/dist.
set -euo pipefail
cd "$(dirname "$0")"

SRC="src/courier_win.c"
mkdir -p dist

build() {  # $1=Compiler  $2=Output
  local cc="$1" out="$2"
  "$cc" -O2 -s -mconsole -DNDEBUG -Wall -Wextra \
    -Wl,--nxcompat -Wl,--dynamicbase -Wl,--no-seh \
    -o "$out" "$SRC" -lws2_32 -liphlpapi -static
  strip --strip-all "$out" 2>/dev/null || true
  ls -l "$out"
  file "$out"
  echo "--- Imports ($out) ---"
  "${cc%gcc}objdump" -p "$out" | awk '/DLL Name/ {print $3}' | sort -u
}

build x86_64-w64-mingw32-gcc dist/cr.exe
build i686-w64-mingw32-gcc   dist/cr_x86.exe
