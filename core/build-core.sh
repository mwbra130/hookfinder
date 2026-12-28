#!/usr/bin/env bash
# Build native binary and, if the windows-gnu target + mingw linker are
# available, core.exe for Windows. Run from anywhere.
set -e
cd "$(dirname "$0")"
export PATH="$HOME/.cargo/bin:$PATH"
cargo build --release
cp target/release/hookfinder-core ./core-native 2>/dev/null || true
if rustup target list --installed 2>/dev/null | grep -q x86_64-pc-windows-gnu \
   && command -v x86_64-w64-mingw32-gcc >/dev/null; then
  cargo build --release --target x86_64-pc-windows-gnu
  cp target/x86_64-pc-windows-gnu/release/hookfinder-core.exe ./core.exe
  echo "built core.exe"
else
  echo "windows-gnu target or mingw linker missing; core.exe not built"
fi
