#!/usr/bin/env bash
set -euo pipefail

# Tested with rustc 1.95.0 (wasm32-unknown-unknown) and Binaryen wasm-opt
ROOT="$(cd "$(dirname "$0")/.." && pwd)"
cd "$ROOT/program"

rustc --version
cargo build --release --locked --target wasm32-unknown-unknown

RAW="target/wasm32-unknown-unknown/release/octra_forum.wasm"
OUT="$ROOT/dist/forum.wasm"
mkdir -p "$ROOT/dist"

if command -v wasm-opt >/dev/null 2>&1; then
  wasm-opt --version
  wasm-opt -Oz --converge --enable-bulk-memory --enable-sign-ext --enable-mutable-globals \
    --strip-debug --strip-producers --strip-dwarf "$RAW" -o "$OUT"
else
  cp "$RAW" "$OUT"
fi

cp "$OUT" "$ROOT/mirror/assets/forum.wasm"
cp "$ROOT/circle/index.html" "$ROOT/mirror/assets/circle-index.html"

BYTES=$(wc -c < "$OUT" | tr -d ' ')
B64=$(base64 < "$OUT" | tr -d '\n' | wc -c | tr -d ' ')
ENTRY=$((B64 * 16))
SHA=$(shasum -a 256 "$OUT" | awk '{print $1}')
echo "WASM_BYTES=$BYTES B64_LEN=$B64 ENTRY_WORK=$ENTRY HEADROOM=$((1000000 - ENTRY)) SHA256=$SHA"
