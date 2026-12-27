#!/usr/bin/env bash
set -euo pipefail

ROOT="$(cd "$(dirname "$0")/.." && pwd)"
cd "$ROOT/program"

cargo build --release --target wasm32-unknown-unknown

RAW="target/wasm32-unknown-unknown/release/octra_forum.wasm"
OUT="$ROOT/dist/forum.wasm"
mkdir -p "$ROOT/dist"

if command -v wasm-opt >/dev/null 2>&1; then
  wasm-opt -Oz --converge --low-memory-unused --enable-bulk-memory --enable-sign-ext --enable-mutable-globals --enable-nontrapping-float-to-int "$RAW" -o "$OUT"
else
  cp "$RAW" "$OUT"
fi

ls -lh "$OUT"
