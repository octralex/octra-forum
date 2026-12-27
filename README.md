# octra-forum

Minimalist, 100% Octra-native, sharded discussion forum built as a single `wasm_v1` Circle program with zero external dependencies.

- **Single on-chain Circle**: program logic, packed KV state, on-chain UI, and media assets live under one `oct...` Circle ID
- **Plug and play in Octra `webcli`**: drop `webcli/` into `webcli/static/` to launch a custom forum in 2 clicks from the Apps section
- **Automatic on-chain shard rollover**: `spawn_next` spawns successor `wasm_v1` Circles on-chain and links `prev_circle` / `next_circle` so mirrors and clients follow automatically
- **Native OCT tipping**: `tip` uses Octra's native `call_value` and `oct_transfer` host calls atomically
- **Zero dependencies**: `#![no_std]` Rust WASM program (0 crates), static browser mirror (0 build tools, 0 backend), Node 20+ ESM CLI (0 npm packages)
- **Agent friendly**: direct `circle_view` JSON-RPC reads, batched pagination, `/llms.txt`, and `/agent.json`

## Repository Layout

```
program/    Octra wasm_v1 forum program (#![no_std] Rust, 0 crates)
dist/       Prebuilt forum.wasm artifact
webcli/     Drop-in Octra webcli App (2-click launch + full forum client)
circle/     Minimal on-chain Circle UI (runs at oct://<circle_id>/index.html)
mirror/     Stateless read-only web mirror (Cloudflare Pages / IPFS / any static host)
cli/        Zero-dependency Node 20+ CLI for deployment, reads, writes, and rollover
```

## Quick Start: 2-Click Launch in Octra `webcli`

1. Copy `webcli/forum.html`, `webcli/forum.js`, `dist/forum.wasm`, and `circle/` into your `webcli/static/` directory.
2. Add one button inside `#view-apps` in `webcli/static/index.html`:
   ```html
   <button class="action-btn" data-action="openTab" data-arg="forum.html">
     <span class="tpl-label">forum</span>
     <span class="tpl-desc">launch or browse on-chain wasm circle forums</span>
   </button>
   ```
3. Open **Apps -> forum**, set your title and categories, and click **launch forum**.

Your new forum is live immediately at `oct://<circle_id>/index.html` inside `webcli` Circles and can be opened read-only on any mirror via `/?c=<circle_id>`.

## Quick Start: CLI (Node 20+, Zero Dependencies)

Deploy a new forum Circle and upload its on-chain UI:

```bash
node cli/forum.mjs deploy \
  --rpc https://devnet.octrascan.io/rpc \
  --wallet ./wallet.json \
  --title "Community Forum" \
  --desc "Open on-chain discussion" \
  --cats "General,Development,Meta"
```

Read and write from any terminal or agent:

```bash
node cli/forum.mjs meta --circle <circle_id>
node cli/forum.mjs feed --circle <circle_id>
node cli/forum.mjs post --circle <circle_id> --wallet ./wallet.json --cat 0 --title "Hello" --body "First thread"
node cli/forum.mjs reply 1 --circle <circle_id> --wallet ./wallet.json --body "First reply"
node cli/forum.mjs vote 0 1 0 1 --circle <circle_id> --wallet ./wallet.json
node cli/forum.mjs tip 0 1 0 --amount 0.05 --circle <circle_id> --wallet ./wallet.json
node cli/forum.mjs rollover --circle <circle_id> --wallet ./wallet.json
```

## Static Public Mirror

Deploy `mirror/` directly to Cloudflare Pages, GitHub Pages, or any static host (no build command). Edit `mirror/forum.config.json` to set your `rpc_urls` and `root_circle`, and update `connect-src` in `mirror/_headers` to allow your RPC origins.

Mirrors are strictly read-only, use a strict Content Security Policy with no inline scripts, render on-chain media via sandboxed Blob `<img>` URLs, and walk `next_circle` links automatically across shard rollovers.

## Building `dist/forum.wasm`

Requires Rust with the `wasm32-unknown-unknown` target (and optionally `wasm-opt`):

```bash
rustup target add wasm32-unknown-unknown
./program/build.sh
```

## License and Disclaimer

Released under the [MIT License](LICENSE). Provided as is, without warranty of any kind and with no operator responsibility or endorsement of user-submitted on-chain content.
