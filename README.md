# octra-forum

Minimalist, 100% Octra-native, sharded discussion forum built as a single `wasm_v1` Circle program with zero external dependencies.

- **Single on-chain Circle**: program logic, packed KV state, on-chain UI, and media assets live under one `oct...` Circle ID
- **Interactive web client + mirror**: full-width static site (`mirror/`) talking directly to Octra JSON-RPC with live OCT holder weight on every post
- **Attributable identity without touching the `webcli` repo**: connect via optional drop-in `webcli/sign.html` popup signer, or link a browser posting key once (`link_poster`) so 1-click web posts carry your main wallet identity, OCT holder weight, and tip routing
- **Three privacy modes**: Public (`privacy_mode=0`), Passphrase-Encrypted Private Group (`privacy_mode=1`, client-side WebCrypto AES-256-GCM + optional member allowlist), and Passphrase-Sealed Octra Circle (`privacy_mode=2`, native `sealed_read` `OCRS1` encrypted assets)
- **Automatic on-chain shard rollover**: `spawn_next` spawns successor `wasm_v1` Circles on-chain and links `prev_circle` / `next_circle`
- **Native OCT tipping**: `tip` uses Octra's native `call_value` and `oct_transfer` host calls atomically
- **Zero dependencies**: `#![no_std]` Rust WASM program (0 crates), static browser web client (0 build tools, 0 backend), Node 20+ ESM CLI (0 npm packages)
- **Agent friendly**: direct `circle_view` JSON-RPC reads, batched pagination, `/llms.txt`, and `/agent.json`

## Repository Layout

```
program/    Octra wasm_v1 forum program (#![no_std] Rust, 0 crates)
dist/       Prebuilt forum.wasm artifact (~34 KB)
webcli/     Optional drop-ins for webcli/static/ (sign.html popup signer + forum.html 2-click app)
circle/     Self-contained on-chain Circle UI (oct://<circle_id>/index.html)
mirror/     Stateless interactive web client and mirror (Cloudflare Pages / IPFS / any static host)
cli/        Zero-dependency Node 20+ CLI for public, encrypted, and sealed forums
```

## Connecting Your `webcli` Wallet to a Forum Website

No changes to the `webcli` repository are required.

1. **Direct `webcli` popup signer (recommended)**: copy `webcli/sign.html` into your local `webcli/static/` directory, keep `webcli` unlocked, and click **Connect Wallet** on the forum site. Every write opens a local `webcli` confirmation popup.
2. **Delegated browser posting key (`link_poster`)**: generate a browser posting key in **Connect Wallet -> Delegated Browser Key**, fund it with a tiny fee balance, and run `link_poster(poster_addr)` once from your main wallet (via popup or CLI). All posts, votes, and replies are attributed on-chain to your main address, display your main OCT balance, and route tips straight to your main wallet. Admin and moderation actions still require the main wallet directly.

## 2-Click Forum Launch (Public, Encrypted, or Sealed)

- **Web**: open `/launch` on any mirror/client deployment to deploy a Public, Passphrase-Encrypted Private, or Passphrase-Sealed Circle in 2 clicks.
- **`webcli` App**: copy `webcli/forum.html`, `webcli/forum.js`, `webcli/sign.html`, `dist/forum.wasm`, and `circle/` into `webcli/static/`, then open `forum.html` in `webcli`.

## CLI (Node 20+, Zero Dependencies)

Deploy a Public, Passphrase-Encrypted Private, or Passphrase-Sealed forum:

```bash
# Public forum
node cli/forum.mjs deploy --rpc https://devnet.octrascan.io/rpc --wallet ./wallet.json \
  --title "Community Forum" --cats "General,Development,Meta"

# Multi-user passphrase-encrypted + member-gated private forum (privacy_mode=1)
node cli/forum.mjs deploy --encrypted --gated --passphrase "your-secret" \
  --rpc https://devnet.octrascan.io/rpc --wallet ./wallet.json --title "Private Group"

# Native passphrase-sealed Octra Circle with OCRS1 encrypted assets (privacy_mode=2)
node cli/forum.mjs deploy-sealed --passphrase "your-secret" \
  --rpc https://devnet.octrascan.io/rpc --wallet ./wallet.json --title "Sealed Vault"
```

Read, write, delegate, manage members, and roll over shards:

```bash
node cli/forum.mjs meta --circle <circle_id>
node cli/forum.mjs feed --circle <circle_id> [--passphrase "your-secret"]
node cli/forum.mjs post --circle <circle_id> --wallet ./wallet.json --cat 0 --title "Hello" --body "First thread"
node cli/forum.mjs reply 1 --circle <circle_id> --wallet ./wallet.json --body "First reply"
node cli/forum.mjs vote 0 1 0 1 --circle <circle_id> --wallet ./wallet.json
node cli/forum.mjs tip 0 1 0 --amount 0.05 --circle <circle_id> --wallet ./wallet.json
node cli/forum.mjs link-poster <poster_addr> --circle <circle_id> --wallet ./wallet.json
node cli/forum.mjs member <member_addr> 1 --circle <circle_id> --wallet ./wallet.json
node cli/forum.mjs read-sealed /index.html --circle <circle_id> --wallet ./wallet.json --passphrase "your-secret"
node cli/forum.mjs rollover --circle <circle_id> --wallet ./wallet.json
```

## Static Public Deployment (`mirror/`)

Deploy `mirror/` directly to Cloudflare Pages, GitHub Pages, or any static host (no build command). Edit `mirror/forum.config.json` to set your `rpc_urls` and `root_circle`, and update `connect-src` in `mirror/_headers` to allow your RPC origins.

All transactions are signed locally in the user's browser or local `webcli` instance and submitted directly to Octra JSON-RPC. On-chain media is rendered via sandboxed Blob `<img>` URLs under a strict Content Security Policy with no inline scripts.

## Building `dist/forum.wasm`

Requires Rust with the `wasm32-unknown-unknown` target (and optionally `wasm-opt`):

```bash
rustup target add wasm32-unknown-unknown
./program/build.sh
```

## License and Disclaimer

Released under the [MIT License](LICENSE). Provided as is, without warranty of any kind and with no operator responsibility or endorsement of user-submitted on-chain content.
