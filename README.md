# octra-forum

Minimalist, 100% Octra-native, sharded discussion forum built as a single `wasm_v1` Circle program with zero external dependencies.

- **Single on-chain Circle**: program logic, packed KV state, on-chain UI, encrypted account vaults, and media assets live under one `oct...` Circle ID
- **Persistent in-circle forum accounts (zero downloads)**: register a username + password right on the web client, fund your persistent account once with `1 OCT` from any Octra wallet (`webcli` `send` tab), and sign in from any browser or device
- **On-chain OCT holder weight**: the original `1 OCT` funder wallet is verified directly from L1 history so every post reflects your combined holder weight, while your forum balance stays withdrawable back to your main wallet anytime
- **Native on-chain image uploads**: attach or paste images directly in topics and replies — auto-compressed in the browser and stored natively inside the Circle (`put_media` / `get_media`) with zero external hosting
- **Three privacy modes**: Public (`privacy_mode=0`), Passphrase-Encrypted Private Group (`privacy_mode=1`, client-side WebCrypto AES-256-GCM + optional member allowlist), and Passphrase-Sealed Octra Circle (`privacy_mode=2`, native `sealed_read` `OCRS1` encrypted assets)
- **Automatic on-chain shard rollover**: `spawn_next` spawns successor `wasm_v1` Circles on-chain and links `prev_circle` / `next_circle`
- **Native OCT tipping**: `tip` uses Octra's native `call_value` and `oct_transfer` host calls atomically
- **Zero dependencies**: `#![no_std]` Rust WASM program (0 crates, ~33 KB), static browser web client (0 build tools, 0 backend), Node 20+ ESM CLI (0 npm packages)
- **Agent friendly**: direct `circle_view` JSON-RPC reads, batched pagination, `/llms.txt`, and `/agent.json`

## Repository Layout

```
program/    Octra wasm_v1 forum program (#![no_std] Rust, 0 crates)
dist/       Prebuilt forum.wasm artifact (~33 KB)
mirror/     Stateless interactive web client and mirror (Cloudflare Pages / IPFS / any static host)
circle/     Self-contained on-chain Circle UI (oct://<circle_id>/index.html)
webcli/     Optional drop-in Octra webcli App (forum.html / forum.js / sign.html / sign.js)
cli/        Zero-dependency Node 20+ CLI for public, encrypted, and sealed forums
```

## Persistent In-Circle Accounts (How It Works)

No `webcli` modifications, browser extensions, or file downloads are needed:

1. Click **Sign In / Register** on the forum website, pick a username and password.
2. Your browser generates an Ed25519 account key and encrypts it locally (`PBKDF2-SHA256` 210,000 iterations + `AES-256-GCM`).
3. Send `1 OCT` from your regular Octra wallet (`webcli` `send` tab) to your new account address.
4. The client detects the confirmed `1 OCT` transfer automatically and calls `register_account` on the Circle to store the encrypted vault and original funder link on-chain.
5. Sign in from any device with just `username + password`, post/reply/attach images/vote/tip in 1 click, and withdraw remaining OCT or earned tips back to your main wallet anytime.

## 2-Click Forum Launch (Public, Encrypted, or Sealed)

- **Web**: open `/launch` on any deployment to deploy a Public, Passphrase-Encrypted Private, or Passphrase-Sealed Circle in 2 clicks.
- **CLI**:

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

## CLI Operations

```bash
node cli/forum.mjs meta --circle <circle_id>
node cli/forum.mjs feed --circle <circle_id> [--passphrase "your-secret"]
node cli/forum.mjs account <handle_or_addr> --circle <circle_id>
node cli/forum.mjs post --circle <circle_id> --wallet ./wallet.json --cat 0 --title "Hello" --body "First thread"
node cli/forum.mjs reply 1 --circle <circle_id> --wallet ./wallet.json --body "First reply"
node cli/forum.mjs vote 0 1 0 1 --circle <circle_id> --wallet ./wallet.json
node cli/forum.mjs tip 0 1 0 --amount 0.05 --circle <circle_id> --wallet ./wallet.json
node cli/forum.mjs member <member_addr> 1 --circle <circle_id> --wallet ./wallet.json
node cli/forum.mjs read-sealed /index.html --circle <circle_id> --wallet ./wallet.json --passphrase "your-secret"
node cli/forum.mjs rollover --circle <circle_id> --wallet ./wallet.json
```

## Static Public Deployment (`mirror/`)

Deploy `mirror/` directly to Cloudflare Pages, GitHub Pages, or any static host (no build command). Edit `mirror/forum.config.json` to set your `rpc_urls` and `root_circle`, and update `connect-src` in `mirror/_headers` to allow your RPC origins.

All transactions are signed locally in the browser and submitted directly to Octra JSON-RPC. On-chain media is rendered via sandboxed Blob `<img>` URLs under a strict Content Security Policy with no inline scripts or inline styles.

## Building `dist/forum.wasm`

Requires Rust with the `wasm32-unknown-unknown` target (and optionally `wasm-opt`):

```bash
rustup target add wasm32-unknown-unknown
./program/build.sh
```

## License and Disclaimer

Released under the [MIT License](LICENSE). Provided as is, without warranty of any kind and with no operator responsibility or endorsement of user-submitted on-chain content.
