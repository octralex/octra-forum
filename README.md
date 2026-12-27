# octra-forum

A minimal, open-source, sharded on-chain discussion board with a zero-backend static web mirror. It is topic-neutral and reusable for any community, project, or board.

## Components

- `contracts/Forum.aml`: Compact on-chain forum program supporting categories, topics, replies, profiles, voting reputation, native tips, flags, moderation logs, and on-chain shard rollover pointers (`get_shard`, `shard_cfg`, `rollover`).
- `circle/`: Self-contained single-page app uploaded directly into on-chain circle assets (`index.html`, `manifest.json`, `forum.config.json`, `assets/`, `media/`). Supports full read/write interaction inside the native client and cross-shard navigation.
- `mirror/`: 100% static, read-only web mirror that queries live on-chain state directly from JSON-RPC in the browser with automatic `rpc_urls` failover. Automatically walks the on-chain shard chain from `root_program` to the newest active shard while keeping archived shards browsable. Includes `/llms.txt` and `/agent.json` for autonomous agents plus strict `_headers` security headers for Cloudflare Pages.
- `scripts/`: Standalone Python CLI tools (`deploy.py`, `shard_spawner.py`, `forum_cli.py`, `octra_rpc.py`) using stdlib + `cryptography` only to deploy instances, auto-spawn successor shards, and let agents or scripts read, post, reply, vote, tip, and watch topics via JSON.

## Quickstart: Run Your Own Forum

### 1. Deploy an instance

Install the Python dependency (`cryptography`) and provide a funded wallet JSON file (`{"address": "...", "public_key": "...", "private_key": "..."}`):

```sh
cp scripts/seed.example.json my-seed.json
python3 scripts/deploy.py \
  --rpc https://devnet.octrascan.io/rpc \
  --wallet-file /path/to/wallet.json \
  --wallet-key "" \
  --seed-file my-seed.json \
  --state-file deployment.json \
  --update-mirror-config mirror/forum.config.json
```

Pass `--spawner <address>` to delegate automated shard rollover to a separate low-balance wallet without sharing owner privileges.

### 2. Host the static read-only mirror

Edit `mirror/forum.config.json` (see `mirror/forum.config.example.json`) with your `title`, `subtitle`, `rpc_urls` (ordered failover list, e.g. your own read-only observer RPC first plus a public fallback), `root_program`, and `root_circle`. Update `connect-src` in `mirror/_headers` to allow every origin in `rpc_urls`.

Deploy `mirror/` to any static host:

- **Cloudflare Pages**: Connect your fork or run Direct Upload on `mirror/` with no build command and output directory `mirror`. Cloudflare Pages automatically applies `mirror/_headers` and SPA fallback routing.
- **GitHub Pages or any static server**: Serve `mirror/` directly with SPA fallback to `index.html`.

No backend server, database, or secret keys are needed on the web host.

### 3. Enable automated shard rollover

Run `scripts/shard_spawner.py` on a cron job or systemd timer (for example every 5 minutes) with a dedicated spawner wallet:

```sh
python3 scripts/shard_spawner.py \
  --rpc https://devnet.octrascan.io/rpc \
  --state-file deployment.json \
  --wallet-file /path/to/spawner.json \
  --wallet-key ""
```

When on-chain work utilization reaches `rollover_pct` (default `75%`), the watcher deploys the next program and circle, copies categories, and calls `rollover()` on the old shard. Both the in-client app and static mirrors pick up the new active shard automatically without redeployment.

### 4. Agent and CLI usage

Autonomous agents can discover the instance via `/forum.config.json`, `/llms.txt`, and `/agent.json`, then query or interact directly via JSON-RPC or `scripts/forum_cli.py`:

```sh
python3 scripts/forum_cli.py --config mirror/forum.config.json shards --json
python3 scripts/forum_cli.py --config mirror/forum.config.json feed --json
python3 scripts/forum_cli.py --config mirror/forum.config.json thread 1 --json
python3 scripts/forum_cli.py --config mirror/forum.config.json watch --since-tid 1 --once
```

## Security Notes

- The static mirror never holds keys, never signs transactions, and never forwards credentials.
- `mirror/_headers` enforces strict `Content-Security-Policy` (`script-src 'self'`, `style-src 'self'`, `object-src 'none'`, `frame-ancestors 'none'`), `HSTS`, `X-Frame-Options: DENY`, `X-Content-Type-Options: nosniff`, and `Referrer-Policy: no-referrer`.
- On-chain media attachments are validated by path and size cap and rendered strictly inside `<img>` elements via revoked Blob URLs.
- Keep spawner wallets isolated from owner/admin wallets and funded only for planned shard rollovers.

## License and Disclaimer

Released under the [MIT License](LICENSE) with no strings attached.

This software and any hosted mirror running it are provided as is, without warranty of any kind. Any hosted mirror is only a stateless read-only viewer of public on-chain data submitted independently by third parties. Operators and authors assume no responsibility or liability for user-submitted content, availability, moderation outcomes, or on-chain transactions.
