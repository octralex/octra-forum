#!/usr/bin/env python3
"""Deploy a new Forum instance (Program + Circle + Assets + Categories)."""
import argparse
import json
import os
from datetime import datetime, timezone
from pathlib import Path

from octra_rpc import RpcClient, Signer, deploy_shard, parse_meta, parse_shard

ROOT = Path(__file__).resolve().parent.parent


def main():
    ap = argparse.ArgumentParser(description="Deploy a sharded on-chain Forum instance.")
    ap.add_argument("--rpc", default=os.environ.get("FORUM_RPC_URL", "https://devnet.octrascan.io/rpc"))
    ap.add_argument("--wallet-file", default=os.environ.get("FORUM_WALLET_FILE", ""), required=False)
    ap.add_argument("--wallet-key", default=os.environ.get("FORUM_WALLET_KEY", "owner"))
    ap.add_argument("--seed-file", default=str(ROOT / "scripts" / "seed.example.json"))
    ap.add_argument("--state-file", default="deployment.json")
    ap.add_argument("--spawner", default="", help="Optional dedicated spawner address")
    ap.add_argument("--rollover-pct", type=int, default=75)
    ap.add_argument("--existing-program", default="", help="Skip deploy and seed an already-deployed program")
    ap.add_argument("--existing-circle", default="", help="Circle ID matching --existing-program")
    ap.add_argument("--update-mirror-config", default="", help="Optional path to mirror/forum.config.json")
    args = ap.parse_args()

    if not args.wallet_file:
        raise SystemExit("Provide --wallet-file or set FORUM_WALLET_FILE")

    rpc = RpcClient(args.rpc)
    rv = rpc.call("octra_runtimeVersion", []).get("result") or {}
    signer = Signer.from_file(rpc, Path(args.wallet_file), args.wallet_key or None)
    seed = json.loads(Path(args.seed_file).read_text())

    circle_cfg_override = {
        "title": seed.get("title", "Community Forum"),
        "subtitle": seed.get("subtitle", "On-Chain Discussion Board"),
        "unit": seed.get("unit", "OCT"),
        "unit_decimals": seed.get("unit_decimals", 6),
        "rules": seed.get("rules", ""),
    }

    if args.existing_program:
        dep = {
            "shard_index": 1,
            "program_address": args.existing_program,
            "circle_id": args.existing_circle,
            "circle_uri": f"oct://{args.existing_circle}/index.html" if args.existing_circle else "",
            "prev_circle": "",
            "prev_program": "",
        }
    else:
        dep = deploy_shard(
            rpc=rpc,
            signer=signer,
            contract_path=ROOT / "contracts" / "Forum.aml",
            circle_dir=ROOT / "circle",
            shard_index=1,
            forum_config_override=circle_cfg_override,
        )
    prog = dep["program_address"]
    print(f"[deploy] program={prog} circle={dep['circle_id']}", flush=True)

    if (args.spawner and args.spawner != signer.address) or args.rollover_pct != 75:
        sp = args.spawner or signer.address
        r = signer.program_exec(prog, "shard_cfg", [sp, args.rollover_pct, 1, "", ""], ou=3000)
        if not r["ok"]:
            raise RuntimeError(f"shard_cfg failed: {r}")

    for cat in seed.get("categories", []):
        r = signer.program_exec(
            prog,
            "admin_upsert_category",
            [0, cat["slug"], cat["name"], cat.get("desc", ""), int(cat.get("min_role", 1)), 0],
            ou=3000,
        )
        if not r["ok"]:
            raise RuntimeError(f"Category seed failed for {cat['slug']}: {r}")
        print(f"[seed] category={cat['slug']}", flush=True)

    owner_prof = seed.get("owner_profile")
    if owner_prof:
        r = signer.program_exec(
            prog,
            "set_profile",
            [owner_prof["name"], owner_prof.get("bio", ""), owner_prof.get("pay_key", "")],
            ou=3000,
        )
        if not r["ok"]:
            raise RuntimeError(f"Profile seed failed: {r}")

    for th in seed.get("threads", []):
        r = signer.program_exec(
            prog,
            "create_thread",
            [int(th["cat_id"]), th.get("tags", ""), th["title"], th["body"], th.get("media", "")],
            ou=4000,
        )
        if not r["ok"]:
            raise RuntimeError(f"Thread seed failed: {r}")
        print(f"[seed] thread={th['title']}", flush=True)

    meta = parse_meta(rpc.view(prog, "get_meta", []))
    shard = parse_shard(rpc.view(prog, "get_shard", []))
    state = {
        "deployed_at": datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ"),
        "chain_id": rv.get("chain_id", ""),
        "rpc_url": args.rpc,
        "owner": signer.address,
        "root_program": prog,
        "root_circle": dep["circle_id"],
        "shards": [dep],
        "meta": meta,
        "shard": shard,
    }
    Path(args.state_file).write_text(json.dumps(state, indent=2) + "\n")
    print(f"[done] state written to {args.state_file}", flush=True)

    if args.update_mirror_config:
        mp = Path(args.update_mirror_config)
        cfg = json.loads(mp.read_text()) if mp.exists() else {}
        cfg.update({
            "title": seed.get("title", cfg.get("title", "Community Forum")),
            "subtitle": seed.get("subtitle", cfg.get("subtitle", "On-Chain Discussion Board")),
            "description": seed.get("description", cfg.get("description", "")),
            "network": seed.get("network", cfg.get("network", "devnet")),
            "unit": seed.get("unit", cfg.get("unit", "OCT")),
            "unit_decimals": seed.get("unit_decimals", cfg.get("unit_decimals", 6)),
            "rpc_url": args.rpc,
            "root_program": prog,
            "root_circle": dep["circle_id"],
        })
        mp.write_text(json.dumps(cfg, indent=2) + "\n")
        print(f"[done] mirror config updated: {mp}", flush=True)


if __name__ == "__main__":
    main()
