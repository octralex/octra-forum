#!/usr/bin/env python3
"""Automated shard rollover watcher for on-chain Forum instances."""
import argparse
import json
import os
from datetime import datetime, timezone
from pathlib import Path

from octra_rpc import RpcClient, Signer, deploy_shard, quote_call_ou

ROOT = Path(__file__).resolve().parent.parent


def read_categories(rpc: RpcClient, program_addr: str, count: int) -> list[dict]:
    cats = []
    for i in range(1, min(64, count) + 1):
        raw = rpc.view(program_addr, "get_category", [i])
        if not raw:
            continue
        p = raw.split("|")
        cats.append({
            "slug": p[1] if len(p) > 1 else f"cat-{i}",
            "name": p[2] if len(p) > 2 else f"Category {i}",
            "desc": p[3] if len(p) > 3 else "",
            "min_role": int(p[4]) if len(p) > 4 and p[4].isdigit() else 1,
            "archived": int(p[5]) if len(p) > 5 and p[5].isdigit() else 0,
        })
    return cats


def main():
    ap = argparse.ArgumentParser(description="Check tip shard utilization and auto-spawn a successor shard.")
    ap.add_argument("--rpc", default=os.environ.get("FORUM_RPC_URL", "https://devnet.octrascan.io/rpc"))
    ap.add_argument("--root-program", default=os.environ.get("FORUM_ROOT_PROGRAM", ""))
    ap.add_argument("--root-circle", default=os.environ.get("FORUM_ROOT_CIRCLE", ""))
    ap.add_argument("--state-file", default="", help="Optional deployment state JSON to read/update")
    ap.add_argument("--wallet-file", default=os.environ.get("FORUM_WALLET_FILE", ""))
    ap.add_argument("--wallet-key", default=os.environ.get("FORUM_WALLET_KEY", "owner"))
    ap.add_argument("--threshold-pct", type=float, default=0.0, help="Override contract rollover_pct when > 0")
    ap.add_argument("--dry-run", action="store_true")
    ap.add_argument("--force-rollover", action="store_true", help="Roll over even if below threshold (testing)")
    args = ap.parse_args()

    state = {}
    state_path = Path(args.state_file) if args.state_file else None
    if state_path and state_path.exists():
        state = json.loads(state_path.read_text())

    root_prog = args.root_program or state.get("root_program", "")
    root_circle = args.root_circle or state.get("root_circle", "")
    if not root_prog:
        raise SystemExit("Provide --root-program or --state-file")

    rpc = RpcClient(args.rpc)
    shards = rpc.walk_shards(root_prog, root_circle)
    if not shards:
        raise SystemExit("No shards reachable from root program")

    tip = shards[-1]
    meta = tip["meta"]
    sh = tip["shard"]
    cap = max(1, meta["work_cap"])
    pct = (meta["estimated_work"] / cap) * 100.0
    threshold = args.threshold_pct if args.threshold_pct > 0 else float(sh.get("rollover_pct") or 75)

    summary = {
        "ts": datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ"),
        "shards_count": len(shards),
        "tip_index": tip["index"],
        "tip_program": tip["program"],
        "tip_circle": tip["circle"],
        "estimated_work": meta["estimated_work"],
        "work_cap": cap,
        "utilization_pct": round(pct, 3),
        "threshold_pct": threshold,
        "archived": bool(meta["readonly_archive"]),
        "action": "none",
    }

    needs_spawn = args.force_rollover or (pct >= threshold and not meta["readonly_archive"])
    if not needs_spawn:
        print(json.dumps(summary))
        return

    if args.dry_run:
        summary["action"] = "would_rollover"
        print(json.dumps(summary))
        return

    if not args.wallet_file:
        raise SystemExit("Rollover needed, but --wallet-file / FORUM_WALLET_FILE not provided")

    signer = Signer.from_file(rpc, Path(args.wallet_file), args.wallet_key or None)
    cats = read_categories(rpc, tip["program"], meta["category_count"])
    next_idx = tip["index"] + 1

    forum_cfg_override = None
    if tip["circle"]:
        c_asset = rpc.call("circle_asset", [tip["circle"], "/forum.config.json"]).get("result")
        if isinstance(c_asset, dict):
            import base64
            b64 = c_asset.get("data_b64") or c_asset.get("content_b64") or c_asset.get("body_b64") or c_asset.get("data") or ""
            if b64:
                try:
                    forum_cfg_override = json.loads(base64.b64decode(b64).decode())
                except Exception:
                    forum_cfg_override = None

    new_dep = deploy_shard(
        rpc=rpc,
        signer=signer,
        contract_path=ROOT / "contracts" / "Forum.aml",
        circle_dir=ROOT / "circle",
        shard_index=next_idx,
        prev_circle=tip["circle"],
        prev_program=tip["program"],
        forum_config_override=forum_cfg_override,
    )
    new_prog = new_dep["program_address"]
    new_circle = new_dep["circle_id"]

    if sh.get("spawner") and sh["spawner"] != signer.address:
        r = signer.program_exec(new_prog, "shard_cfg", [sh["spawner"], int(sh.get("rollover_pct") or 75), next_idx, tip["circle"], tip["program"]], ou=3000)
        if not r["ok"]:
            raise RuntimeError(f"Failed setting spawner on new shard: {r}")

    for c in cats:
        r = signer.program_exec(
            new_prog,
            "admin_upsert_category",
            [0, c["slug"], c["name"], c["desc"], c["min_role"], c["archived"]],
            ou=3000,
        )
        if not r["ok"]:
            raise RuntimeError(f"Failed copying category {c['slug']}: {r}")

    roll_ou = quote_call_ou(meta)
    roll_res = signer.program_exec(tip["program"], "rollover", [new_circle, new_prog], ou=roll_ou)
    if not roll_res["ok"]:
        raise RuntimeError(f"rollover on old shard failed: {roll_res}")

    summary["action"] = "rolled_over"
    summary["new_index"] = next_idx
    summary["new_program"] = new_prog
    summary["new_circle"] = new_circle
    summary["rollover_tx"] = roll_res["tx_hash"]

    if state_path:
        state.setdefault("shards", []).append(new_dep)
        state["active_program"] = new_prog
        state["active_circle"] = new_circle
        state["last_rollover_at"] = summary["ts"]
        state_path.write_text(json.dumps(state, indent=2) + "\n")

    print(json.dumps(summary, indent=2))


if __name__ == "__main__":
    main()
