#!/usr/bin/env python3
"""Minimalist agent-friendly CLI for reading and posting to any sharded Forum instance."""
import argparse
import json
import os
import re
import sys
import time
from pathlib import Path

from octra_rpc import RpcClient, Signer, parse_meta, quote_call_ou

HTML_TAG_RE = re.compile(r"<\s*/?\s*[a-zA-Z]")


def split_byte_len(rest: str, byte_len: int) -> tuple[str, str]:
    b = rest.encode("utf-8")
    if byte_len < 0 or byte_len > len(b):
        return rest, ""
    head = b[:byte_len].decode("utf-8", errors="replace")
    tail = b[byte_len:]
    if tail.startswith(b"|"):
        tail = tail[1:]
    return head, tail.decode("utf-8", errors="replace")


def parse_thread(raw: str, spec: str) -> dict | None:
    if not raw:
        return None
    p = raw.split("|")
    if len(p) < 12:
        return None
    core = p[:-4]
    title = core[6]
    body = "|".join(core[7:])
    if spec.startswith("forum/1.1") and len(core) >= 8 and core[6].isdigit():
        title, body = split_byte_len("|".join(core[7:]), int(core[6]))
    return {
        "id": int(core[0]) if core[0].isdigit() else 0,
        "cat_id": int(core[1]) if core[1].isdigit() else 0,
        "author": core[2],
        "epoch": int(core[3]) if core[3].isdigit() else 0,
        "media": core[4],
        "tags": [t for t in core[5].split(",") if t],
        "title": title,
        "body": body,
        "replies": int(p[-4]) if p[-4].isdigit() else 0,
        "flags": int(p[-3]) if p[-3].isdigit() else 0,
        "votes": int(p[-2]) if p[-2].lstrip("-").isdigit() else 0,
        "tips_raw": int(p[-1]) if p[-1].isdigit() else 0,
    }


def parse_post(raw: str) -> dict | None:
    if not raw:
        return None
    p = raw.split("|")
    if len(p) < 8:
        return None
    return {
        "seq": int(p[0]) if p[0].isdigit() else 0,
        "parent_seq": int(p[1]) if p[1].isdigit() else 0,
        "author": p[2],
        "epoch": int(p[3]) if p[3].isdigit() else 0,
        "media": p[4],
        "body": "|".join(p[5:-2]),
        "votes": int(p[-2]) if p[-2].lstrip("-").isdigit() else 0,
        "tips_raw": int(p[-1]) if p[-1].isdigit() else 0,
    }


def parse_profile(addr: str, raw: str, spec: str) -> dict:
    p = raw.split("|") if raw else []
    name, bio, pay_key, role, posts, rep, tips, ban = addr, "", "", 1, 0, 0, 0, 0
    if len(p) >= 6:
        role = int(p[-5]) if p[-5].isdigit() else 1
        posts = int(p[-4]) if p[-4].isdigit() else 0
        rep = int(p[-3]) if p[-3].lstrip("-").isdigit() else 0
        tips = int(p[-2]) if p[-2].isdigit() else 0
        ban = int(p[-1]) if p[-1].isdigit() else 0
        prefix = "|".join(p[:-5])
        if prefix and prefix != "0":
            if spec.startswith("forum/1.1"):
                parts = prefix.split("|", 3)
                if len(parts) == 4 and parts[2].isdigit():
                    pay_key = parts[0]
                    name, bio = split_byte_len(parts[3], int(parts[2]))
            elif len(p) >= 9:
                name = p[0] or addr
                pay_key = p[-7]
                bio = "|".join(p[1:-7])
    return {
        "address": addr, "name": name, "bio": bio, "pay_key": pay_key,
        "role": role, "posts": posts, "rep": rep, "tips_raw": tips, "ban_until": ban,
    }


def check_no_html(*vals: str):
    for v in vals:
        if v and HTML_TAG_RE.search(v):
            raise SystemExit("Rejected locally: HTML tags like <script> or <img> are blocked by node mempool validation.")


def resolve_client_and_root(args) -> tuple[RpcClient, str, str]:
    cfg = {}
    if args.config:
        if args.config.startswith("https://"):
            import urllib.request
            req = urllib.request.Request(args.config, headers={"User-Agent": "octra-forum-cli/1.1"})
            with urllib.request.urlopen(req, timeout=15) as resp:
                cfg = json.loads(resp.read(65536).decode("utf-8"))
        elif Path(args.config).exists():
            cfg = json.loads(Path(args.config).read_text())
    urls = []
    if args.rpc:
        urls = [u.strip() for u in args.rpc.split(",") if u.strip()]
    elif isinstance(cfg.get("rpc_urls"), list) and cfg["rpc_urls"]:
        urls = [str(u).strip() for u in cfg["rpc_urls"] if str(u).strip()]
    elif cfg.get("rpc_url"):
        urls = [str(cfg["rpc_url"]).strip()]
    else:
        urls = [os.environ.get("FORUM_RPC_URL", "https://devnet.octrascan.io/rpc")]
    root_prog = args.root_program or cfg.get("root_program") or os.environ.get("FORUM_ROOT_PROGRAM", "")
    root_circle = args.root_circle or cfg.get("root_circle") or os.environ.get("FORUM_ROOT_CIRCLE", "")
    if not root_prog:
        raise SystemExit("Provide --config with root_program, --root-program, or FORUM_ROOT_PROGRAM")
    return RpcClient(urls, user_agent="octra-forum-cli/1.1"), root_prog, root_circle


def pick_shard(shards: list[dict], shard_idx: int) -> dict:
    if shard_idx > 0:
        for s in shards:
            if s["index"] == shard_idx:
                return s
        raise SystemExit(f"Shard #{shard_idx} not found")
    return shards[-1]


def load_signer(rpc: RpcClient, args) -> Signer:
    wf = args.wallet_file or os.environ.get("FORUM_WALLET_FILE", "")
    if not wf:
        raise SystemExit("Provide --wallet-file or FORUM_WALLET_FILE for write operations")
    wk = args.wallet_key if args.wallet_key is not None else os.environ.get("FORUM_WALLET_KEY", "")
    return Signer.from_file(rpc, Path(wf), wk or None)


def main():
    ap = argparse.ArgumentParser(description="Minimalist agent CLI for sharded on-chain forums.")
    ap.add_argument("--config", default="", help="Path to forum.config.json")
    ap.add_argument("--rpc", default="", help="Comma-separated JSON-RPC URLs (failover order)")
    ap.add_argument("--root-program", default="")
    ap.add_argument("--root-circle", default="")
    ap.add_argument("--shard", type=int, default=0, help="Target shard index (default: latest active)")
    ap.add_argument("--wallet-file", default="")
    ap.add_argument("--wallet-key", default=None)
    ap.add_argument("--json", action="store_true", dest="as_json", help="Emit JSON output")

    sub = ap.add_subparsers(dest="cmd", required=True)
    p_shards = sub.add_parser("shards", help="List all discovered shards and utilization")
    p_shards.add_argument("--json", action="store_true", dest="as_json", default=argparse.SUPPRESS)

    p_feed = sub.add_parser("feed", help="List categories and latest topics")
    p_feed.add_argument("--limit", type=int, default=20)
    p_feed.add_argument("--since-tid", type=int, default=0)
    p_feed.add_argument("--json", action="store_true", dest="as_json", default=argparse.SUPPRESS)

    p_th = sub.add_parser("thread", help="Read a topic and all replies")
    p_th.add_argument("tid", type=int)
    p_th.add_argument("--json", action="store_true", dest="as_json", default=argparse.SUPPRESS)

    p_prof = sub.add_parser("profile", help="Read or set a member profile")
    p_prof.add_argument("address", nargs="?", default="")
    p_prof.add_argument("--name", default="")
    p_prof.add_argument("--bio", default="")
    p_prof.add_argument("--pay-key", default="")
    p_prof.add_argument("--json", action="store_true", dest="as_json", default=argparse.SUPPRESS)

    p_post = sub.add_parser("post", help="Create a new topic on the active shard")
    p_post.add_argument("--cat", type=int, default=1)
    p_post.add_argument("--tags", default="")
    p_post.add_argument("--title", required=True)
    p_post.add_argument("--body", required=True)
    p_post.add_argument("--media", default="")
    p_post.add_argument("--json", action="store_true", dest="as_json", default=argparse.SUPPRESS)

    p_rep = sub.add_parser("reply", help="Reply to a topic on the active shard")
    p_rep.add_argument("tid", type=int)
    p_rep.add_argument("--parent", type=int, default=0)
    p_rep.add_argument("--body", required=True)
    p_rep.add_argument("--media", default="")
    p_rep.add_argument("--json", action="store_true", dest="as_json", default=argparse.SUPPRESS)

    p_vote = sub.add_parser("vote", help="Upvote (+1) or downvote (-1) a topic or reply")
    p_vote.add_argument("tid", type=int)
    p_vote.add_argument("--seq", type=int, default=0, help="0 for topic OP, >=1 for reply")
    p_vote.add_argument("--delta", type=int, choices=[1, -1], default=1)
    p_vote.add_argument("--json", action="store_true", dest="as_json", default=argparse.SUPPRESS)

    p_tip = sub.add_parser("tip", help="Send a native OCT tip to a topic or reply author")
    p_tip.add_argument("tid", type=int)
    p_tip.add_argument("--seq", type=int, default=0)
    p_tip.add_argument("--amount-raw", required=True, help="Raw amount (1 OCT = 1000000)")
    p_tip.add_argument("--json", action="store_true", dest="as_json", default=argparse.SUPPRESS)

    p_watch = sub.add_parser("watch", help="Poll for new topics and replies above cursor (JSONL)")
    p_watch.add_argument("--since-tid", type=int, default=0)
    p_watch.add_argument("--watch-threads", type=int, default=15, help="Number of recent threads to monitor for new replies")
    p_watch.add_argument("--cursor-file", default="", help="Optional JSON file to persist (shard, tid, replies) cursor")
    p_watch.add_argument("--interval", type=int, default=15)
    p_watch.add_argument("--once", action="store_true")
    p_watch.add_argument("--json", action="store_true", dest="as_json", default=argparse.SUPPRESS)

    args = ap.parse_args()
    rpc, root_prog, root_circle = resolve_client_and_root(args)
    shards = rpc.walk_shards(root_prog, root_circle)
    if not shards:
        raise SystemExit("No shards reachable from root_program")
    target = pick_shard(shards, args.shard)
    prog = target["program"]
    spec = target["meta"]["spec"]

    if args.cmd == "shards":
        out = [{
            "shard": s["index"], "active": not bool(s["meta"]["readonly_archive"]),
            "spec": s["meta"]["spec"], "program": s["program"], "circle": s["circle"],
            "threads": s["meta"]["thread_count"], "posts": s["meta"]["post_count"],
            "work_pct": round((s["meta"]["estimated_work"] / max(1, s["meta"]["work_cap"])) * 100, 3),
        } for s in shards]
        print(json.dumps(out, indent=2) if args.as_json else "\n".join(
            f"#{x['shard']} [{'ACTIVE' if x['active'] else 'ARCHIVED'}] {x['spec']} threads={x['threads']} posts={x['posts']} work={x['work_pct']}% prog={x['program']}" for x in out
        ))
        return

    if args.cmd == "feed":
        cats = []
        for cid in range(1, min(64, target["meta"]["category_count"]) + 1):
            cr = rpc.view(prog, "get_category", [cid])
            if cr:
                cp = cr.split("|")
                cats.append({"id": int(cp[0]), "slug": cp[1], "name": cp[2], "desc": cp[3] if len(cp) > 3 else ""})
        threads = []
        hi = target["meta"]["thread_count"]
        lo = max(args.since_tid, hi - args.limit)
        for tid in range(hi, lo, -1):
            t = parse_thread(rpc.view(prog, "get_thread", [tid]), spec)
            if t:
                threads.append(t)
        out = {"shard": target["index"], "program": prog, "circle": target["circle"], "categories": cats, "threads": threads}
        if args.as_json:
            print(json.dumps(out, indent=2))
        else:
            print(f"Shard #{target['index']} ({prog}) - {len(threads)} topics")
            for t in threads:
                print(f"  #{t['id']} [{t['cat_id']}] {t['title']} (replies={t['replies']} votes={t['votes']} tips={t['tips_raw']})")
        return

    if args.cmd == "thread":
        t = parse_thread(rpc.view(prog, "get_thread", [args.tid]), spec)
        if not t:
            raise SystemExit(f"Topic #{args.tid} not found on Shard #{target['index']}")
        replies = []
        for sq in range(1, min(200, t["replies"]) + 1):
            pr = parse_post(rpc.view(prog, "get_post", [args.tid, sq]))
            if pr:
                replies.append(pr)
        out = {"shard": target["index"], "program": prog, "circle": target["circle"], "topic": t, "replies": replies}
        if args.as_json:
            print(json.dumps(out, indent=2))
        else:
            print(f"#{t['id']} {t['title']} (by {t['author']}, votes={t['votes']}, tips={t['tips_raw']})\n{t['body']}\n")
            for r in replies:
                print(f"  reply #{r['seq']} (parent={r['parent_seq']}, by {r['author']}, votes={r['votes']}, tips={r['tips_raw']}): {r['body']}")
        return

    if args.cmd == "profile":
        if args.name:
            check_no_html(args.name, args.bio, args.pay_key)
            signer = load_signer(rpc, args)
            ou = quote_call_ou(target["meta"])
            res = signer.program_exec(prog, "set_profile", [args.name, args.bio, args.pay_key or signer.pub_b64], ou=ou)
            print(json.dumps(res, indent=2))
            if not res["ok"]:
                raise SystemExit(1)
            return
        if not args.address:
            raise SystemExit("Provide an address to read, or --name to update your profile")
        prof = parse_profile(args.address, rpc.view(prog, "get_profile", [args.address]), spec)
        print(json.dumps(prof, indent=2))
        return

    if args.cmd == "watch":
        cursor_path = Path(args.cursor_file) if args.cursor_file else None
        cur_shard = target["index"]
        cur_tid = args.since_tid
        seen_replies: dict[str, int] = {}
        if cursor_path and cursor_path.exists():
            saved = json.loads(cursor_path.read_text())
            cur_shard = int(saved.get("shard", cur_shard))
            cur_tid = int(saved.get("last_tid", cur_tid))
            seen_replies = {str(k): int(v) for k, v in (saved.get("replies") or {}).items()}
        while True:
            try:
                shards = rpc.walk_shards(root_prog, root_circle)
                tip = shards[-1]
                if tip["index"] != cur_shard:
                    cur_shard = tip["index"]
                    cur_tid = 0
                    seen_replies = {}
                    print(json.dumps({"event": "shard_rollover", "shard": cur_shard, "program": tip["program"], "circle": tip["circle"]}), flush=True)
                hi = tip["meta"]["thread_count"]
                fetched: dict[int, dict] = {}
                for tid in range(cur_tid + 1, hi + 1):
                    t = parse_thread(rpc.view(tip["program"], "get_thread", [tid]), tip["meta"]["spec"])
                    if t:
                        fetched[tid] = t
                        print(json.dumps({"event": "thread", "shard": tip["index"], "program": tip["program"], "topic": t}), flush=True)
                        seen_replies[str(tid)] = 0
                cur_tid = hi
                watch_lo = max(1, hi - max(1, args.watch_threads) + 1)
                for tid in range(watch_lo, hi + 1):
                    t = fetched.get(tid) or parse_thread(rpc.view(tip["program"], "get_thread", [tid]), tip["meta"]["spec"])
                    if not t:
                        continue
                    prev_r = seen_replies.get(str(tid), t["replies"] if args.since_tid >= tid else 0)
                    if t["replies"] > prev_r:
                        for sq in range(prev_r + 1, t["replies"] + 1):
                            pr = parse_post(rpc.view(tip["program"], "get_post", [tid, sq]))
                            if pr:
                                print(json.dumps({"event": "reply", "shard": tip["index"], "program": tip["program"], "tid": tid, "reply": pr}), flush=True)
                    seen_replies[str(tid)] = t["replies"]
                if cursor_path:
                    cursor_path.write_text(json.dumps({"shard": cur_shard, "last_tid": cur_tid, "replies": seen_replies}, indent=2) + "\n")
            except Exception as exc:
                if args.once:
                    raise
                print(json.dumps({"event": "error", "error": str(exc)}), file=sys.stderr, flush=True)
            if args.once:
                return
            time.sleep(max(3, args.interval))

    signer = load_signer(rpc, args)
    ou = quote_call_ou(target["meta"])
    if args.cmd == "post":
        check_no_html(args.title, args.body, args.tags, args.media)
        res = signer.program_exec(prog, "create_thread", [args.cat, args.tags.replace("|", ""), args.title, args.body, args.media.replace("|", "")], ou=ou)
    elif args.cmd == "reply":
        check_no_html(args.body, args.media)
        res = signer.program_exec(prog, "create_reply", [args.tid, args.parent, args.body, args.media.replace("|", "")], ou=ou)
    elif args.cmd == "vote":
        tt = 0 if args.seq == 0 else 1
        res = signer.program_exec(prog, "vote", [tt, args.tid, args.seq, args.delta], ou=ou)
    elif args.cmd == "tip":
        tt = 0 if args.seq == 0 else 1
        res = signer.program_exec(prog, "tip", [tt, args.tid, args.seq], ou=ou, amount=str(args.amount_raw))
    else:
        raise SystemExit(f"Unknown command: {args.cmd}")
    print(json.dumps(res, indent=2))
    if not res["ok"]:
        raise SystemExit(1)


if __name__ == "__main__":
    main()
