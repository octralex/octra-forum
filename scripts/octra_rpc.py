#!/usr/bin/env python3
"""Minimal Octra JSON-RPC client and transaction helpers for Forum deployment."""
import base64
import hashlib
import json
import math
import struct
import time
import urllib.request
from pathlib import Path

B58_ALPH = "123456789ABCDEFGHJKLMNPQRSTUVWXYZabcdefghijkmnopqrstuvwxyz"
_ESCAPES = {'"': '\\"', "\\": "\\\\", "\b": "\\b", "\f": "\\f", "\n": "\\n", "\r": "\\r", "\t": "\\t"}


def b58_encode(data: bytes) -> str:
    n = int.from_bytes(data, "big")
    out = []
    while n > 0:
        n, r = divmod(n, 58)
        out.append(B58_ALPH[r])
    for b in data:
        if b == 0:
            out.append(B58_ALPH[0])
        else:
            break
    return "".join(reversed(out))


def jesc(s: str) -> str:
    out = []
    for ch in s:
        if ch in _ESCAPES:
            out.append(_ESCAPES[ch])
        elif ord(ch) < 0x20:
            out.append("\\u%04x" % ord(ch))
        else:
            out.append(ch)
    return "".join(out)


def canonical_tx(tx: dict) -> str:
    s = (
        '{"from":"%s","to_":"%s","amount":"%s","nonce":%d,"ou":"%s","timestamp":%s,"op_type":"%s"'
        % (
            jesc(tx["from"]),
            jesc(tx["to_"]),
            jesc(tx["amount"]),
            tx["nonce"],
            jesc(tx["ou"]),
            json.dumps(tx["timestamp"]),
            jesc(tx.get("op_type") or "standard"),
        )
    )
    if tx.get("encrypted_data"):
        s += ',"encrypted_data":"%s"' % jesc(tx["encrypted_data"])
    if tx.get("message"):
        s += ',"message":"%s"' % jesc(tx["message"])
    return s + "}"


def h256_raw(tag: str, parts: list[bytes]) -> bytes:
    buf = bytearray()
    buf.extend(tag.encode("utf-8"))
    buf.append(0)
    for p in parts:
        buf.extend(struct.pack(">I", len(p)))
        buf.extend(p)
    return hashlib.sha256(buf).digest()


def derive_circle_id(deployer: str, deploy_nonce: int, deploy_body: str) -> str:
    payload_hash_hex = h256_raw("octra:circle_deploy_payload:v1", [deploy_body.encode("utf-8")]).hex()
    nonce_be = struct.pack(">Q", deploy_nonce)
    seed = h256_raw(
        "octra:circle_deploy_id:v1",
        [deployer.encode("utf-8"), nonce_be, payload_hash_hex.encode("utf-8")],
    )
    b58 = b58_encode(seed)
    if len(b58) >= 44:
        part = b58[:44]
    elif not b58:
        part = "1" * 44
    else:
        ext = b58
        i = 0
        while len(ext) < 44:
            ext += b58[i % len(b58)]
            i += 1
        part = ext[:44]
    return "oct" + part


def asset_ou_tier(b64_len: int) -> int:
    raw_limit = ((b64_len + 3) // 4) * 3
    for limit, ou in (
        (4096, 5000),
        (16384, 10000),
        (32768, 20000),
        (131072, 40000),
        (524288, 80000),
        (2097152, 160000),
        (8388608, 320000),
    ):
        if raw_limit <= limit:
            return ou
    return 640000


def parse_meta(raw: str) -> dict:
    p = (raw or "").split("|")
    return {
        "spec": p[0] if len(p) > 0 else "",
        "privacy": int(p[1]) if len(p) > 1 and p[1].isdigit() else 0,
        "entry_count": int(p[2]) if len(p) > 2 and p[2].isdigit() else 0,
        "estimated_work": int(p[3]) if len(p) > 3 and p[3].isdigit() else 0,
        "work_cap": int(p[4]) if len(p) > 4 and p[4].isdigit() else 20_000_000,
        "category_count": int(p[5]) if len(p) > 5 and p[5].isdigit() else 0,
        "thread_count": int(p[6]) if len(p) > 6 and p[6].isdigit() else 0,
        "post_count": int(p[7]) if len(p) > 7 and p[7].isdigit() else 0,
        "open_flag_count": int(p[8]) if len(p) > 8 and p[8].isdigit() else 0,
        "mod_log_count": int(p[9]) if len(p) > 9 and p[9].isdigit() else 0,
        "readonly_archive": int(p[10]) if len(p) > 10 and p[10].isdigit() else 0,
    }


def parse_shard(raw: str) -> dict:
    if not raw:
        return {
            "shard_idx": 1,
            "prev_circle": "",
            "prev_program": "",
            "next_circle": "",
            "next_program": "",
            "archived": 0,
            "rollover_pct": 75,
            "spawner": "",
        }
    p = raw.split("|")
    return {
        "shard_idx": int(p[0]) if len(p) > 0 and p[0].isdigit() else 1,
        "prev_circle": p[1] if len(p) > 1 else "",
        "prev_program": p[2] if len(p) > 2 else "",
        "next_circle": p[3] if len(p) > 3 else "",
        "next_program": p[4] if len(p) > 4 else "",
        "archived": int(p[5]) if len(p) > 5 and p[5].isdigit() else 0,
        "rollover_pct": int(p[6]) if len(p) > 6 and p[6].isdigit() else 75,
        "spawner": p[7] if len(p) > 7 else "",
    }


def quote_call_ou(meta: dict) -> int:
    est = meta.get("estimated_work", 0) + 600_000
    return max(2000, math.ceil(est / 1000))


class RpcClient:
    def __init__(self, rpc_url: str | list[str], user_agent: str = "forum-cli/1.1"):
        if isinstance(rpc_url, list):
            self.rpc_urls = [u for u in rpc_url if u]
        else:
            self.rpc_urls = [rpc_url]
        if not self.rpc_urls:
            raise ValueError("At least one RPC URL is required")
        self.rpc_url = self.rpc_urls[0]
        self.user_agent = user_agent

    def call(self, method: str, params: list, timeout: int = 30, retries: int = 5) -> dict:
        payload = json.dumps({"jsonrpc": "2.0", "id": 1, "method": method, "params": params}).encode()
        last_exc: Exception | None = None
        last: dict = {}
        for attempt in range(retries):
            url = self.rpc_urls[attempt % len(self.rpc_urls)]
            try:
                req = urllib.request.Request(
                    url,
                    data=payload,
                    headers={"Content-Type": "application/json", "User-Agent": self.user_agent},
                )
                with urllib.request.urlopen(req, timeout=timeout) as resp:
                    last = json.loads(resp.read().decode())
                err = last.get("error")
                if isinstance(err, dict) and err.get("code") in (-32012, -32005) and attempt + 1 < retries:
                    time.sleep(0.35 * (attempt + 1))
                    continue
                self.rpc_url = url
                return last
            except Exception as exc:
                last_exc = exc
                if attempt + 1 < retries:
                    time.sleep(0.4 * (attempt + 1))
        if last:
            return last
        if last_exc:
            raise last_exc
        return {}

    def view(self, program_addr: str, method: str, params: list) -> str:
        resp = self.call("contract_call", [program_addr, method, params])
        if "error" in resp:
            raise RuntimeError(f"view {method} failed: {resp['error']}")
        res = resp.get("result") or {}
        val = res.get("result") if isinstance(res, dict) else res
        return "" if val is None else str(val)

    def walk_shards(self, root_program: str, root_circle: str = "", max_hops: int = 64) -> list[dict]:
        shards = []
        seen = set()
        cur_p = root_program
        cur_c = root_circle
        for _ in range(max_hops):
            if not cur_p or cur_p in seen:
                break
            seen.add(cur_p)
            meta = parse_meta(self.view(cur_p, "get_meta", []))
            shard = parse_shard(self.view(cur_p, "get_shard", []))
            shards.append({
                "index": shard["shard_idx"],
                "program": cur_p,
                "circle": cur_c,
                "meta": meta,
                "shard": shard,
            })
            nxt_p = shard.get("next_program") or ""
            nxt_c = shard.get("next_circle") or ""
            if nxt_p and nxt_p not in seen:
                cur_p, cur_c = nxt_p, nxt_c
            else:
                break
        return shards


class Signer:
    def __init__(self, rpc: RpcClient, priv_b64: str, pub_b64: str, address: str):
        from cryptography.hazmat.primitives import serialization
        from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey

        self.rpc = rpc
        self.address = address
        self.pub_b64 = pub_b64
        self._key = Ed25519PrivateKey.from_private_bytes(base64.b64decode(priv_b64))
        derived_pub = base64.b64encode(
            self._key.public_key().public_bytes(serialization.Encoding.Raw, serialization.PublicFormat.Raw)
        ).decode()
        if derived_pub != pub_b64:
            raise RuntimeError("Signer public key mismatch")

    @classmethod
    def from_file(cls, rpc: RpcClient, path: Path, key_name: str | None = None) -> "Signer":
        raw = json.loads(path.read_text())
        if key_name and key_name in raw:
            raw = raw[key_name]
        return cls(rpc, raw["private_key"], raw["public_key"], raw["address"])

    def balance_info(self) -> dict:
        return self.rpc.call("octra_balance", [self.address]).get("result") or {}

    def submit_and_confirm(
        self,
        to_: str,
        amount: str,
        ou: int,
        op_type: str = "standard",
        encrypted_data: str | None = None,
        message: str | None = None,
        nonce: int | None = None,
        tries: int = 30,
        wait_s: float = 4.0,
    ) -> dict:
        t0 = time.monotonic()
        if nonce is None:
            bi = self.balance_info()
            nonce = max(int(bi.get("nonce", 0)), int(bi.get("pending_nonce", 0))) + 1
        tx = {
            "from": self.address,
            "to_": to_,
            "amount": str(amount),
            "nonce": nonce,
            "ou": str(ou),
            "timestamp": time.time(),
            "op_type": op_type,
            "encrypted_data": encrypted_data,
            "message": message,
        }
        sig = base64.b64encode(self._key.sign(canonical_tx(tx).encode("utf-8"))).decode()
        env = {
            "from": tx["from"],
            "to_": tx["to_"],
            "amount": tx["amount"],
            "nonce": tx["nonce"],
            "ou": tx["ou"],
            "timestamp": tx["timestamp"],
            "signature": sig,
            "public_key": self.pub_b64,
        }
        for k in ("op_type", "encrypted_data", "message"):
            if tx.get(k):
                env[k] = tx[k]
        sub = self.rpc.call("octra_submit", [env], timeout=45)
        if "error" in sub:
            return {"ok": False, "stage": "submit", "error": sub["error"], "elapsed_ms": int((time.monotonic() - t0) * 1000)}
        res = sub.get("result") or {}
        tx_hash = res.get("tx_hash") or res.get("hash")
        if not tx_hash:
            return {"ok": False, "stage": "submit", "result": res, "elapsed_ms": int((time.monotonic() - t0) * 1000)}
        last = {}
        for _ in range(tries):
            time.sleep(wait_s)
            last = self.rpc.call("octra_transaction", [tx_hash]).get("result") or {}
            st = last.get("status")
            if st and st != "pending":
                break
        out = {
            "ok": last.get("status") == "confirmed",
            "tx_hash": tx_hash,
            "nonce": nonce,
            "ou": ou,
            "op_type": op_type,
            "status": last.get("status"),
            "epoch": last.get("epoch"),
            "tx_error": last.get("error"),
            "elapsed_ms": int((time.monotonic() - t0) * 1000),
        }
        if op_type in ("circle_call", "program_exec", "call") and out["ok"]:
            rcpt = self.rpc.call("contract_receipt", [tx_hash]).get("result")
            if isinstance(rcpt, dict):
                out["receipt_success"] = rcpt.get("success")
                out["receipt_effort"] = rcpt.get("effort")
                out["receipt_error"] = rcpt.get("error")
                if rcpt.get("success") is False:
                    out["ok"] = False
        return out

    def program_exec(self, program_addr: str, method: str, params: list, ou: int = 3000, amount: str = "0") -> dict:
        return self.submit_and_confirm(
            program_addr,
            amount,
            ou,
            op_type="program_exec",
            encrypted_data=method,
            message=json.dumps(params, separators=(",", ":")),
        )


def deploy_shard(
    rpc: RpcClient,
    signer: Signer,
    contract_path: Path,
    circle_dir: Path,
    shard_index: int = 1,
    prev_circle: str = "",
    prev_program: str = "",
    forum_config_override: dict | None = None,
) -> dict:
    src = contract_path.read_text()
    comp = rpc.call(
        "octra_compileAmlMulti",
        [{"files": [{"path": "Forum.aml", "source": src}], "main": "Forum.aml"}],
        timeout=45,
    )
    if "error" in comp:
        raise RuntimeError(f"Compile failed: {comp['error']}")
    c_res = comp["result"]
    deploy_payload = c_res["deploy_payload"]
    fee_resp = rpc.call("octra_recommendedFee", ["program_deploy", {"encrypted_data_len": len(deploy_payload)}])
    fee_min = int((fee_resp.get("result") or {}).get("minimum", 200_000 + ((len(deploy_payload) + 1023) // 1024) * 1000))
    src_u = (len(src.encode("utf-8")) + 31) // 32
    compile_ou = 4 * (src_u + src_u * src_u) + 16 * len(deploy_payload) + 600_000
    prog_ou = max(fee_min, compile_ou)

    bi = signer.balance_info()
    prog_nonce = max(int(bi.get("nonce", 0)), int(bi.get("pending_nonce", 0))) + 1
    addr_resp = rpc.call("octra_computeContractAddress", [c_res["bytecode"], signer.address, prog_nonce])
    program_addr = (addr_resp.get("result") or {}).get("address")
    if not program_addr:
        raise RuntimeError(f"computeContractAddress failed: {addr_resp}")

    prog_res = signer.submit_and_confirm(
        program_addr, "0", prog_ou, op_type="program_deploy", encrypted_data=deploy_payload, nonce=prog_nonce
    )
    if not prog_res["ok"]:
        raise RuntimeError(f"program_deploy failed: {prog_res}")

    deploy_body = (
        '{"runtime":"octb","privacy_class":"public","browser_mode":"native_sealed",'
        '"resource_mode":"public_resources","code_b64":null,'
        '"policy_hash":null,"members_root":null,"export_policy":null,'
        '"limits":{"max_stable_bytes":"33554432","max_assets_bytes":"33554432",'
        '"max_inline_value":"65536","max_wasm_bytes":"33554432"}}'
    )
    bi2 = signer.balance_info()
    deploy_nonce = max(int(bi2.get("nonce", 0)), int(bi2.get("pending_nonce", 0))) + 1
    circle_id = derive_circle_id(signer.address, deploy_nonce, deploy_body)
    circle_res = signer.submit_and_confirm(
        circle_id, "0", 200_000, op_type="deploy_circle", message=deploy_body, nonce=deploy_nonce
    )
    if not circle_res["ok"]:
        raise RuntimeError(f"deploy_circle failed: {circle_res}")

    asset_specs = [
        ("/index.html", "text/html; charset=utf-8", circle_dir / "index.html"),
        ("/manifest.json", "application/json", circle_dir / "manifest.json"),
        ("/forum.config.json", "application/json", circle_dir / "forum.config.json"),
        ("/assets/style.css", "text/css; charset=utf-8", circle_dir / "assets" / "style.css"),
        ("/assets/app.js", "application/javascript; charset=utf-8", circle_dir / "assets" / "app.js"),
    ]
    media_dir = circle_dir / "media"
    if media_dir.exists():
        mime_map = {".svg": "image/svg+xml", ".png": "image/png", ".jpg": "image/jpeg", ".jpeg": "image/jpeg", ".webp": "image/webp", ".gif": "image/gif"}
        for mf in sorted(media_dir.iterdir()):
            if mf.is_file() and mf.suffix.lower() in mime_map:
                asset_specs.append((f"/media/{mf.name}", mime_map[mf.suffix.lower()], mf))

    asset_txs = []
    for path, ctype, fpath in asset_specs:
        raw_bytes = fpath.read_bytes()
        if path == "/manifest.json":
            mj = json.loads(raw_bytes.decode())
            mj["circle_id"] = circle_id
            mj["program_address"] = program_addr
            mj["shard_index"] = shard_index
            mj["prev_circle"] = prev_circle
            mj["prev_program"] = prev_program
            raw_bytes = (json.dumps(mj, indent=2) + "\n").encode()
        elif path == "/forum.config.json" and forum_config_override:
            cj = json.loads(raw_bytes.decode())
            cj.update(forum_config_override)
            raw_bytes = (json.dumps(cj, indent=2) + "\n").encode()
        b64 = base64.b64encode(raw_bytes).decode()
        ou = asset_ou_tier(len(b64))
        msg = json.dumps({"path": path, "content_type": ctype}, separators=(",", ":"))
        ar = signer.submit_and_confirm(circle_id, "0", ou, op_type="circle_asset_put", encrypted_data=b64, message=msg)
        if not ar["ok"]:
            raise RuntimeError(f"Asset upload failed for {path}: {ar}")
        asset_txs.append({"path": path, "bytes": len(raw_bytes), "ou": ou, "tx_hash": ar["tx_hash"]})

    if shard_index > 1 or prev_circle or prev_program:
        init_res = signer.program_exec(program_addr, "shard_cfg", [signer.address, 75, shard_index, prev_circle, prev_program], ou=3000)
        if not init_res["ok"]:
            raise RuntimeError(f"shard_cfg init failed: {init_res}")

    return {
        "shard_index": shard_index,
        "program_address": program_addr,
        "circle_id": circle_id,
        "circle_uri": f"oct://{circle_id}/index.html",
        "prev_circle": prev_circle,
        "prev_program": prev_program,
        "compile": {"size": c_res["size"], "instructions": c_res["instructions"], "version": c_res["version"]},
        "program_deploy_tx": prog_res["tx_hash"],
        "deploy_circle_tx": circle_res["tx_hash"],
        "assets": asset_txs,
    }
