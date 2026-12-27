#!/usr/bin/env node
import crypto from 'node:crypto';
import fs from 'node:fs';
import path from 'node:path';
import { fileURLToPath } from 'node:url';

const __dir = path.dirname(fileURLToPath(import.meta.url));
const ROOT = path.resolve(__dir, '..');
const B58 = '123456789ABCDEFGHJKLMNPQRSTUVWXYZabcdefghijkmnopqrstuvwxyz';
const PKCS8_ED25519 = Buffer.from('302e020100300506032b657004220420', 'hex');
const CIRCLE_RE = /^oct[1-9A-HJ-NP-Za-km-z]{44}$/;

const MIME = {
  '.html': 'text/html',
  '.css': 'text/css',
  '.js': 'application/javascript',
  '.json': 'application/json',
  '.svg': 'image/svg+xml',
  '.png': 'image/png',
  '.jpg': 'image/jpeg',
  '.webp': 'image/webp',
  '.txt': 'text/plain'
};

function b58Encode(buf) {
  let n = BigInt('0x' + (buf.toString('hex') || '0'));
  const out = [];
  while (n > 0n) {
    out.push(B58[Number(n % 58n)]);
    n /= 58n;
  }
  for (const b of buf) {
    if (b === 0) out.push(B58[0]);
    else break;
  }
  return out.reverse().join('');
}

function h256(tag, parts) {
  const h = crypto.createHash('sha256');
  h.update(Buffer.from(tag, 'utf8'));
  h.update(Buffer.from([0]));
  for (const p of parts) {
    const buf = Buffer.isBuffer(p) ? p : Buffer.from(p, 'utf8');
    const len = Buffer.alloc(4);
    len.writeUInt32BE(buf.length, 0);
    h.update(len);
    h.update(buf);
  }
  return h.digest();
}

export function deriveCircleId(deployer, nonce, deployBody) {
  const payloadHash = h256('octra:circle_deploy_payload:v1', [deployBody]).toString('hex');
  const nonceBe = Buffer.alloc(8);
  nonceBe.writeBigUInt64BE(BigInt(nonce), 0);
  const seed = h256('octra:circle_deploy_id:v1', [deployer, nonceBe, payloadHash]);
  let b58 = b58Encode(seed);
  if (!b58) b58 = '1'.repeat(44);
  while (b58.length < 44) b58 += b58;
  return 'oct' + b58.slice(0, 44);
}

export function deployPayloadJson(codeB64) {
  return JSON.stringify({
    runtime: 'wasm_v1',
    privacy_class: 'public',
    browser_mode: 'gateway_allowed',
    resource_mode: 'public_resources',
    code_b64: codeB64,
    policy_hash: null,
    members_root: null,
    export_policy: null,
    limits: {
      max_stable_bytes: '33554432',
      max_assets_bytes: '33554432',
      max_inline_value: '65536',
      max_wasm_bytes: '33554432'
    }
  });
}

function assetOu(b64Len) {
  const raw = Math.ceil(b64Len / 4) * 3;
  const tiers = [
    [4096, 5000], [16384, 10000], [32768, 20000], [131072, 40000],
    [524288, 80000], [2097152, 160000], [8388608, 320000]
  ];
  for (const [lim, ou] of tiers) if (raw <= lim) return ou;
  return 640000;
}

function canonicalTx(tx) {
  let s = `{"from":${JSON.stringify(tx.from)},"to_":${JSON.stringify(tx.to_)},"amount":${JSON.stringify(tx.amount)},"nonce":${tx.nonce},"ou":${JSON.stringify(tx.ou)},"timestamp":${tx.timestamp},"op_type":${JSON.stringify(tx.op_type || 'standard')}`;
  if (tx.encrypted_data) s += `,"encrypted_data":${JSON.stringify(tx.encrypted_data)}`;
  if (tx.message) s += `,"message":${JSON.stringify(tx.message)}`;
  return s + '}';
}

export class Rpc {
  constructor(urls) {
    this.urls = (Array.isArray(urls) ? urls : [urls]).filter(Boolean);
    if (!this.urls.length) throw new Error('at least one rpc url required');
  }

  async call(method, params = [], retries = 5) {
    const body = JSON.stringify({ jsonrpc: '2.0', id: 1, method, params });
    let lastErr;
    for (let i = 0; i < retries; i++) {
      const url = this.urls[i % this.urls.length];
      try {
        const res = await fetch(url, {
          method: 'POST',
          headers: { 'Content-Type': 'application/json' },
          body,
          signal: AbortSignal.timeout(30000)
        });
        const data = await res.json();
        if (data.error && (data.error.code === -32012 || data.error.code === -32005) && i + 1 < retries) {
          await sleep(350 * (i + 1));
          continue;
        }
        return data;
      } catch (err) {
        lastErr = err;
        if (i + 1 < retries) await sleep(400 * (i + 1));
      }
    }
    throw lastErr || new Error('rpc failed');
  }

  async view(circleId, method, params = []) {
    const r = await this.call('circle_view', [circleId, method, params]);
    if (r.error) throw new Error(`circle_view ${method}: ${JSON.stringify(r.error)}`);
    const val = r.result && typeof r.result === 'object' && 'result' in r.result ? r.result.result : r.result;
    return val;
  }

  async viewJson(circleId, method, params = []) {
    const val = await this.view(circleId, method, params);
    if (typeof val === 'string') return JSON.parse(val);
    return val;
  }

  async walkShards(rootCircle, maxHops = 64) {
    const out = [];
    const seen = new Set();
    let cur = rootCircle;
    for (let i = 0; i < maxHops && cur && !seen.has(cur); i++) {
      seen.add(cur);
      const meta = await this.viewJson(cur, 'get_meta', []);
      out.push({ circle: cur, meta });
      cur = meta.next_circle || '';
    }
    return out;
  }
}

export class Signer {
  constructor(rpc, privB64, pubB64, address) {
    this.rpc = rpc;
    this.address = address;
    this.pubB64 = pubB64;
    const raw = Buffer.from(privB64, 'base64');
    this.key = crypto.createPrivateKey({
      key: Buffer.concat([PKCS8_ED25519, raw]),
      format: 'der',
      type: 'pkcs8'
    });
  }

  static fromFile(rpc, filePath, account) {
    let raw = JSON.parse(fs.readFileSync(filePath, 'utf8'));
    if (account && raw[account]) raw = raw[account];
    return new Signer(rpc, raw.private_key, raw.public_key, raw.address);
  }

  async balance() {
    const r = await this.rpc.call('octra_balance', [this.address]);
    return r.result || {};
  }

  async nextNonce() {
    const b = await this.balance();
    return Math.max(Number(b.nonce || 0), Number(b.pending_nonce || 0)) + 1;
  }

  async submit(to, amount, ou, opType = 'standard', encryptedData = null, message = null, nonce = null) {
    const t0 = Date.now();
    const useNonce = nonce ?? await this.nextNonce();
    const tx = {
      from: this.address,
      to_: to,
      amount: String(amount),
      nonce: useNonce,
      ou: String(ou),
      timestamp: Date.now() / 1000,
      op_type: opType
    };
    if (encryptedData) tx.encrypted_data = encryptedData;
    if (message) tx.message = message;
    const sig = crypto.sign(null, Buffer.from(canonicalTx(tx), 'utf8'), this.key).toString('base64');
    const env = { ...tx, signature: sig, public_key: this.pubB64 };
    const sub = await this.rpc.call('octra_submit', [env]);
    if (sub.error) return { ok: false, stage: 'submit', error: sub.error, elapsed_ms: Date.now() - t0 };
    const txHash = sub.result?.tx_hash || sub.result?.hash;
    if (!txHash) return { ok: false, stage: 'submit', result: sub.result, elapsed_ms: Date.now() - t0 };

    let last = {};
    let rcpt = null;
    for (let i = 0; i < 45; i++) {
      await sleep(3000);
      last = (await this.rpc.call('octra_transaction', [txHash])).result || {};
      if (last.status && last.status !== 'pending') break;
      if (opType === 'circle_call' && i >= 2) {
        const r = (await this.rpc.call('contract_receipt', [txHash])).result;
        if (r && typeof r === 'object' && 'success' in r) {
          rcpt = r;
          last = { status: 'confirmed', epoch: r.epoch };
          break;
        }
      }
    }
    const out = {
      ok: last.status === 'confirmed',
      tx_hash: txHash,
      nonce: useNonce,
      ou,
      op_type: opType,
      status: last.status,
      epoch: last.epoch,
      tx_error: last.error,
      elapsed_ms: Date.now() - t0
    };
    if (opType === 'circle_call' && out.ok) {
      rcpt = rcpt || (await this.rpc.call('contract_receipt', [txHash])).result;
      if (rcpt && typeof rcpt === 'object') {
        out.receipt_success = rcpt.success;
        out.receipt_return = rcpt.return_value;
        out.receipt_effort = rcpt.effort;
        out.receipt_error = rcpt.error;
        if (rcpt.success === false) out.ok = false;
      }
    }
    return out;
  }

  async circleCall(circleId, method, params = [], ou = 5000, amount = '0') {
    return this.submit(circleId, amount, ou, 'circle_call', method, JSON.stringify(params));
  }

  async deployWasmCircle(wasmPath) {
    const codeB64 = fs.readFileSync(wasmPath).toString('base64');
    const body = deployPayloadJson(codeB64);
    const nonce = await this.nextNonce();
    const circleId = deriveCircleId(this.address, nonce, body);
    const ou = Math.max(200000, codeB64.length * 16 + 4096);
    const res = await this.submit(circleId, '0', ou, 'deploy_circle', null, body, nonce);
    return { ...res, circle_id: circleId };
  }

  async uploadAsset(circleId, remotePath, localPath, contentType) {
    const raw = fs.readFileSync(localPath);
    const b64 = raw.toString('base64');
    const ct = contentType || MIME[path.extname(localPath).toLowerCase()] || 'application/octet-stream';
    const meta = JSON.stringify({ path: remotePath, content_type: ct, encoding: 'identity' });
    return this.submit(circleId, '0', assetOu(b64.length), 'circle_asset_put', b64, meta);
  }

  async uploadDir(circleId, dirPath) {
    const results = [];
    const walk = (cur) => {
      for (const entry of fs.readdirSync(cur, { withFileTypes: true })) {
        if (entry.name.startsWith('.')) continue;
        const full = path.join(cur, entry.name);
        if (entry.isDirectory()) walk(full);
        else {
          const rel = '/' + path.relative(dirPath, full).split(path.sep).join('/');
          results.push([rel, full]);
        }
      }
    };
    walk(dirPath);
    const uploaded = [];
    for (const [rel, full] of results) {
      const r = await this.uploadAsset(circleId, rel, full);
      uploaded.push({ path: rel, ok: r.ok, tx_hash: r.tx_hash, error: r.tx_error || r.error });
      if (!r.ok) return { ok: false, uploaded };
    }
    return { ok: true, uploaded };
  }
}

function sleep(ms) {
  return new Promise((r) => setTimeout(r, ms));
}

function parseFlags(argv) {
  const opts = {};
  const pos = [];
  for (let i = 0; i < argv.length; i++) {
    const a = argv[i];
    if (a.startsWith('--')) {
      const key = a.slice(2);
      const next = argv[i + 1];
      if (!next || next.startsWith('--')) opts[key] = true;
      else { opts[key] = next; i++; }
    } else {
      pos.push(a);
    }
  }
  return { opts, pos };
}

function loadConfig(opts) {
  const cfgPath = opts.config || path.join(ROOT, 'mirror', 'forum.config.json');
  let cfg = {};
  if (fs.existsSync(cfgPath)) cfg = JSON.parse(fs.readFileSync(cfgPath, 'utf8'));
  const rpcUrls = opts.rpc ? [opts.rpc] : (cfg.rpc_urls || (cfg.rpc_url ? [cfg.rpc_url] : ['https://devnet.octrascan.io/rpc']));
  const circle = opts.circle || cfg.root_circle || '';
  return { rpcUrls, circle, cfg };
}

function parseOctRaw(val) {
  const s = String(val).trim();
  if (/^\d+$/.test(s) && Number(s) >= 1000 && !s.includes('.')) return s;
  const [w, f = ''] = s.split('.');
  return (BigInt(w || '0') * 1000000n + BigInt(f.padEnd(6, '0').slice(0, 6))).toString();
}

async function resolveTip(rpc, rootCircle, opts) {
  if (opts.shard) return opts.shard;
  const shards = await rpc.walkShards(rootCircle);
  if (!shards.length) throw new Error('no shard found');
  return shards[shards.length - 1].circle;
}

function print(data, asJson) {
  if (asJson) {
    console.log(JSON.stringify(data, null, 2));
    return;
  }
  console.log(typeof data === 'string' ? data : JSON.stringify(data, null, 2));
}

async function main() {
  const { opts, pos } = parseFlags(process.argv.slice(2));
  const cmd = pos[0];
  if (!cmd || cmd === 'help' || opts.help) {
    console.log(`octra-forum cli (zero-dependency node 20+)

reads:
  meta | shards | feed [--cat N] [--page N] [--limit N]
  thread <tid> [--offset N] [--limit N]
  user <addr> | flags | mod-log | watch [--interval MS]

writes (requires --wallet <json> [--account <name>]):
  deploy --title "..." [--desc "..."] [--cats "General,Dev,Meta"] [--wasm dist/forum.wasm] [--ui circle]
  post --cat <n> --title "..." --body "..." [--media "/media/..."]
  reply <tid> --body "..." [--parent <seq>] [--media "/media/..."]
  edit <tt:0|1> <tid> <seq> --body "..." [--title "..."] [--media "..."]
  vote <tt:0|1> <tid> <seq> <delta:-1|0|1>
  tip <tt:0|1> <tid> <seq> --amount <oct_or_raw>
  flag <tt:0|1> <tid> <seq> --reason "..."
  profile --name "..." [--bio "..."]
  mod <action> <arg1> [arg2] [--note "..."]
  role <addr> <0|1|2> | ban <addr> <0|1> [--note "..."]
  upload-asset <remote_path> <local_file>
  rollover [--wasm dist/forum.wasm] [--ui circle] [--max-bytes N] [--force]

global flags:
  --rpc <url>  --circle <oct...>  --config <path>  --wallet <path>  --account <key>  --ou <n>  --json`);
    return;
  }

  const { rpcUrls, circle } = loadConfig(opts);
  const rpc = new Rpc(rpcUrls);
  const needSigner = () => {
    if (!opts.wallet) throw new Error('--wallet <file.json> required');
    return Signer.fromFile(rpc, opts.wallet, opts.account);
  };

  if (cmd === 'deploy') {
    const signer = needSigner();
    const wasmPath = opts.wasm || path.join(ROOT, 'dist', 'forum.wasm');
    const dep = await signer.deployWasmCircle(wasmPath);
    if (!dep.ok) { print(dep, true); process.exit(1); }
    const init = await signer.circleCall(dep.circle_id, 'init', [
      opts.title || 'Community Forum',
      opts.desc || 'Decentralized forum on Octra',
      opts.cats || 'General\nDevelopment\nMeta',
      opts.prev || '',
      Number(opts['shard-index'] || 1)
    ], Number(opts.ou || 10000));
    if (!init.ok) { print({ deploy: dep, init }, true); process.exit(1); }
    let ui = null;
    if (opts.ui !== 'none') {
      const uiDir = opts.ui && opts.ui !== true ? opts.ui : path.join(ROOT, 'circle');
      if (fs.existsSync(uiDir)) ui = await signer.uploadDir(dep.circle_id, uiDir);
    }
    print({ ok: true, circle_id: dep.circle_id, deploy_tx: dep.tx_hash, init_tx: init.tx_hash, ui }, true);
    return;
  }

  if (!CIRCLE_RE.test(circle)) throw new Error('valid --circle or root_circle in config required');

  if (cmd === 'shards') {
    print(await rpc.walkShards(circle), true);
    return;
  }

  const target = opts.exact ? circle : await resolveTip(rpc, circle, opts);

  if (cmd === 'meta') {
    print(await rpc.viewJson(target, 'get_meta', []), true);
    return;
  }
  if (cmd === 'feed') {
    const cat = opts.cat !== undefined ? Number(opts.cat) : -1;
    const page = Number(opts.page || 1);
    const limit = Number(opts.limit || 20);
    print(await rpc.viewJson(target, 'get_threads', [cat, page, limit]), true);
    return;
  }
  if (cmd === 'thread') {
    const tid = Number(pos[1]);
    const thread = await rpc.viewJson(target, 'get_thread', [tid]);
    const replies = await rpc.viewJson(target, 'get_replies', [tid, Number(opts.offset || 0), Number(opts.limit || 50)]);
    print({ circle: target, thread, replies: replies.replies, total_replies: replies.total }, true);
    return;
  }
  if (cmd === 'user') {
    print(await rpc.viewJson(target, 'get_user', [pos[1]]), true);
    return;
  }
  if (cmd === 'flags') {
    print(await rpc.viewJson(target, 'get_flags', [Number(opts.offset || 0), Number(opts.limit || 30)]), true);
    return;
  }
  if (cmd === 'mod-log') {
    print(await rpc.viewJson(target, 'get_mod_log', [Number(opts.offset || 0), Number(opts.limit || 30)]), true);
    return;
  }
  if (cmd === 'watch') {
    const once = Boolean(opts.once);
    const interval = Number(opts.interval || 5000);
    let lastT = 0;
    let lastP = 0;
    let cur = target;
    while (true) {
      try {
        const shards = await rpc.walkShards(circle);
        const tip = shards[shards.length - 1];
        if (tip.circle !== cur) {
          console.log(JSON.stringify({ event: 'shard_rollover', circle: tip.circle, shard: tip.meta.shard_index }));
          cur = tip.circle;
          lastT = 0;
          lastP = 0;
        }
        if (tip.meta.thread_count > lastT || tip.meta.post_count > lastP || once) {
          const feed = await rpc.viewJson(cur, 'get_threads', [-1, 1, 10]);
          console.log(JSON.stringify({
            event: 'sync',
            circle: cur,
            shard: tip.meta.shard_index,
            threads: tip.meta.thread_count,
            posts: tip.meta.post_count,
            latest: feed.threads.slice(0, 5).map((t) => ({ tid: t.tid, title: t.title, replies: t.replies, score: t.score }))
          }));
          lastT = tip.meta.thread_count;
          lastP = tip.meta.post_count;
        }
      } catch (err) {
        console.error(JSON.stringify({ event: 'error', message: err.message }));
      }
      if (once) break;
      await sleep(interval);
    }
    return;
  }

  const signer = needSigner();
  const ou = Number(opts.ou || 10000);

  if (cmd === 'post') {
    print(await signer.circleCall(target, 'create_thread', [Number(opts.cat || 0), opts.title || '', opts.body || '', opts.media || ''], ou), true);
  } else if (cmd === 'reply') {
    print(await signer.circleCall(target, 'create_reply', [Number(pos[1]), Number(opts.parent || 0), opts.body || '', opts.media || ''], ou), true);
  } else if (cmd === 'edit') {
    print(await signer.circleCall(target, 'edit_post', [Number(pos[1]), Number(pos[2]), Number(pos[3] || 0), opts.title || '', opts.body || '', opts.media || ''], ou), true);
  } else if (cmd === 'vote') {
    print(await signer.circleCall(target, 'vote', [Number(pos[1]), Number(pos[2]), Number(pos[3]), Number(pos[4])], ou), true);
  } else if (cmd === 'tip') {
    const raw = parseOctRaw(opts.amount || '0');
    print(await signer.circleCall(target, 'tip', [Number(pos[1]), Number(pos[2]), Number(pos[3])], ou, raw), true);
  } else if (cmd === 'flag') {
    print(await signer.circleCall(target, 'flag', [Number(pos[1]), Number(pos[2]), Number(pos[3]), opts.reason || ''], ou), true);
  } else if (cmd === 'profile') {
    print(await signer.circleCall(target, 'set_profile', [opts.name || '', opts.bio || ''], ou), true);
  } else if (cmd === 'mod') {
    print(await signer.circleCall(target, 'mod_action', [pos[1], Number(pos[2]), Number(pos[3] || 0), opts.note || ''], ou), true);
  } else if (cmd === 'role') {
    print(await signer.circleCall(target, 'set_role', [pos[1], Number(pos[2])], ou), true);
  } else if (cmd === 'ban') {
    print(await signer.circleCall(target, 'set_ban', [pos[1], Number(pos[2]), opts.note || ''], ou), true);
  } else if (cmd === 'config') {
    print(await signer.circleCall(target, 'set_config', [opts.title || '', opts.desc || '', opts.cats || ''], ou), true);
  } else if (cmd === 'upload-asset') {
    print(await signer.uploadAsset(target, pos[1], pos[2]), true);
  } else if (cmd === 'rollover') {
    const meta = await rpc.viewJson(target, 'get_meta', []);
    const maxBytes = Number(opts['max-bytes'] || 16000000);
    const maxEntries = Number(opts['max-entries'] || 4000);
    if (!opts.force && meta.kv_bytes < maxBytes && meta.kv_entries < maxEntries) {
      print({ ok: true, action: 'noop', circle: target, kv_entries: meta.kv_entries, kv_bytes: meta.kv_bytes }, true);
      return;
    }
    const wasmPath = opts.wasm || path.join(ROOT, 'dist', 'forum.wasm');
    const codeB64 = fs.readFileSync(wasmPath).toString('base64');
    const sp = await signer.circleCall(target, 'spawn_next', [codeB64], Number(opts.ou || 10000));
    if (!sp.ok) { print(sp, true); process.exit(1); }
    const nextMeta = await rpc.viewJson(target, 'get_meta', []);
    const nextId = nextMeta.next_circle;
    const init = await signer.circleCall(nextId, 'init', [
      meta.title,
      meta.description,
      (meta.categories || ['General']).join('\n'),
      target,
      Number(meta.shard_index || 1) + 1
    ], 10000);
    let ui = null;
    if (init.ok && opts.ui !== 'none') {
      const uiDir = opts.ui && opts.ui !== true ? opts.ui : path.join(ROOT, 'circle');
      if (fs.existsSync(uiDir)) ui = await signer.uploadDir(nextId, uiDir);
    }
    print({ ok: init.ok, prev_circle: target, next_circle: nextId, spawn_tx: sp.tx_hash, init_tx: init.tx_hash, ui }, true);
  } else {
    throw new Error(`unknown command: ${cmd}`);
  }
}

if (process.argv[1] && path.resolve(process.argv[1]) === fileURLToPath(import.meta.url)) {
  main().catch((err) => {
    console.error(err.message || err);
    process.exit(1);
  });
}
