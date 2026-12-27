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
const SEALED_MAGIC = Buffer.from('OCRS1', 'utf8');
const PAD_BYTES = { '4k': 4096, '16k': 16384, '32k': 32768, '128k': 131072 };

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

function frameV2(domain, fields) {
  return domain + fields.map((f) => `|${Buffer.byteLength(f, 'utf8')}:${f}`).join('');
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

export function deployPayloadJson(codeB64, sealed = false) {
  return JSON.stringify({
    runtime: 'wasm_v1',
    privacy_class: sealed ? 'sealed' : 'public',
    browser_mode: sealed ? 'native_sealed' : 'gateway_allowed',
    resource_mode: sealed ? 'sealed_read' : 'public_resources',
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

function sealedDigestSalt(circleId, keyId) {
  return JSON.stringify(['octra:circle:sealed_digest', circleId, keyId]).replace(/\u007f/g, '\\u007f');
}

export function encryptSealedAsset(circleId, keyId, passphrase, plainBuf, paddingClass = '4k', digestMode = 'keyed') {
  const key = crypto.pbkdf2Sync(Buffer.from(passphrase, 'utf8'), Buffer.from(`octra:circle:sealed_read:v1:${circleId}:${keyId}`, 'utf8'), 120000, 32, 'sha256');
  const lenHdr = Buffer.alloc(4);
  lenHdr.writeUInt32BE(plainBuf.length, 0);
  const bare = Buffer.concat([lenHdr, plainBuf]);
  const target = PAD_BYTES[paddingClass] || 0;
  let frame = bare;
  if (target) {
    const aligned = Math.ceil(bare.length / target) * target;
    if (aligned > bare.length) frame = Buffer.concat([bare, crypto.randomBytes(aligned - bare.length)]);
  }
  const nonce = crypto.randomBytes(12);
  const cipher = crypto.createCipheriv('aes-256-gcm', key, nonce);
  const enc = Buffer.concat([cipher.update(frame), cipher.final()]);
  const tag = cipher.getAuthTag();
  const envelope = Buffer.concat([SEALED_MAGIC, nonce, enc, tag]);
  let plaintextHash;
  if (digestMode === 'keyed') {
    const hKey = crypto.pbkdf2Sync(Buffer.from(passphrase, 'utf8'), Buffer.from(sealedDigestSalt(circleId, keyId), 'utf8'), 120000, 32, 'sha256');
    plaintextHash = crypto.createHmac('sha256', hKey).update(plainBuf).digest('hex');
  } else {
    plaintextHash = crypto.createHash('sha256').update(plainBuf).digest('hex');
  }
  return { ciphertext_b64: envelope.toString('base64'), plaintext_hash: plaintextHash };
}

export function decryptSealedAsset(circleId, asset, passphrase) {
  const env = Buffer.from(asset.ciphertext_b64, 'base64');
  if (env.length < 5 + 12 + 16 || !env.subarray(0, 5).equals(SEALED_MAGIC)) {
    throw new Error('invalid sealed envelope');
  }
  const nonce = env.subarray(5, 17);
  const tag = env.subarray(env.length - 16);
  const ct = env.subarray(17, env.length - 16);
  const key = crypto.pbkdf2Sync(Buffer.from(passphrase, 'utf8'), Buffer.from(`octra:circle:sealed_read:v1:${circleId}:${asset.key_id}`, 'utf8'), 120000, 32, 'sha256');
  const dec = crypto.createDecipheriv('aes-256-gcm', key, nonce);
  dec.setAuthTag(tag);
  const frame = Buffer.concat([dec.update(ct), dec.final()]);
  if (frame.length < 4) throw new Error('invalid sealed frame');
  const size = frame.readUInt32BE(0);
  if (size > frame.length - 4) throw new Error('invalid sealed payload length');
  const plain = frame.subarray(4, 4 + size);
  const sha = crypto.createHash('sha256').update(plain).digest('hex');
  const hKey = crypto.pbkdf2Sync(Buffer.from(passphrase, 'utf8'), Buffer.from(sealedDigestSalt(circleId, asset.key_id), 'utf8'), 120000, 32, 'sha256');
  const keyed = crypto.createHmac('sha256', hKey).update(plain).digest('hex');
  if (asset.plaintext_hash && sha !== asset.plaintext_hash && keyed !== asset.plaintext_hash) {
    throw new Error('plaintext hash mismatch');
  }
  return plain;
}

export function deriveForumKey(passphrase, salt) {
  return crypto.pbkdf2Sync(Buffer.from(passphrase, 'utf8'), Buffer.from(`octra:forum:e2e:v1:${salt}`, 'utf8'), 120000, 32, 'sha256');
}

export function e2eEncrypt(text, key) {
  if (!text) return '';
  const nonce = crypto.randomBytes(12);
  const c = crypto.createCipheriv('aes-256-gcm', key, nonce);
  const enc = Buffer.concat([c.update(Buffer.from(text, 'utf8')), c.final(), c.getAuthTag()]);
  return 'E2E1:' + Buffer.concat([nonce, enc]).toString('base64');
}

export function e2eDecrypt(val, key) {
  if (typeof val !== 'string' || !val.startsWith('E2E1:')) return val;
  if (!key) return '[encrypted]';
  try {
    const raw = Buffer.from(val.slice(5), 'base64');
    if (raw.length < 28) return '[encrypted]';
    const nonce = raw.subarray(0, 12);
    const tag = raw.subarray(raw.length - 16);
    const ct = raw.subarray(12, raw.length - 16);
    const d = crypto.createDecipheriv('aes-256-gcm', key, nonce);
    d.setAuthTag(tag);
    return Buffer.concat([d.update(ct), d.final()]).toString('utf8');
  } catch (_) {
    return '[encrypted]';
  }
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

  async view(circleId, method, params = [], signer = null) {
    let r = await this.call('circle_view', [circleId, method, params]);
    if (r.error && signer) {
      r = await signer.viewAuthRaw(circleId, method, params);
    }
    if (r.error) throw new Error(`circle_view ${method}: ${JSON.stringify(r.error)}`);
    return r.result && typeof r.result === 'object' && 'result' in r.result ? r.result.result : r.result;
  }

  async viewJson(circleId, method, params = [], signer = null) {
    const val = await this.view(circleId, method, params, signer);
    return typeof val === 'string' ? JSON.parse(val) : val;
  }

  async walkShards(rootCircle, maxHops = 64, signer = null) {
    const out = [];
    const seen = new Set();
    let cur = rootCircle;
    for (let i = 0; i < maxHops && cur && !seen.has(cur); i++) {
      seen.add(cur);
      const meta = await this.viewJson(cur, 'get_meta', [], signer);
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

  signCircleAuth(op, circleId, subject = '') {
    const msg = frameV2('octra_circle_auth_v2', [op, circleId, this.address, subject]);
    return crypto.sign(null, Buffer.from(msg, 'utf8'), this.key).toString('base64');
  }

  async viewAuthRaw(circleId, method, params = []) {
    const pJson = JSON.stringify(params);
    const pHash = crypto.createHash('sha256').update(pJson, 'utf8').digest('hex');
    const sig = this.signCircleAuth('octra_circle_view', circleId, `${method}|${pHash}|0`);
    return this.rpc.call('octra_circleViewAuth', [circleId, method, params, this.address, this.pubB64, sig, false]);
  }

  async infoAuth(circleId) {
    const sig = this.signCircleAuth('octra_circle_info', circleId, '');
    const r = await this.rpc.call('octra_circleInfoAuth', [circleId, this.address, this.pubB64, sig]);
    if (r.error) throw new Error(`circleInfoAuth: ${JSON.stringify(r.error)}`);
    return r.result;
  }

  async readSealedAsset(circleId, remotePath, passphrase) {
    const norm = remotePath.startsWith('/') ? remotePath : `/${remotePath}`;
    const sig = this.signCircleAuth('octra_circle_asset_ciphertext', circleId, `path|${norm}`);
    const r = await this.rpc.call('octra_circleAssetCiphertextAuth', [circleId, norm, this.address, this.pubB64, sig]);
    if (r.error) throw new Error(`circleAssetCiphertextAuth: ${JSON.stringify(r.error)}`);
    const plain = decryptSealedAsset(circleId, r.result, passphrase);
    return { asset: r.result, plaintext: plain };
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

  async circleCall(circleId, method, params = [], ou = 10000, amount = '0') {
    return this.submit(circleId, amount, ou, 'circle_call', method, JSON.stringify(params));
  }

  async deployWasmCircle(wasmPath, sealed = false) {
    const codeB64 = fs.readFileSync(wasmPath).toString('base64');
    const body = deployPayloadJson(codeB64, sealed);
    const nonce = await this.nextNonce();
    const circleId = deriveCircleId(this.address, nonce, body);
    const ou = Math.max(200000, codeB64.length * 16 + 4096);
    const res = await this.submit(circleId, '0', ou, 'deploy_circle', null, body, nonce);
    return { ...res, circle_id: circleId, sealed };
  }

  async upgradeProgram(circleId, wasmPath) {
    const codeB64 = fs.readFileSync(wasmPath).toString('base64');
    const ou = Math.max(200000, codeB64.length * 16 + 4096);
    return this.submit(circleId, '0', ou, 'circle_program_update', null, JSON.stringify({ code_b64: codeB64 }));
  }

  async uploadAsset(circleId, remotePath, localPath, contentType) {
    const raw = fs.readFileSync(localPath);
    const b64 = raw.toString('base64');
    const ct = contentType || MIME[path.extname(localPath).toLowerCase()] || 'application/octet-stream';
    const meta = JSON.stringify({ path: remotePath, content_type: ct, encoding: 'identity' });
    return this.submit(circleId, '0', assetOu(b64.length), 'circle_asset_put', b64, meta);
  }

  async uploadSealedAsset(circleId, remotePath, localPath, passphrase, keyId = 'k1', paddingClass = '4k', contentType) {
    const raw = fs.readFileSync(localPath);
    const ct = contentType || MIME[path.extname(localPath).toLowerCase()] || 'application/octet-stream';
    const enc = encryptSealedAsset(circleId, keyId, passphrase, raw, paddingClass, 'keyed');
    const meta = JSON.stringify({
      path: remotePath,
      content_type: ct,
      encoding: 'identity',
      key_id: keyId,
      plaintext_hash: enc.plaintext_hash,
      padding_class: paddingClass,
      metadata_mode: 'reveal'
    });
    return this.submit(circleId, '0', assetOu(enc.ciphertext_b64.length), 'circle_asset_put_encrypted', enc.ciphertext_b64, meta);
  }

  async uploadDir(circleId, dirPath, sealedOpts = null) {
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
      const r = sealedOpts
        ? await this.uploadSealedAsset(circleId, rel, full, sealedOpts.passphrase, sealedOpts.keyId, sealedOpts.padding)
        : await this.uploadAsset(circleId, rel, full);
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

async function resolveTip(rpc, rootCircle, opts, signer = null) {
  if (opts.shard) return opts.shard;
  const shards = await rpc.walkShards(rootCircle, 64, signer);
  if (!shards.length) throw new Error('no shard found');
  return shards[shards.length - 1].circle;
}

function decryptThreadObj(t, key) {
  if (!t || !key) return t;
  return { ...t, title: e2eDecrypt(t.title, key), body: e2eDecrypt(t.body, key) };
}

function print(data) {
  console.log(typeof data === 'string' ? data : JSON.stringify(data, null, 2));
}

async function main() {
  const { opts, pos } = parseFlags(process.argv.slice(2));
  const cmd = pos[0];
  if (!cmd || cmd === 'help' || opts.help) {
    console.log(`octra-forum cli (zero-dependency node 20+)

reads:
  meta | shards | feed [--cat N] [--page N] [--limit N] [--passphrase "..."]
  thread <tid> [--offset N] [--limit N] [--passphrase "..."]
  user <addr> | account <handle_or_addr> | delegate <addr> | is-member <addr> | flags | mod-log | watch [--interval MS]
  read-sealed <remote_path> --wallet <json> --passphrase "..."

writes (requires --wallet <json> [--account <name>]):
  deploy --title "..." [--desc "..."] [--cats "General,Dev,Meta"] [--encrypted --passphrase "..." [--gated]] [--sealed --passphrase "..." [--key-id k1]] [--wasm dist/forum.wasm] [--ui circle|none]
  deploy-sealed --title "..." --passphrase "..." [--key-id k1] [--padding 4k]
  upgrade [--wasm dist/forum.wasm]
  post --cat <n> --title "..." --body "..." [--media "/media/..."] [--passphrase "..."]
  reply <tid> --body "..." [--parent <seq>] [--media "/media/..."] [--passphrase "..."]
  edit <tt:0|1> <tid> <seq> --body "..." [--title "..."] [--media "..."] [--passphrase "..."]
  vote <tt:0|1> <tid> <seq> <delta:-1|0|1>
  tip <tt:0|1> <tid> <seq> --amount <oct_or_raw>
  flag <tt:0|1> <tid> <seq> --reason "..."
  profile --name "..." [--bio "..."]
  link-poster <poster_addr> | unlink-poster
  member <addr> <0|1> | gate <gated:0|1> [privacy_mode:0|1|2] [--salt <hex>]
  mod <action> <arg1> [arg2] [--note "..."]
  role <addr> <0|1|2> | ban <addr> <0|1> [--note "..."]
  upload-asset <remote_path> <local_file>
  upload-media <local_image_file>
  upload-sealed <remote_path> <local_file> --passphrase "..." [--key-id k1] [--padding 4k]
  rollover [--wasm dist/forum.wasm] [--ui circle|none] [--max-bytes N] [--force] [--passphrase "..."]

global flags:
  --rpc <url>  --circle <oct...>  --config <path>  --wallet <path>  --account <key>  --ou <n>  --exact`);
    return;
  }

  const { rpcUrls, circle } = loadConfig(opts);
  const rpc = new Rpc(rpcUrls);
  const optSigner = () => (opts.wallet ? Signer.fromFile(rpc, opts.wallet, opts.account) : null);
  const needSigner = () => {
    if (!opts.wallet) throw new Error('--wallet <file.json> required');
    return Signer.fromFile(rpc, opts.wallet, opts.account);
  };

  if (cmd === 'deploy' || cmd === 'deploy-sealed') {
    const signer = needSigner();
    const isSealed = cmd === 'deploy-sealed' || Boolean(opts.sealed);
    const isEncrypted = !isSealed && Boolean(opts.encrypted);
    if ((isSealed || isEncrypted) && !opts.passphrase) {
      throw new Error('--passphrase is required for --sealed or --encrypted');
    }
    const wasmPath = opts.wasm || path.join(ROOT, 'dist', 'forum.wasm');
    const dep = await signer.deployWasmCircle(wasmPath, isSealed);
    if (!dep.ok) { print(dep); process.exit(1); }
    const pmode = isSealed ? 2 : (isEncrypted ? 1 : 0);
    const gated = isSealed ? 1 : (opts.gated ? 1 : 0);
    const salt = isEncrypted ? (opts.salt || crypto.randomBytes(16).toString('hex')) : '';
    const init = await signer.circleCall(dep.circle_id, 'init', [
      opts.title || (isSealed ? 'Sealed Forum' : (isEncrypted ? 'Private Forum' : 'Community Forum')),
      opts.desc || 'Decentralized forum on Octra',
      opts.cats || 'General\nDevelopment\nMeta',
      opts.prev || '',
      Number(opts['shard-index'] || 1),
      pmode,
      gated,
      salt
    ], Number(opts.ou || 10000));
    if (!init.ok) { print({ deploy: dep, init }); process.exit(1); }
    let ui = null;
    if (opts.ui !== 'none') {
      const uiDir = opts.ui && opts.ui !== true ? opts.ui : path.join(ROOT, 'circle');
      if (fs.existsSync(uiDir)) {
        ui = await signer.uploadDir(
          dep.circle_id,
          uiDir,
          isSealed ? { passphrase: opts.passphrase, keyId: opts['key-id'] || 'k1', padding: opts.padding || '4k' } : null
        );
      }
    }
    print({
      ok: true,
      circle_id: dep.circle_id,
      privacy_mode: pmode,
      gated: Boolean(gated),
      salt,
      sealed: isSealed,
      key_id: isSealed ? (opts['key-id'] || 'k1') : undefined,
      deploy_tx: dep.tx_hash,
      init_tx: init.tx_hash,
      ui
    });
    return;
  }

  if (!CIRCLE_RE.test(circle)) throw new Error('valid --circle or root_circle in config required');
  const readSigner = optSigner();

  if (cmd === 'shards') {
    print(await rpc.walkShards(circle, 64, readSigner));
    return;
  }

  const target = opts.exact ? circle : await resolveTip(rpc, circle, opts, readSigner);
  const getE2eKey = async () => {
    if (!opts.passphrase) return null;
    const m = await rpc.viewJson(target, 'get_meta', [], readSigner);
    if (m.privacy_mode !== 1 || !m.salt) return null;
    return deriveForumKey(opts.passphrase, m.salt);
  };

  if (cmd === 'meta') {
    print(await rpc.viewJson(target, 'get_meta', [], readSigner));
    return;
  }
  if (cmd === 'feed') {
    const cat = opts.cat !== undefined ? Number(opts.cat) : -1;
    const page = Number(opts.page || 1);
    const limit = Number(opts.limit || 20);
    const feed = await rpc.viewJson(target, 'get_threads', [cat, page, limit], readSigner);
    const key = await getE2eKey();
    if (key) feed.threads = feed.threads.map((t) => decryptThreadObj(t, key));
    print(feed);
    return;
  }
  if (cmd === 'thread') {
    const tid = Number(pos[1]);
    let thread = await rpc.viewJson(target, 'get_thread', [tid], readSigner);
    const replies = await rpc.viewJson(target, 'get_replies', [tid, Number(opts.offset || 0), Number(opts.limit || 50)], readSigner);
    const key = await getE2eKey();
    if (key) {
      thread = decryptThreadObj(thread, key);
      replies.replies = replies.replies.map((r) => ({ ...r, body: e2eDecrypt(r.body, key) }));
    }
    print({ circle: target, thread, replies: replies.replies, total_replies: replies.total });
    return;
  }
  if (cmd === 'user') {
    print(await rpc.viewJson(target, 'get_user', [pos[1]], readSigner));
    return;
  }
  if (cmd === 'users') {
    print(await rpc.viewJson(target, 'get_users', [Number(opts.page || 1), Number(opts.limit || 50)], readSigner));
    return;
  }
  if (cmd === 'account') {
    print(await rpc.viewJson(target, 'get_account', [pos[1]], readSigner));
    return;
  }
  if (cmd === 'is-member') {
    print({ addr: pos[1], allowed: await rpc.viewJson(target, 'get_member', [pos[1]], readSigner) });
    return;
  }
  if (cmd === 'flags') {
    print(await rpc.viewJson(target, 'get_flags', [Number(opts.offset || 0), Number(opts.limit || 30)], readSigner));
    return;
  }
  if (cmd === 'mod-log') {
    print(await rpc.viewJson(target, 'get_mod_log', [Number(opts.offset || 0), Number(opts.limit || 30)], readSigner));
    return;
  }
  if (cmd === 'read-sealed') {
    const signer = needSigner();
    if (!opts.passphrase) throw new Error('--passphrase required');
    const { asset, plaintext } = await signer.readSealedAsset(target, pos[1] || '/index.html', opts.passphrase);
    print({
      ok: true,
      circle: target,
      path: pos[1] || '/index.html',
      key_id: asset.key_id,
      content_type: asset.content_type,
      plaintext_bytes: plaintext.length,
      preview: plaintext.toString('utf8').slice(0, 240)
    });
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
        const shards = await rpc.walkShards(circle, 64, readSigner);
        const tip = shards[shards.length - 1];
        if (tip.circle !== cur) {
          console.log(JSON.stringify({ event: 'shard_rollover', circle: tip.circle, shard: tip.meta.shard_index }));
          cur = tip.circle;
          lastT = 0;
          lastP = 0;
        }
        if (tip.meta.thread_count > lastT || tip.meta.post_count > lastP || once) {
          const feed = await rpc.viewJson(cur, 'get_threads', [-1, 1, 10], readSigner);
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

  if (cmd === 'upgrade') {
    const wasmPath = opts.wasm || path.join(ROOT, 'dist', 'forum.wasm');
    print(await signer.upgradeProgram(target, wasmPath));
  } else if (cmd === 'post') {
    const key = await getE2eKey();
    const title = key ? e2eEncrypt(opts.title || '', key) : (opts.title || '');
    const body = key ? e2eEncrypt(opts.body || '', key) : (opts.body || '');
    print(await signer.circleCall(target, 'create_thread', [Number(opts.cat || 0), title, body, opts.media || ''], ou));
  } else if (cmd === 'reply') {
    const key = await getE2eKey();
    const body = key ? e2eEncrypt(opts.body || '', key) : (opts.body || '');
    print(await signer.circleCall(target, 'create_reply', [Number(pos[1]), Number(opts.parent || 0), body, opts.media || ''], ou));
  } else if (cmd === 'edit') {
    const key = await getE2eKey();
    const title = opts.title ? (key ? e2eEncrypt(opts.title, key) : opts.title) : '';
    const body = key ? e2eEncrypt(opts.body || '', key) : (opts.body || '');
    print(await signer.circleCall(target, 'edit_post', [Number(pos[1]), Number(pos[2]), Number(pos[3] || 0), title, body, opts.media || ''], ou));
  } else if (cmd === 'vote') {
    print(await signer.circleCall(target, 'vote', [Number(pos[1]), Number(pos[2]), Number(pos[3]), Number(pos[4])], ou));
  } else if (cmd === 'tip') {
    const raw = parseOctRaw(opts.amount || '0');
    print(await signer.circleCall(target, 'tip', [Number(pos[1]), Number(pos[2]), Number(pos[3])], ou, raw));
  } else if (cmd === 'flag') {
    print(await signer.circleCall(target, 'flag', [Number(pos[1]), Number(pos[2]), Number(pos[3]), opts.reason || ''], ou));
  } else if (cmd === 'profile') {
    print(await signer.circleCall(target, 'set_profile', [opts.name || '', opts.bio || ''], ou));
  } else if (cmd === 'policy') {
    const flags = (opts['media-disabled'] ? 1 : 0) | (opts['reg-paused'] ? 2 : 0) | (opts['read-only'] ? 4 : 0);
    print(await signer.circleCall(target, 'set_policy', [
      Number(opts['reg-cooldown'] || 0),
      Number(opts['post-cooldown'] || 0),
      Number(opts['min-rep-topic'] || 0),
      Number(opts['min-rep-media'] || 0),
      Number(opts['min-rep-vote'] || 0),
      flags,
      Number(opts['max-media-kb'] || 60)
    ], ou));
  } else if (cmd === 'index-users') {
    print(await signer.circleCall(target, 'index_users', [pos[1] || ''], ou));
  } else if (cmd === 'member') {
    print(await signer.circleCall(target, 'set_member', [pos[1], Number(pos[2] ?? 1)], ou));
  } else if (cmd === 'gate') {
    const p = [Number(pos[1] ?? 1)];
    if (pos[2] !== undefined) p.push(Number(pos[2]));
    if (opts.salt) {
      if (p.length < 2) p.push(1);
      p.push(opts.salt);
    }
    print(await signer.circleCall(target, 'set_gate', p, ou));
  } else if (cmd === 'mod') {
    print(await signer.circleCall(target, 'mod_action', [pos[1], Number(pos[2]), Number(pos[3] || 0), opts.note || ''], ou));
  } else if (cmd === 'role') {
    print(await signer.circleCall(target, 'set_role', [pos[1], Number(pos[2])], ou));
  } else if (cmd === 'ban') {
    print(await signer.circleCall(target, 'set_ban', [pos[1], Number(pos[2]), opts.note || ''], ou));
  } else if (cmd === 'config') {
    print(await signer.circleCall(target, 'set_config', [opts.title || '', opts.desc || '', opts.cats || ''], ou));
  } else if (cmd === 'upload-asset') {
    print(await signer.uploadAsset(target, pos[1], pos[2]));
  } else if (cmd === 'upload-media') {
    const file = pos[1];
    const ct = MIME[path.extname(file).toLowerCase()] || 'image/png';
    const b64 = fs.readFileSync(file).toString('base64');
    if (b64.length > 60000) throw new Error(`base64 size ${b64.length} exceeds 60000 byte on-chain media limit`);
    const r = await signer.circleCall(target, 'put_media', [ct, b64], ou);
    const m = await rpc.viewJson(target, 'get_meta', [], signer);
    print({ ...r, path: `/kv/${m.media_count}` });
  } else if (cmd === 'upload-sealed') {
    if (!opts.passphrase) throw new Error('--passphrase required');
    print(await signer.uploadSealedAsset(target, pos[1], pos[2], opts.passphrase, opts['key-id'] || 'k1', opts.padding || '4k'));
  } else if (cmd === 'rollover') {
    const meta = await rpc.viewJson(target, 'get_meta', [], signer);
    const maxBytes = Number(opts['max-bytes'] || 320000);
    const maxEntries = Number(opts['max-entries'] || 1500);
    if (!opts.force && meta.kv_bytes < maxBytes && meta.kv_entries < maxEntries) {
      print({ ok: true, action: 'noop', circle: target, kv_entries: meta.kv_entries, kv_bytes: meta.kv_bytes });
      return;
    }
    const wasmPath = opts.wasm || path.join(ROOT, 'dist', 'forum.wasm');
    const codeB64 = fs.readFileSync(wasmPath).toString('base64');
    const sp = await signer.circleCall(target, 'spawn_next', [codeB64], Number(opts.ou || 10000));
    if (!sp.ok) { print(sp); process.exit(1); }
    const nextMeta = await rpc.viewJson(target, 'get_meta', [], signer);
    const nextId = nextMeta.next_circle;
    const init = await signer.circleCall(nextId, 'init', [
      meta.title,
      meta.description,
      (meta.categories || ['General']).join('\n'),
      target,
      Number(meta.shard_index || 1) + 1,
      Number(meta.privacy_mode || 0),
      meta.gated ? 1 : 0,
      meta.salt || ''
    ], 10000);
    if (init.ok && (meta.reg_cooldown || meta.post_cooldown || meta.min_rep_topic || meta.min_rep_media || meta.min_rep_vote || meta.media_enabled === false || meta.reg_paused || meta.read_only || (meta.max_media_kb && meta.max_media_kb !== 60))) {
      const pFlags = (meta.media_enabled === false ? 1 : 0) | (meta.reg_paused ? 2 : 0) | (meta.read_only ? 4 : 0);
      await signer.circleCall(nextId, 'set_policy', [
        Number(meta.reg_cooldown || 0),
        Number(meta.post_cooldown || 0),
        Number(meta.min_rep_topic || 0),
        Number(meta.min_rep_media || 0),
        Number(meta.min_rep_vote || 0),
        pFlags,
        Number(meta.max_media_kb || 60)
      ], 10000);
    }
    let ui = null;
    if (init.ok && opts.ui !== 'none') {
      const uiDir = opts.ui && opts.ui !== true ? opts.ui : path.join(ROOT, 'circle');
      if (fs.existsSync(uiDir)) {
        const sOpts = meta.privacy_mode === 2 && opts.passphrase
          ? { passphrase: opts.passphrase, keyId: opts['key-id'] || 'k1', padding: opts.padding || '4k' }
          : null;
        ui = await signer.uploadDir(nextId, uiDir, sOpts);
      }
    }
    print({ ok: init.ok, prev_circle: target, next_circle: nextId, spawn_tx: sp.tx_hash, init_tx: init.tx_hash, ui });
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
