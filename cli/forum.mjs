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
  '.gif': 'image/gif',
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

export function e2eEncrypt(text, key, aad = '') {
  if (!text) return '';
  const nonce = crypto.randomBytes(12);
  const c = crypto.createCipheriv('aes-256-gcm', key, nonce);
  if (aad) c.setAAD(Buffer.from(aad, 'utf8'));
  const enc = Buffer.concat([c.update(Buffer.from(text, 'utf8')), c.final(), c.getAuthTag()]);
  return (aad ? 'E2E2:' : 'E2E1:') + Buffer.concat([nonce, enc]).toString('base64');
}

export function e2eDecrypt(val, key, aad = '') {
  if (typeof val !== 'string') return val;
  const isV2 = val.startsWith('E2E2:');
  const isV1 = val.startsWith('E2E1:');
  if (!isV1 && !isV2) return val;
  if (!key) return '[encrypted]';
  try {
    const raw = Buffer.from(val.slice(5), 'base64');
    if (raw.length < 28) return '[encrypted]';
    const nonce = raw.subarray(0, 12);
    const tag = raw.subarray(raw.length - 16);
    const ct = raw.subarray(12, raw.length - 16);
    const d = crypto.createDecipheriv('aes-256-gcm', key, nonce);
    if (isV2 && aad) d.setAAD(Buffer.from(aad, 'utf8'));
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

export function formatTimestamp(ts) {
  const s = String(ts);
  return /[.eE]/.test(s) ? s : `${s}.0`;
}

function canonicalTx(tx) {
  let s = `{"from":${JSON.stringify(tx.from)},"to_":${JSON.stringify(tx.to_)},"amount":${JSON.stringify(tx.amount)},"nonce":${tx.nonce},"ou":${JSON.stringify(tx.ou)},"timestamp":${formatTimestamp(tx.timestamp)},"op_type":${JSON.stringify(tx.op_type || 'standard')}`;
  if (tx.encrypted_data) s += `,"encrypted_data":${JSON.stringify(tx.encrypted_data)}`;
  if (tx.message) s += `,"message":${JSON.stringify(tx.message)}`;
  return s + '}';
}

export function oce1Frame(fields) {
  const chunks = [];
  for (const f of fields) {
    const b = Buffer.from(String(f), 'utf8');
    const len = Buffer.alloc(4);
    len.writeUInt32BE(b.length, 0);
    chunks.push(len, b);
  }
  return Buffer.concat(chunks);
}

export function txSigningPayload(tx, runtime = null) {
  const body = canonicalTx(tx);
  if (runtime?.tx_signing?.mode !== 'opening') {
    return Buffer.from(body, 'utf8');
  }
  const chain = String(runtime.chain_id || '');
  const domain = String(runtime.tx_signing.domain || chain);
  if (!chain || !domain) throw new Error('missing chain_id or signing domain from RPC runtimeVersion');
  const op = tx.op_type || 'standard';
  const isCircle = op === 'deploy_circle' || op.startsWith('circle_');
  if (isCircle) return oce1Frame(['octra:transaction:circle', chain, domain, body]);
  if (chain === domain) return oce1Frame(['octra:transaction:network', chain, body]);
  return oce1Frame(['octra:transaction:scope', chain, domain, body]);
}

export function estimateCircleCallWork(method, meta = null, payloadBytes = 0) {
  const e = BigInt(Math.max(0, Math.trunc(Number(meta?.kv_entries) || 0)));
  const b = BigInt(Math.max(0, Math.trunc(Number(meta?.kv_bytes) || 0)));
  const p = BigInt(Math.max(0, Math.trunc(Number(payloadBytes) || 0)));
  const m = String(method || '');
  let base;
  let floor;
  if (m === 'tip') {
    base = 1200000n + e * 8500n + (b * 7n) / 2n + p * 4n;
    floor = 3000000n;
  } else if (m === 'sweep') {
    base = 1050000n + e * 5500n + (b * 5n) / 2n + p * 4n;
    floor = 2500000n;
  } else if (m === 'spawn_next') {
    base = 2000000n + e * 3000n + b * 2n + p * 8n;
    floor = 4000000n;
  } else if (m === 'put_media') {
    base = 950000n + (e + 1n) * 2600n + ((b + p) * 9n) / 5n;
    floor = 2200000n;
  } else {
    base = 900000n + e * 2600n + (b * 3n) / 2n + p * 3n;
    floor = 2000000n;
  }
  const scaled = (base * 16n + 9n) / 10n;
  const need = scaled > floor ? scaled : floor;
  return need > 20000000n ? 20000000n : need;
}

export class Rpc {
  constructor(urls) {
    this.urls = (Array.isArray(urls) ? urls : [urls]).filter(Boolean);
    if (!this.urls.length) throw new Error('at least one rpc url required');
    this._runtime = null;
    this._runtimeTs = 0;
    this._metaCache = new Map();
  }

  async runtimeVersion(fresh = false) {
    const now = Date.now();
    if (!fresh && this._runtime && now - this._runtimeTs < 60000) return this._runtime;
    const r = await this.call('octra_runtimeVersion', []);
    if (r.error || !r.result) throw new Error(`octra_runtimeVersion failed: ${JSON.stringify(r.error || r)}`);
    this._runtime = r.result;
    this._runtimeTs = now;
    return this._runtime;
  }

  async cachedMeta(circleId, signer = null) {
    if (!CIRCLE_RE.test(circleId || '')) return null;
    const now = Date.now();
    const hit = this._metaCache.get(circleId);
    if (hit && now - hit.ts < 15000) return hit.val;
    try {
      const m = await this.viewJson(circleId, 'get_meta', [], signer);
      if (m && typeof m === 'object') {
        this._metaCache.set(circleId, { ts: now, val: m });
        return m;
      }
    } catch (_) {}
    return hit ? hit.val : null;
  }

  async resolveFee(opType, fallbackOu, wireLen = 0, callCtx = null) {
    const rt = await this.runtimeVersion();
    const workNeed = opType === 'circle_call'
      ? estimateCircleCallWork(callCtx?.method, callCtx?.meta, callCtx?.payloadBytes || 0)
      : 0n;
    if (rt?.tx_signing?.mode !== 'opening') {
      if (opType === 'circle_call') {
        const fb = BigInt(fallbackOu || 0);
        const floor = (workNeed + 999n) / 1000n;
        return (fb > floor ? fb : floor).toString();
      }
      return String(fallbackOu);
    }
    const sized = opType === 'circle_asset_put' || opType === 'circle_asset_put_encrypted';
    const params = sized ? [opType, Math.max(0, Number(wireLen) || 0)] : [opType];
    const r = await this.call('octra_recommendedFee', params);
    if (r.error || !r.result || typeof r.result !== 'object') {
      throw new Error(`octra_recommendedFee(${opType}) failed: ${JSON.stringify(r.error || r)}`);
    }
    const q = r.result;
    const min = BigInt(q.minimum || 0);
    const rec = BigInt(q.recommended || min);
    const lim = q.limit ? BigInt(q.limit) : 0n;
    let want = rec;
    if (opType === 'circle_call') {
      const wpr = q.work_per_raw ? BigInt(q.work_per_raw) : 1000n;
      const cap = q.work_cap ? BigInt(q.work_cap) : 0n;
      const cappedWork = cap > 0n && workNeed > cap ? cap : workNeed;
      const workFloor = wpr > 0n ? ((cappedWork + wpr - 1n) / wpr) : 2000n;
      if (want < workFloor) want = workFloor;
    } else if (opType === 'deploy_circle' || opType === 'circle_program_update') {
      const fb = BigInt(fallbackOu || 0);
      if (want < fb) want = fb;
      return (want < min ? min : want).toString();
    }
    if (want < min) want = min;
    if (lim > 0n && want > lim) want = lim;
    return want.toString();
  }

  async call(method, params = [], retries = 5) {
    const body = JSON.stringify({ jsonrpc: '2.0', id: 1, method, params });
    const maxAttempts = method === 'octra_submit' ? Math.min(retries, this.urls.length) : retries;
    let lastErr;
    for (let i = 0; i < maxAttempts; i++) {
      const url = this.urls[i % this.urls.length];
      try {
        const res = await fetch(url, {
          method: 'POST',
          headers: { 'Content-Type': 'application/json' },
          body,
          signal: AbortSignal.timeout(30000)
        });
        if ((res.status === 429 || res.status >= 500) && i + 1 < maxAttempts) {
          const ra = Number(res.headers.get('retry-after') || 0);
          await sleep(ra > 0 ? Math.min(ra * 1000, 10000) : 400 * (2 ** i));
          continue;
        }
        const data = await res.json();
        if (data.error && (data.error.code === -32012 || data.error.code === -32005) && i + 1 < maxAttempts) {
          await sleep(400 * (2 ** i));
          continue;
        }
        return data;
      } catch (err) {
        lastErr = err;
        if (i + 1 < maxAttempts) await sleep(400 * (2 ** i));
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
    if (cur && !seen.has(cur)) {
      throw new Error(`linked circle chain exceeded max_hops (${maxHops})`);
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
    if (r.error || !r.result) throw new Error(`octra_balance failed: ${JSON.stringify(r.error || r)}`);
    return r.result;
  }

  async nextNonce() {
    const b = await this.balance();
    return Math.max(Number(b.nonce || 0), Number(b.pending_nonce || 0)) + 1;
  }

  async submit(to, amount, ou, opType = 'standard', encryptedData = null, message = null, nonce = null, explicitOu = false, callCtx = null) {
    const t0 = Date.now();
    const rt = await this.rpc.runtimeVersion();
    let ctx = callCtx;
    if (!explicitOu && opType === 'circle_call' && !ctx) {
      const method = typeof encryptedData === 'string' ? encryptedData : '';
      const meta = method && method !== 'init' ? await this.rpc.cachedMeta(to, this) : null;
      ctx = { method, meta, payloadBytes: message ? Buffer.byteLength(String(message), 'utf8') : 0 };
    }
    const useOu = explicitOu ? String(ou) : await this.rpc.resolveFee(opType, ou, encryptedData ? encryptedData.length : 0, ctx);
    const useNonce = nonce ?? await this.nextNonce();
    const nowMs = Date.now();
    const tx = {
      from: this.address,
      to_: to,
      amount: String(amount),
      nonce: useNonce,
      ou: useOu,
      timestamp: (nowMs % 1000 === 0 ? nowMs + 1 : nowMs) / 1000,
      op_type: opType
    };
    if (encryptedData) tx.encrypted_data = encryptedData;
    if (message) tx.message = message;
    const sig = crypto.sign(null, txSigningPayload(tx, rt), this.key).toString('base64');
    const env = { ...tx, signature: sig, public_key: this.pubB64 };
    const sub = await this.rpc.call('octra_submit', [env]);
    if (sub.error) return { ok: false, stage: 'submit', state: 'failed', error: sub.error, elapsed_ms: Date.now() - t0 };
    const txHash = sub.result?.tx_hash || sub.result?.hash;
    if (!txHash) return { ok: false, stage: 'submit', state: 'failed', result: sub.result, elapsed_ms: Date.now() - t0 };

    let last = {};
    let rcpt = null;
    for (let i = 0; i < 45; i++) {
      await sleep(3000);
      last = (await this.rpc.call('octra_transaction', [txHash]).catch(() => ({}))).result || {};
      if (opType === 'circle_call') {
        const r = (await this.rpc.call('contract_receipt', [txHash]).catch(() => ({}))).result;
        if (r && typeof r === 'object' && typeof r.success === 'boolean') {
          rcpt = r;
          if (!last.status || last.status === 'pending') last = { status: r.success ? 'confirmed' : 'rejected', epoch: r.epoch };
          break;
        }
        if (last.status && last.status !== 'pending' && last.status !== 'confirmed') break;
      } else if (last.status && last.status !== 'pending') {
        break;
      }
    }

    const out = {
      ok: false,
      state: 'unknown',
      tx_hash: txHash,
      nonce: useNonce,
      ou: useOu,
      op_type: opType,
      status: last.status || 'pending',
      epoch: last.epoch,
      tx_error: last.error,
      elapsed_ms: Date.now() - t0
    };

    if (opType === 'circle_call') {
      if (rcpt && typeof rcpt.success === 'boolean') {
        out.receipt_success = rcpt.success;
        out.receipt_return = rcpt.return_value;
        out.receipt_events = Array.isArray(rcpt.events) ? rcpt.events : [];
        out.receipt_effort = rcpt.effort;
        out.receipt_error = rcpt.error;
        out.ok = rcpt.success === true;
        out.state = out.ok ? 'confirmed' : 'failed';
      } else if (last.status && last.status !== 'pending' && last.status !== 'confirmed') {
        out.ok = false;
        out.state = 'failed';
      } else {
        out.ok = false;
        out.state = 'unknown';
        out.receipt_error = 'execution receipt unavailable';
      }
    } else {
      out.ok = last.status === 'confirmed';
      out.state = out.ok ? 'confirmed' : (last.status && last.status !== 'pending' ? 'failed' : 'pending');
    }
    return out;
  }

  async circleCall(circleId, method, params = [], ou = 10000, amount = '0', explicitOu = false) {
    const msg = JSON.stringify(params);
    const meta = !explicitOu && method !== 'init' ? await this.rpc.cachedMeta(circleId, this) : null;
    const res = await this.submit(circleId, amount, ou, 'circle_call', method, msg, null, explicitOu, { method, meta, payloadBytes: Buffer.byteLength(msg, 'utf8') });
    if (res.ok) this.rpc._metaCache.delete(circleId);
    return res;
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
    if (!fs.existsSync(dirPath) || !fs.statSync(dirPath).isDirectory()) {
      return { ok: false, error: `ui directory not found: ${dirPath}`, uploaded: [] };
    }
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
    if (!results.length) {
      return { ok: false, error: `ui directory is empty: ${dirPath}`, uploaded: [] };
    }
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

function getPassphrase(opts) {
  if (typeof opts.passphrase === 'string' && opts.passphrase) return opts.passphrase;
  if (process.env.OCTRA_FORUM_PASSPHRASE) return process.env.OCTRA_FORUM_PASSPHRASE;
  return '';
}

function loadConfig(opts) {
  const cfgPath = opts.config || path.join(ROOT, 'mirror', 'forum.config.json');
  let cfg = {};
  if (fs.existsSync(cfgPath)) cfg = JSON.parse(fs.readFileSync(cfgPath, 'utf8'));
  const rpcUrls = opts.rpc ? [opts.rpc] : (cfg.rpc_urls || (cfg.rpc_url ? [cfg.rpc_url] : ['https://devnet.octrascan.io/rpc']));
  const circle = opts.circle || cfg.root_circle || '';
  return { rpcUrls, circle, cfg };
}

export function parseOctRaw(val, isRaw = false) {
  const s = String(val ?? '').trim();
  if (isRaw) {
    if (!/^\d+$/.test(s)) throw new Error(`invalid raw integer amount: ${s}`);
    return s;
  }
  if (!/^\d+(\.\d{1,6})?$/.test(s)) throw new Error(`invalid OCT amount (up to 6 decimal places): ${s}`);
  const [w, f = ''] = s.split('.');
  return (BigInt(w || '0') * 1000000n + BigInt(f.padEnd(6, '0'))).toString();
}

export function classifyRolloverTarget(tipCircle, tipMeta, prevMeta, optsNext = '', allowLegacyResume = false) {
  const sealedToTip = Boolean(
    prevMeta &&
    prevMeta.archived &&
    prevMeta.next_circle === tipCircle &&
    CIRCLE_RE.test(tipMeta?.prev_circle || '')
  );
  const untouchedChild = Boolean(
    tipMeta?.read_only &&
    Number(tipMeta?.mod_count || 0) === 0 &&
    Number(tipMeta?.thread_count || 0) === 0
  );
  if (sealedToTip) {
    if (optsNext === tipCircle) {
      if (!tipMeta.read_only) {
        return { mode: 'already_complete', parentCircle: tipMeta.prev_circle, nextId: tipCircle };
      }
      if (untouchedChild || allowLegacyResume) {
        return { mode: 'resume_sealed', parentCircle: tipMeta.prev_circle, nextId: tipCircle };
      }
      return {
        mode: 'refuse_completed',
        parentCircle: tipMeta.prev_circle,
        nextId: tipCircle,
        error: 'child circle already completed rollover (mod_count > 0 or thread_count > 0), refusing to overwrite live state from archived parent (pass --allow-legacy-resume only for pre-v2.7 children)'
      };
    }
    if (!optsNext && untouchedChild) {
      return { mode: 'resume_sealed', parentCircle: tipMeta.prev_circle, nextId: tipCircle };
    }
  }
  return { mode: 'normal_tip', parentCircle: tipCircle, nextId: optsNext || '' };
}

async function resolveTip(rpc, rootCircle, opts, signer = null) {
  if (opts.shard) return opts.shard;
  const shards = await rpc.walkShards(rootCircle, 64, signer);
  if (!shards.length) throw new Error('no circle found');
  return shards[shards.length - 1].circle;
}

function e2eAad(circle, author, field) {
  return `octra:e2e2:${circle}:${author}:${field}`;
}

function decryptThreadObj(circle, t, key) {
  if (!t || !key) return t;
  return {
    ...t,
    title: e2eDecrypt(t.title, key, e2eAad(circle, t.author, 'title')),
    body: e2eDecrypt(t.body, key, e2eAad(circle, t.author, 'body'))
  };
}

function receiptEventVal(res, eventName) {
  const ev = Array.isArray(res?.receipt_events)
    ? res.receipt_events.find((e) => e?.event === eventName)
    : null;
  const v = ev?.values?.[0];
  if (typeof v === 'string' && v) return v;
  return typeof res?.receipt_return === 'string' ? res.receipt_return : '';
}

function print(data) {
  console.log(typeof data === 'string' ? data : JSON.stringify(data, null, 2));
}

async function main() {
  const { opts, pos } = parseFlags(process.argv.slice(2));
  const cmd = pos[0];
  if (!cmd || cmd === 'help' || opts.help) {
    console.log(`forum cli (zero-dependency node 20+)

reads:
  meta | boards | shards | feed [--cat N] [--page N] [--limit N]
  thread <tid> [--offset N] [--limit N]
  user <addr> | users [--page N] [--limit N] | account <handle_or_addr> | is-member <addr> | flags | mod-log | watch [--interval MS]
  read-sealed <remote_path> --wallet <json>

writes (requires --wallet <json> [--account <name>]):
  deploy --title "..." [--desc "..."] [--cats "General,Dev,Meta"] [--encrypted [--gated]] [--sealed [--key-id k1]] [--wasm dist/forum.wasm] [--ui circle|none]
  deploy-sealed --title "..." [--key-id k1] [--padding 4k]
  upgrade [--wasm dist/forum.wasm]
  post --cat <n> --title "..." --body "..." [--media "/media/..."]
  reply <tid> --body "..." [--parent <seq>] [--media "/media/..."]
  edit <tt:0|1> <tid> <seq> --body "..." [--title "..."] [--media "..."]
  vote <tt:0|1> <tid> <seq> <delta:-1|0|1>
  tip <tt:0|1> <tid> <seq> --amount <oct> | --amount-raw <micro>
  flag <tt:0|1> <tid> <seq> --reason "..."
  profile --name "..." [--bio "..."]
  policy [--reg-cooldown N] [--post-cooldown N] [--min-rep-topic N] [--min-rep-media N] [--min-rep-vote N] [--media-disabled] [--reg-paused] [--read-only] [--max-media-kb N]
  member <addr> <0|1> | gate <gated:0|1> [privacy_mode:0|1|2] [--salt <hex>]
  mod <action> <arg1> [arg2] [--note "..."]
  role <addr> <0|1|2> | ban <addr> <0|1> [--note "..."]
  config --title "..." [--desc "..."] [--cats "..."]
  index-boards [start_tid] [count] | index-users <csv> | sweep <to_addr> --amount <oct> | --amount-raw <micro> | seal-next <next_circle>
  upload-asset <remote_path> <local_file> | upload-media <local_image_file> | upload-sealed <remote_path> <local_file> [--key-id k1] [--padding 4k]
  rollover [--next <existing_child>] [--allow-legacy-resume] [--wasm dist/forum.wasm] [--ui circle|none] [--max-storage-cost N] [--max-bytes N] [--max-entries N] [--force]

passphrase: set OCTRA_FORUM_PASSPHRASE env var (recommended) or pass --passphrase "..."
global flags: --rpc <url> --circle <oct...> --config <path> --wallet <path> --account <key> --ou <n> --exact`);
    return;
  }

  const { rpcUrls, circle } = loadConfig(opts);
  const rpc = new Rpc(rpcUrls);
  const pass = getPassphrase(opts);
  const optSigner = () => (opts.wallet ? Signer.fromFile(rpc, opts.wallet, opts.account) : null);
  const needSigner = () => {
    if (!opts.wallet) throw new Error('--wallet <file.json> required');
    return Signer.fromFile(rpc, opts.wallet, opts.account);
  };

  if (cmd === 'deploy' || cmd === 'deploy-sealed') {
    const signer = needSigner();
    const isSealed = cmd === 'deploy-sealed' || Boolean(opts.sealed);
    const isEncrypted = !isSealed && Boolean(opts.encrypted);
    if ((isSealed || isEncrypted) && !pass) {
      throw new Error('passphrase required (set OCTRA_FORUM_PASSPHRASE or --passphrase) for --sealed or --encrypted');
    }
    const wasmPath = opts.wasm || path.join(ROOT, 'dist', 'forum.wasm');
    const dep = await signer.deployWasmCircle(wasmPath, isSealed);
    if (!dep.ok) { print(dep); process.exit(1); }
    const pmode = isSealed ? 2 : (isEncrypted ? 1 : 0);
    const gated = isSealed ? 1 : (opts.gated ? 1 : 0);
    const salt = isEncrypted ? (opts.salt || crypto.randomBytes(16).toString('hex')) : '';
    const init = await signer.circleCall(dep.circle_id, 'init', [
      opts.title || (isSealed ? 'Sealed Forum' : (isEncrypted ? 'Private Forum' : 'Community Forum')),
      opts.desc || 'Independent onchain discussion board',
      opts.cats || 'General\nDevelopment\nMeta',
      opts.prev || '',
      Number(opts['shard-index'] || 1),
      pmode,
      gated,
      salt
    ], Number(opts.ou || 10000));
    if (!init.ok) { print({ deploy: dep, init }); process.exit(1); }
    const mCheck = await rpc.viewJson(dep.circle_id, 'get_meta', [], signer);
    if (!mCheck.initialized || mCheck.owner !== signer.address) {
      throw new Error(`init ownership check failed (owner=${mCheck.owner}, expected=${signer.address})`);
    }
    let ui = null;
    if (opts.ui !== 'none' && !isEncrypted) {
      const uiDir = opts.ui && opts.ui !== true ? opts.ui : path.join(ROOT, 'circle');
      ui = await signer.uploadDir(
        dep.circle_id,
        uiDir,
        isSealed ? { passphrase: pass, keyId: opts['key-id'] || 'k1', padding: opts.padding || '4k' } : null
      );
      if (!ui.ok) { print({ ok: false, stage: 'ui', circle_id: dep.circle_id, ui }); process.exit(1); }
    }
    print({
      ok: true,
      circle_id: dep.circle_id,
      owner: mCheck.owner,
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
  const getE2eKey = async (requireOnPrivate = false) => {
    const m = await rpc.viewJson(target, 'get_meta', [], readSigner);
    if (m.privacy_mode !== 1) return null;
    if (!pass) {
      if (requireOnPrivate) throw new Error('private E2E forum requires OCTRA_FORUM_PASSPHRASE or --passphrase');
      return null;
    }
    if (!m.salt) throw new Error('private E2E forum missing salt');
    return deriveForumKey(pass, m.salt);
  };

  if (cmd === 'meta') {
    print(await rpc.viewJson(target, 'get_meta', [], readSigner));
    return;
  }
  if (cmd === 'boards') {
    print(await rpc.viewJson(target, 'get_boards', [], readSigner));
    return;
  }
  if (cmd === 'feed') {
    const cat = opts.cat !== undefined ? Number(opts.cat) : -1;
    const page = Number(opts.page || 1);
    const limit = Number(opts.limit || 20);
    const feed = await rpc.viewJson(target, 'get_threads', [cat, page, limit], readSigner);
    const key = await getE2eKey(false);
    if (key) feed.threads = feed.threads.map((t) => decryptThreadObj(target, t, key));
    print(feed);
    return;
  }
  if (cmd === 'thread') {
    const tid = Number(pos[1]);
    let thread = await rpc.viewJson(target, 'get_thread', [tid], readSigner);
    const replies = await rpc.viewJson(target, 'get_replies', [tid, Number(opts.offset || 0), Number(opts.limit || 50)], readSigner);
    const key = await getE2eKey(false);
    if (key) {
      thread = decryptThreadObj(target, thread, key);
      replies.replies = replies.replies.map((r) => ({ ...r, body: e2eDecrypt(r.body, key, e2eAad(target, r.author, 'body')) }));
    }
    print({ circle: target, thread, replies: replies.replies, total_replies: replies.total, next_offset: replies.next_offset || 0 });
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
    if (!pass) throw new Error('passphrase required (OCTRA_FORUM_PASSPHRASE or --passphrase)');
    const { asset, plaintext } = await signer.readSealedAsset(target, pos[1] || '/index.html', pass);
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
          console.log(JSON.stringify({ event: 'circle_rollover', circle: tip.circle, shard: tip.meta.shard_index }));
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
  const runAndExit = (res) => { print(res); if (!res.ok) process.exit(1); };

  if (cmd === 'upgrade') {
    const wasmPath = opts.wasm || path.join(ROOT, 'dist', 'forum.wasm');
    runAndExit(await signer.upgradeProgram(target, wasmPath));
  } else if (cmd === 'post') {
    const key = await getE2eKey(true);
    const title = key ? e2eEncrypt(opts.title || '', key, e2eAad(target, signer.address, 'title')) : (opts.title || '');
    const body = key ? e2eEncrypt(opts.body || '', key, e2eAad(target, signer.address, 'body')) : (opts.body || '');
    runAndExit(await signer.circleCall(target, 'create_thread', [Number(opts.cat || 0), title, body, opts.media || ''], ou));
  } else if (cmd === 'reply') {
    const key = await getE2eKey(true);
    const body = key ? e2eEncrypt(opts.body || '', key, e2eAad(target, signer.address, 'body')) : (opts.body || '');
    runAndExit(await signer.circleCall(target, 'create_reply', [Number(pos[1]), Number(opts.parent || 0), body, opts.media || ''], ou));
  } else if (cmd === 'edit') {
    const tt = Number(pos[1]);
    const tid = Number(pos[2]);
    const seq = Number(pos[3] || 0);
    const key = await getE2eKey(true);
    let existing = null;
    if (tt === 0) {
      existing = await rpc.viewJson(target, 'get_thread', [tid], signer);
      if (!existing) throw new Error(`topic #${tid} not found`);
    } else if (tt === 1 && seq > 0) {
      const rp = await rpc.viewJson(target, 'get_replies', [tid, Math.max(0, seq - 1), 1], signer);
      existing = (rp?.replies || []).find((r) => r.seq === seq) || null;
      if (!existing) throw new Error(`reply #${tid}:${seq} not found`);
    }
    const aadAuthor = existing?.author || signer.address;
    const media = opts.media !== undefined ? (opts.media === true ? '' : opts.media) : (existing?.media || '');
    const title = opts.title ? (key ? e2eEncrypt(opts.title, key, e2eAad(target, aadAuthor, 'title')) : opts.title) : '';
    const body = key ? e2eEncrypt(opts.body || '', key, e2eAad(target, aadAuthor, 'body')) : (opts.body || '');
    runAndExit(await signer.circleCall(target, 'edit_post', [tt, tid, seq, title, body, media], ou));
  } else if (cmd === 'vote') {
    runAndExit(await signer.circleCall(target, 'vote', [Number(pos[1]), Number(pos[2]), Number(pos[3]), Number(pos[4])], ou));
  } else if (cmd === 'tip') {
    const raw = opts['amount-raw'] !== undefined ? parseOctRaw(opts['amount-raw'], true) : parseOctRaw(opts.amount || '0', false);
    runAndExit(await signer.circleCall(target, 'tip', [Number(pos[1]), Number(pos[2]), Number(pos[3])], ou, raw));
  } else if (cmd === 'flag') {
    runAndExit(await signer.circleCall(target, 'flag', [Number(pos[1]), Number(pos[2]), Number(pos[3]), opts.reason || ''], ou));
  } else if (cmd === 'profile') {
    runAndExit(await signer.circleCall(target, 'set_profile', [opts.name || '', opts.bio || ''], ou));
  } else if (cmd === 'policy') {
    const flags = (opts['media-disabled'] ? 1 : 0) | (opts['reg-paused'] ? 2 : 0) | (opts['read-only'] ? 4 : 0);
    runAndExit(await signer.circleCall(target, 'set_policy', [
      Number(opts['reg-cooldown'] || 0),
      Number(opts['post-cooldown'] || 0),
      Number(opts['min-rep-topic'] || 0),
      Number(opts['min-rep-media'] || 0),
      Number(opts['min-rep-vote'] || 0),
      flags,
      Number(opts['max-media-kb'] || 60)
    ], ou));
  } else if (cmd === 'index-users') {
    runAndExit(await signer.circleCall(target, 'index_users', [pos[1] || ''], ou));
  } else if (cmd === 'index-boards') {
    const p = [];
    if (pos[1] !== undefined) p.push(Number(pos[1]));
    if (pos[2] !== undefined) p.push(Number(pos[2]));
    runAndExit(await signer.circleCall(target, 'index_boards', p, ou));
  } else if (cmd === 'sweep') {
    const raw = opts['amount-raw'] !== undefined ? parseOctRaw(opts['amount-raw'], true) : parseOctRaw(opts.amount || '0', false);
    runAndExit(await signer.circleCall(target, 'sweep', [pos[1], Number(raw)], ou));
  } else if (cmd === 'seal-next') {
    runAndExit(await signer.circleCall(target, 'seal_next', [pos[1]], ou));
  } else if (cmd === 'member') {
    runAndExit(await signer.circleCall(target, 'set_member', [pos[1], Number(pos[2] ?? 1)], ou));
  } else if (cmd === 'gate') {
    const p = [Number(pos[1] ?? 1)];
    if (pos[2] !== undefined) p.push(Number(pos[2]));
    if (opts.salt) {
      if (p.length < 2) p.push(1);
      p.push(opts.salt);
    }
    runAndExit(await signer.circleCall(target, 'set_gate', p, ou));
  } else if (cmd === 'mod') {
    runAndExit(await signer.circleCall(target, 'mod_action', [pos[1], Number(pos[2]), Number(pos[3] || 0), opts.note || ''], ou));
  } else if (cmd === 'role') {
    runAndExit(await signer.circleCall(target, 'set_role', [pos[1], Number(pos[2])], ou));
  } else if (cmd === 'ban') {
    runAndExit(await signer.circleCall(target, 'set_ban', [pos[1], Number(pos[2]), opts.note || ''], ou));
  } else if (cmd === 'config') {
    runAndExit(await signer.circleCall(target, 'set_config', [opts.title || '', opts.desc || '', opts.cats || ''], ou));
  } else if (cmd === 'upload-asset') {
    runAndExit(await signer.uploadAsset(target, pos[1], pos[2]));
  } else if (cmd === 'upload-media') {
    const file = pos[1];
    const meta = await rpc.viewJson(target, 'get_meta', [], signer);
    const maxKb = Number(meta.max_media_kb || 60);
    let raw = fs.readFileSync(file);
    let ct = MIME[path.extname(file).toLowerCase()] || 'image/png';
    if (meta.privacy_mode === 1) {
      const key = await getE2eKey(true);
      const nonce = crypto.randomBytes(12);
      const c = crypto.createCipheriv('aes-256-gcm', key, nonce);
      raw = Buffer.concat([nonce, c.update(raw), c.final(), c.getAuthTag()]);
      ct = 'application/octet-stream';
    }
    const b64 = raw.toString('base64');
    if (b64.length > maxKb * 1000) throw new Error(`base64 size ${b64.length} exceeds ${maxKb * 1000} byte onchain media limit`);
    const r = await signer.circleCall(target, 'put_media', [ct, b64], ou);
    const mediaPath = receiptEventVal(r, 'MediaAdded');
    if (!r.ok || !/^\/kv\/\d+$/.test(mediaPath)) {
      print({ ...r, ok: false, error: 'missing MediaAdded /kv/<id> event in receipt' });
      process.exit(1);
    }
    print({ ...r, path: mediaPath });
  } else if (cmd === 'upload-sealed') {
    if (!pass) throw new Error('passphrase required (OCTRA_FORUM_PASSPHRASE or --passphrase)');
    runAndExit(await signer.uploadSealedAsset(target, pos[1], pos[2], pass, opts['key-id'] || 'k1', opts.padding || '4k'));
  } else if (cmd === 'rollover') {
    const tipMeta = await rpc.viewJson(target, 'get_meta', [], signer);
    const prevMeta = CIRCLE_RE.test(tipMeta.prev_circle || '')
      ? await rpc.viewJson(tipMeta.prev_circle, 'get_meta', [], signer)
      : null;
    const plan = classifyRolloverTarget(target, tipMeta, prevMeta, opts.next || '', Boolean(opts['allow-legacy-resume']));
    if (plan.mode === 'already_complete') {
      print({ ok: true, action: 'already_complete', prev_circle: plan.parentCircle, next_circle: plan.nextId });
      return;
    }
    if (plan.mode === 'refuse_completed') {
      print({ ok: false, action: 'refuse_completed', prev_circle: plan.parentCircle, next_circle: plan.nextId, error: plan.error });
      process.exit(1);
    }

    let parentCircle = plan.parentCircle;
    let nextId = plan.nextId;
    let meta = parentCircle === target ? tipMeta : prevMeta;

    if (nextId && meta.archived && meta.next_circle === nextId) {
      const cm = await rpc.viewJson(nextId, 'get_meta', [], signer);
      if (!cm.read_only) {
        print({ ok: true, action: 'already_complete', prev_circle: parentCircle, next_circle: nextId });
        return;
      }
      if ((Number(cm.mod_count || 0) > 0 || Number(cm.thread_count || 0) > 0) && !opts['allow-legacy-resume']) {
        print({ ok: false, action: 'refuse_completed', prev_circle: parentCircle, next_circle: nextId, error: 'child circle already completed rollover (mod_count > 0 or thread_count > 0), refusing to overwrite live state from archived parent' });
        process.exit(1);
      }
    }

    const storageCost = Number(meta.kv_entries || 0) * 32 + Math.ceil(Number(meta.kv_bytes || 0) / 16);
    const tipWorkEst = estimateCircleCallWork('tip', meta, 0);
    const maxCost = Number(opts['max-storage-cost'] || 11000);
    const maxBytes = Number(opts['max-bytes'] || 150000);
    const maxEntries = Number(opts['max-entries'] || 350);
    if (!opts.force && !nextId && plan.mode !== 'resume_sealed' && storageCost < maxCost && meta.kv_bytes < maxBytes && meta.kv_entries < maxEntries && tipWorkEst < 16000000n) {
      print({ ok: true, action: 'noop', circle: parentCircle, storage_cost: storageCost, tip_work_est: tipWorkEst.toString(), kv_entries: meta.kv_entries, kv_bytes: meta.kv_bytes });
      return;
    }
    if (meta.owner !== signer.address) {
      throw new Error(`rollover requires circle owner (${meta.owner}), signer is ${signer.address}`);
    }
    const report = { ok: false, prev_circle: parentCircle, next_circle: '', stages: {} };

    if (!nextId) {
      const wasmPath = opts.wasm || path.join(ROOT, 'dist', 'forum.wasm');
      const codeB64 = fs.readFileSync(wasmPath).toString('base64');
      const sp = await signer.circleCall(parentCircle, 'spawn_next', [codeB64], ou);
      report.stages.spawn = sp;
      const spawned = receiptEventVal(sp, 'ShardSpawned');
      if (!sp.ok || !CIRCLE_RE.test(spawned)) {
        print(report);
        process.exit(1);
      }
      nextId = spawned;
    }
    if (!CIRCLE_RE.test(nextId)) throw new Error(`invalid successor circle id: ${nextId}`);
    report.next_circle = nextId;

    let childMeta = await rpc.viewJson(nextId, 'get_meta', [], signer).catch(() => null);
    if (!childMeta || !childMeta.initialized) {
      const init = await signer.circleCall(nextId, 'init', [
        meta.title,
        meta.description,
        (meta.categories || ['General']).join('\n'),
        parentCircle,
        Number(meta.shard_index || 1) + 1,
        Number(meta.privacy_mode || 0),
        meta.gated ? 1 : 0,
        meta.salt || ''
      ], ou);
      report.stages.init = init;
      if (!init.ok) { print(report); process.exit(1); }
      childMeta = await rpc.viewJson(nextId, 'get_meta', [], signer);
      if (Number(childMeta.user_count || 0) !== 1 || Number(childMeta.thread_count || 0) !== 0) {
        report.stages.verify_init = { ok: false, error: 'unexpected activity on fresh child circle', childMeta };
        print(report);
        process.exit(1);
      }
    } else {
      report.stages.init = { ok: true, skipped: 'already_initialized' };
    }
    if (!childMeta?.initialized || childMeta.owner !== signer.address || childMeta.prev_circle !== parentCircle) {
      report.stages.verify_init = { ok: false, owner: childMeta?.owner, prev_circle: childMeta?.prev_circle };
      print(report);
      process.exit(1);
    }

    if (!childMeta.read_only) {
      const lockRes = await signer.circleCall(nextId, 'set_policy', [
        Number(meta.reg_cooldown || 0),
        Number(meta.post_cooldown || 0),
        Number(meta.min_rep_topic || 0),
        Number(meta.min_rep_media || 0),
        Number(meta.min_rep_vote || 0),
        4,
        Number(meta.max_media_kb || 60)
      ], ou);
      report.stages.lock_child = lockRes;
      if (!lockRes.ok) { print(report); process.exit(1); }
      childMeta = await rpc.viewJson(nextId, 'get_meta', [], signer);
      if (!childMeta.read_only) {
        report.stages.lock_child = { ok: false, error: 'child failed to enter read_only migration lock' };
        print(report);
        process.exit(1);
      }
    } else {
      report.stages.lock_child = { ok: true, atomic_init_lock: true };
    }

    if (opts.ui !== 'none' && Number(meta.privacy_mode || 0) !== 1) {
      const uiDir = opts.ui && opts.ui !== true ? opts.ui : path.join(ROOT, 'circle');
      const sOpts = meta.privacy_mode === 2
        ? (pass ? { passphrase: pass, keyId: opts['key-id'] || 'k1', padding: opts.padding || '4k' } : null)
        : null;
      if (meta.privacy_mode === 2 && !sOpts) {
        report.stages.ui = { ok: false, error: 'passphrase required to upload sealed UI' };
        print(report);
        process.exit(1);
      }
      const ui = await signer.uploadDir(nextId, uiDir, sOpts);
      report.stages.ui = ui;
      if (!ui.ok) { print(report); process.exit(1); }
    }

    const checkUserParity = async (parentMeta, u, allowed, acc, handle) => {
      const cu = await rpc.viewJson(nextId, 'get_user', [u.addr], signer);
      const cAllowed = parentMeta.gated ? Boolean(await rpc.viewJson(nextId, 'get_member', [u.addr], signer)) : false;
      const cAccByAddr = await rpc.viewJson(nextId, 'get_account', [u.addr], signer);
      const cAccByHandle = handle ? await rpc.viewJson(nextId, 'get_account', [handle], signer) : null;
      return Boolean(
        cu?.exists &&
        cu.role === (u.addr === signer.address ? 2 : Number(u.role || 0)) &&
        cu.banned === (u.addr === signer.address ? false : Boolean(u.banned)) &&
        cu.rep === Number(u.rep || 0) &&
        cu.posts === Number(u.posts || 0) &&
        cu.name === (u.name || '') &&
        cu.bio === (u.bio || '') &&
        (!parentMeta.gated || cAllowed === allowed) &&
        (handle
          ? (cAccByAddr?.exists && cAccByAddr.handle === handle && (!acc?.vault || cAccByAddr.vault === acc.vault) && cAccByHandle?.exists && cAccByHandle.poster === u.addr)
          : !cAccByAddr?.exists)
      );
    };

    const migrateAllUsers = async (parentMeta, onlyChanged = false, verifyAfter = false) => {
      const migrated = [];
      const totalUsers = Number(parentMeta.indexed_users || parentMeta.user_count || 0);
      const pages = Math.max(1, Math.ceil(totalUsers / 50));
      const expected = [];
      for (let page = 1; page <= pages; page++) {
        const pageData = await rpc.viewJson(parentCircle, 'get_users', [page, 50], signer);
        for (const u of (pageData.users || [])) {
          if (!CIRCLE_RE.test(u.addr || '')) continue;
          const allowed = parentMeta.gated ? Boolean(await rpc.viewJson(parentCircle, 'get_member', [u.addr], signer)) : false;
          const acc = await rpc.viewJson(parentCircle, 'get_account', [u.addr], signer);
          const rf = (Number(u.role || 0) & 3) | (u.banned ? 4 : 0) | (allowed ? 8 : 0);
          const handle = acc?.exists ? (acc.handle || '') : (u.handle || '');
          const packed = acc?.exists && acc.vault ? `${acc.main_addr || ''}\n${acc.proof_tx || ''}\n${acc.vault}` : '';
          expected.push({ u, allowed, acc, handle });
          if (onlyChanged && await checkUserParity(parentMeta, u, allowed, acc, handle)) {
            migrated.push({ addr: u.addr, synced: true });
            continue;
          }
          const imp = await signer.circleCall(nextId, 'import_user', [
            u.addr, rf, Number(u.rep || 0), Number(u.posts || 0),
            u.name || '', u.bio || '', handle, packed
          ], ou);
          migrated.push({ addr: u.addr, ok: imp.ok, tx_hash: imp.tx_hash, error: imp.receipt_error || imp.tx_error });
          if (!imp.ok) return { ok: false, migrated };
        }
      }
      if (verifyAfter) {
        for (const item of expected) {
          if (!(await checkUserParity(parentMeta, item.u, item.allowed, item.acc, item.handle))) {
            return { ok: false, error: `post-reconcile parity mismatch for ${item.u.addr}`, migrated };
          }
        }
      }
      return { ok: true, count: migrated.length, migrated };
    };

    if (!meta.archived || meta.next_circle !== nextId) {
      const mig1 = await migrateAllUsers(meta, false, false);
      report.stages.migrate_users = { ok: mig1.ok, count: mig1.count || mig1.migrated.length };
      if (!mig1.ok) { report.stages.migrate_users = mig1; print(report); process.exit(1); }

      const seal = await signer.circleCall(parentCircle, 'seal_next', [nextId], ou);
      report.stages.seal = seal;
      if (!seal.ok) { print(report); process.exit(1); }
    } else {
      report.stages.migrate_users = { ok: true, skipped: 'parent_already_sealed' };
      report.stages.seal = { ok: true, skipped: 'already_sealed' };
    }
    const parentFrozen = await rpc.viewJson(parentCircle, 'get_meta', [], signer);
    if (!parentFrozen.archived || parentFrozen.next_circle !== nextId) {
      report.stages.verify_seal = { ok: false, archived: parentFrozen.archived, next_circle: parentFrozen.next_circle };
      print(report);
      process.exit(1);
    }

    const mig2 = await migrateAllUsers(parentFrozen, true, true);
    report.stages.reconcile_users = { ok: mig2.ok, count: mig2.count || mig2.migrated.length };
    if (!mig2.ok) { report.stages.reconcile_users = mig2; print(report); process.exit(1); }

    const pFlags = (parentFrozen.media_enabled === false ? 1 : 0) | (parentFrozen.reg_paused ? 2 : 0) | (parentFrozen.read_only ? 4 : 0);
    const polRes = await signer.circleCall(nextId, 'set_policy', [
      Number(parentFrozen.reg_cooldown || 0),
      Number(parentFrozen.post_cooldown || 0),
      Number(parentFrozen.min_rep_topic || 0),
      Number(parentFrozen.min_rep_media || 0),
      Number(parentFrozen.min_rep_vote || 0),
      pFlags,
      Number(parentFrozen.max_media_kb || 60)
    ], ou);
    report.stages.policy = polRes;
    if (!polRes.ok) { print(report); process.exit(1); }
    const polCheck = await rpc.viewJson(nextId, 'get_meta', [], signer);
    if (
      polCheck.reg_cooldown !== parentFrozen.reg_cooldown ||
      polCheck.post_cooldown !== parentFrozen.post_cooldown ||
      polCheck.min_rep_topic !== parentFrozen.min_rep_topic ||
      polCheck.min_rep_media !== parentFrozen.min_rep_media ||
      polCheck.min_rep_vote !== parentFrozen.min_rep_vote ||
      polCheck.media_enabled !== parentFrozen.media_enabled ||
      polCheck.reg_paused !== parentFrozen.reg_paused ||
      polCheck.read_only !== parentFrozen.read_only ||
      polCheck.max_media_kb !== parentFrozen.max_media_kb ||
      Number(polCheck.indexed_users || 0) < Number(parentFrozen.indexed_users || 0)
    ) {
      report.stages.verify_policy = { ok: false, expected: parentFrozen, actual: polCheck };
      print(report);
      process.exit(1);
    }
    report.ok = true;
    print(report);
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
