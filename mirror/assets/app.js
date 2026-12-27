(() => {
  'use strict';
  const CIRCLE_RE = /^oct[1-9A-HJ-NP-Za-km-z]{44}$/;
  const HANDLE_RE = /^[a-zA-Z0-9_-]{3,32}$/;
  const ROLE = ['Member', 'Moderator', 'Admin'];
  const FLAG_ST = ['Open', 'Resolved', 'Dismissed'];
  const B58 = '123456789ABCDEFGHJKLMNPQRSTUVWXYZabcdefghijkmnopqrstuvwxyz';
  const PKCS8_PREFIX = Uint8Array.from([0x30,0x2e,0x02,0x01,0x00,0x30,0x05,0x06,0x03,0x2b,0x65,0x70,0x04,0x22,0x04,0x20]);
  const PAD_BYTES = { '4k': 4096, '16k': 16384, '32k': 32768, '128k': 131072 };
  const SESSION_KEY = 'octra_forum_acct_v2';
  const PENDING_KEY = 'octra_forum_pending_reg_v2';
  const $ = (id) => document.getElementById(id);

  const st = {
    cfg: null,
    rpcIdx: 0,
    rootCircle: '',
    customCircle: '',
    shards: [],
    shardIdx: 1,
    active: null,
    assetCache: new Map(),
    viewCache: new Map(),
    balCache: new Map(),
    acctCache: new Map(),
    txProofCache: new Map(),
    funderCache: new Map(),
    e2eKey: null,
    e2eCircle: '',
    userRole: 0,
    replyParent: 0,
    regPollTimer: null,
    account: {
      signedIn: false,
      handle: '',
      address: '',
      mainAddr: '',
      proofTx: '',
      verifiedMain: false,
      privB64: '',
      pubB64: '',
      cryptoKey: null,
      persist: false
    }
  };

  const esc = (s) => String(s ?? '')
    .replace(/&/g, '&amp;').replace(/</g, '&lt;').replace(/>/g, '&gt;')
    .replace(/"/g, '&quot;').replace(/'/g, '&#39;');

  const shortAddr = (a) => a && a.length > 16 ? `${a.slice(0, 9)}...${a.slice(-5)}` : (a || '');
  const wait = (ms) => new Promise((r) => setTimeout(r, ms));

  function bytesToB64(bytes) {
    let bin = '';
    for (let i = 0; i < bytes.length; i += 0x8000) bin += String.fromCharCode(...bytes.subarray(i, i + 0x8000));
    return btoa(bin);
  }

  function b64ToBytes(b64) {
    return Uint8Array.from(atob(b64), (c) => c.charCodeAt(0));
  }

  function b58Encode(bytes) {
    let hex = '';
    for (const b of bytes) hex += b.toString(16).padStart(2, '0');
    let n = BigInt('0x' + (hex || '0'));
    const out = [];
    while (n > 0n) { out.push(B58[Number(n % 58n)]); n /= 58n; }
    for (const b of bytes) { if (b === 0) out.push(B58[0]); else break; }
    return out.reverse().join('');
  }

  function randHex(len) {
    const b = crypto.getRandomValues(new Uint8Array(len));
    return Array.from(b, (x) => x.toString(16).padStart(2, '0')).join('');
  }

  async function sha256(bytes) {
    return new Uint8Array(await crypto.subtle.digest('SHA-256', bytes));
  }

  async function h256(tag, parts) {
    const enc = new TextEncoder();
    const chunks = [enc.encode(tag), new Uint8Array([0])];
    for (const p of parts) {
      const buf = p instanceof Uint8Array ? p : enc.encode(p);
      const len = new Uint8Array(4);
      new DataView(len.buffer).setUint32(0, buf.length, false);
      chunks.push(len, buf);
    }
    const total = chunks.reduce((a, c) => a + c.length, 0);
    const merged = new Uint8Array(total);
    let off = 0;
    for (const c of chunks) { merged.set(c, off); off += c.length; }
    return sha256(merged);
  }

  async function deriveCircleId(deployer, nonce, deployBody) {
    const ph = Array.from(await h256('octra:circle_deploy_payload:v1', [deployBody]), (b) => b.toString(16).padStart(2, '0')).join('');
    const nb = new Uint8Array(8);
    new DataView(nb.buffer).setBigUint64(0, BigInt(nonce), false);
    const seed = await h256('octra:circle_deploy_id:v1', [deployer, nb, ph]);
    let b58 = b58Encode(seed) || '1'.repeat(44);
    while (b58.length < 44) b58 += b58;
    return 'oct' + b58.slice(0, 44);
  }

  async function deriveAddressFromPub(pub32) {
    const h = await sha256(pub32);
    return 'oct' + b58Encode(h).padStart(44, '1');
  }

  async function importEd25519Key(privB64) {
    const raw = b64ToBytes(privB64);
    if (raw.length !== 32) throw new Error('private key must be 32 bytes');
    const der = new Uint8Array(PKCS8_PREFIX.length + 32);
    der.set(PKCS8_PREFIX, 0);
    der.set(raw, PKCS8_PREFIX.length);
    return crypto.subtle.importKey('pkcs8', der, 'Ed25519', true, ['sign']);
  }

  async function generateKeypair() {
    if (!crypto?.subtle) throw new Error('WebCrypto unavailable');
    const kp = await crypto.subtle.generateKey('Ed25519', true, ['sign', 'verify']);
    const pkcs8 = new Uint8Array(await crypto.subtle.exportKey('pkcs8', kp.privateKey));
    const pubRaw = new Uint8Array(await crypto.subtle.exportKey('raw', kp.publicKey));
    const privRaw = pkcs8.subarray(pkcs8.length - 32);
    const address = await deriveAddressFromPub(pubRaw);
    return {
      address,
      privRaw,
      pubRaw,
      privB64: bytesToB64(privRaw),
      pubB64: bytesToB64(pubRaw),
      cryptoKey: kp.privateKey
    };
  }

  async function encryptVault(privRaw, pubRaw, password) {
    const enc = new TextEncoder();
    const salt = crypto.getRandomValues(new Uint8Array(16));
    const nonce = crypto.getRandomValues(new Uint8Array(12));
    const mat = await crypto.subtle.importKey('raw', enc.encode(password), 'PBKDF2', false, ['deriveKey']);
    const key = await crypto.subtle.deriveKey(
      { name: 'PBKDF2', salt, iterations: 210000, hash: 'SHA-256' },
      mat, { name: 'AES-GCM', length: 256 }, false, ['encrypt']
    );
    const plain = new Uint8Array(64);
    plain.set(privRaw, 0);
    plain.set(pubRaw, 32);
    const ct = new Uint8Array(await crypto.subtle.encrypt({ name: 'AES-GCM', iv: nonce }, key, plain));
    const out = new Uint8Array(16 + 12 + ct.length);
    out.set(salt, 0); out.set(nonce, 16); out.set(ct, 28);
    return 'V1:' + bytesToB64(out);
  }

  async function decryptVault(blob, password) {
    if (typeof blob !== 'string' || !blob.startsWith('V1:')) throw new Error('unsupported vault format');
    const raw = b64ToBytes(blob.slice(3));
    if (raw.length < 16 + 12 + 64 + 16) throw new Error('corrupted vault');
    const salt = raw.subarray(0, 16);
    const nonce = raw.subarray(16, 28);
    const ct = raw.subarray(28);
    const mat = await crypto.subtle.importKey('raw', new TextEncoder().encode(password), 'PBKDF2', false, ['deriveKey']);
    const key = await crypto.subtle.deriveKey(
      { name: 'PBKDF2', salt, iterations: 210000, hash: 'SHA-256' },
      mat, { name: 'AES-GCM', length: 256 }, false, ['decrypt']
    );
    const plain = new Uint8Array(await crypto.subtle.decrypt({ name: 'AES-GCM', iv: nonce }, key, ct));
    if (plain.length !== 64) throw new Error('invalid decrypted key');
    const privRaw = plain.subarray(0, 32);
    const pubRaw = plain.subarray(32, 64);
    const address = await deriveAddressFromPub(pubRaw);
    const privB64 = bytesToB64(privRaw);
    const pubB64 = bytesToB64(pubRaw);
    const cryptoKey = await importEd25519Key(privB64);
    return { address, privRaw, pubRaw, privB64, pubB64, cryptoKey };
  }

  async function deriveE2eKey(passphrase, salt) {
    const enc = new TextEncoder();
    const mat = await crypto.subtle.importKey('raw', enc.encode(passphrase), 'PBKDF2', false, ['deriveKey']);
    return crypto.subtle.deriveKey(
      { name: 'PBKDF2', salt: enc.encode(`octra:forum:e2e:v1:${salt}`), iterations: 120000, hash: 'SHA-256' },
      mat, { name: 'AES-GCM', length: 256 }, false, ['encrypt', 'decrypt']
    );
  }

  async function e2eEncrypt(text) {
    if (!st.e2eKey || !text) return text;
    const nonce = crypto.getRandomValues(new Uint8Array(12));
    const ct = new Uint8Array(await crypto.subtle.encrypt({ name: 'AES-GCM', iv: nonce }, st.e2eKey, new TextEncoder().encode(text)));
    const out = new Uint8Array(12 + ct.length);
    out.set(nonce, 0); out.set(ct, 12);
    return 'E2E1:' + bytesToB64(out);
  }

  async function e2eDecrypt(val) {
    if (typeof val !== 'string' || !val.startsWith('E2E1:')) return val;
    if (!st.e2eKey) return '[encrypted - enter passphrase above]';
    try {
      const raw = b64ToBytes(val.slice(5));
      const plain = await crypto.subtle.decrypt({ name: 'AES-GCM', iv: raw.subarray(0, 12) }, st.e2eKey, raw.subarray(12));
      return new TextDecoder().decode(plain);
    } catch (_) {
      return '[encrypted - wrong passphrase]';
    }
  }

  async function encryptSealedBytes(circleId, keyId, passphrase, plainBytes, paddingClass) {
    const enc = new TextEncoder();
    const mat = await crypto.subtle.importKey('raw', enc.encode(passphrase), 'PBKDF2', false, ['deriveKey']);
    const aesKey = await crypto.subtle.deriveKey(
      { name: 'PBKDF2', salt: enc.encode(`octra:circle:sealed_read:v1:${circleId}:${keyId}`), iterations: 120000, hash: 'SHA-256' },
      mat, { name: 'AES-GCM', length: 256 }, false, ['encrypt']
    );
    const bare = new Uint8Array(4 + plainBytes.length);
    new DataView(bare.buffer).setUint32(0, plainBytes.length, false);
    bare.set(plainBytes, 4);
    const target = PAD_BYTES[paddingClass] || 0;
    let frame = bare;
    if (target) {
      const aligned = Math.ceil(bare.length / target) * target;
      if (aligned > bare.length) {
        const pad = crypto.getRandomValues(new Uint8Array(aligned - bare.length));
        frame = new Uint8Array(aligned);
        frame.set(bare, 0); frame.set(pad, bare.length);
      }
    }
    const nonce = crypto.getRandomValues(new Uint8Array(12));
    const ct = new Uint8Array(await crypto.subtle.encrypt({ name: 'AES-GCM', iv: nonce }, aesKey, frame));
    const magic = enc.encode('OCRS1');
    const env = new Uint8Array(magic.length + nonce.length + ct.length);
    env.set(magic, 0); env.set(nonce, magic.length); env.set(ct, magic.length + nonce.length);
    const dSalt = JSON.stringify(['octra:circle:sealed_digest', circleId, keyId]).replace(/\u007f/g, '\\u007f');
    const hmacKey = await crypto.subtle.deriveKey(
      { name: 'PBKDF2', salt: enc.encode(dSalt), iterations: 120000, hash: 'SHA-256' },
      mat, { name: 'HMAC', hash: 'SHA-256', length: 256 }, false, ['sign']
    );
    const dig = new Uint8Array(await crypto.subtle.sign('HMAC', hmacKey, plainBytes));
    const hex = Array.from(dig, (b) => b.toString(16).padStart(2, '0')).join('');
    return { ciphertext_b64: bytesToB64(env), plaintext_hash: hex };
  }

  function assetOu(b64Len) {
    const raw = Math.ceil(b64Len / 4) * 3;
    for (const [lim, ou] of [[4096, 5000], [16384, 10000], [32768, 20000], [131072, 40000], [524288, 80000]]) {
      if (raw <= lim) return ou;
    }
    return 160000;
  }

  function parseOctRaw(val) {
    const s = String(val || '').trim();
    if (!/^\d+(\.\d+)?$/.test(s)) return null;
    const [w, f = ''] = s.split('.');
    return (BigInt(w || '0') * 1000000n + BigInt(f.padEnd(6, '0').slice(0, 6))).toString();
  }

  function fmtUnit(raw, compact = false) {
    const dec = Number(st.cfg?.unit_decimals ?? 6);
    const unit = st.cfg?.unit || 'OCT';
    const v = BigInt(raw || 0);
    if (v === 0n) return `0 ${unit}`;
    const s = v.toString().padStart(dec + 1, '0');
    const whole = s.slice(0, -dec);
    let frac = s.slice(-dec).replace(/0+$/, '');
    if (compact && frac.length > 2) frac = frac.slice(0, 2).replace(/0+$/, '');
    return `${frac ? `${whole}.${frac}` : whole} ${unit}`;
  }

  function effectiveAddr() {
    return st.account.signedIn ? st.account.address : '';
  }

  function saveSession() {
    try {
      sessionStorage.removeItem(SESSION_KEY);
      localStorage.removeItem(SESSION_KEY);
      if (!st.account.signedIn) return;
      const data = JSON.stringify({
        handle: st.account.handle,
        address: st.account.address,
        privB64: st.account.privB64,
        pubB64: st.account.pubB64,
        persist: st.account.persist
      });
      (st.account.persist ? localStorage : sessionStorage).setItem(SESSION_KEY, data);
    } catch (_) {}
  }

  async function restoreSession() {
    try {
      const raw = JSON.parse(localStorage.getItem(SESSION_KEY) || sessionStorage.getItem(SESSION_KEY) || 'null');
      if (!raw || !raw.privB64 || !raw.pubB64 || !CIRCLE_RE.test(raw.address || '')) return;
      st.account.cryptoKey = await importEd25519Key(raw.privB64);
      st.account.signedIn = true;
      st.account.handle = raw.handle || '';
      st.account.address = raw.address;
      st.account.privB64 = raw.privB64;
      st.account.pubB64 = raw.pubB64;
      st.account.persist = Boolean(raw.persist);
    } catch (_) {}
  }

  function loadPendingReg() {
    try { return JSON.parse(sessionStorage.getItem(PENDING_KEY) || 'null'); } catch (_) { return null; }
  }

  function savePendingReg(obj) {
    try {
      if (!obj) sessionStorage.removeItem(PENDING_KEY);
      else sessionStorage.setItem(PENDING_KEY, JSON.stringify(obj));
    } catch (_) {}
  }

  function qs(extra = {}) {
    const p = new URLSearchParams();
    if (st.customCircle) p.set('c', st.customCircle);
    for (const [k, v] of Object.entries(extra)) {
      if (v !== null && v !== undefined && v !== '') p.set(k, String(v));
    }
    const q = p.toString();
    return q ? `?${q}` : '';
  }

  function routeHref(path, extra = {}) {
    return `${path}${qs(extra)}`;
  }

  function formatRpcError(e, fallback = 'request failed') {
    if (!e) return fallback;
    if (typeof e === 'string') return e;
    if (typeof e === 'object') {
      if (typeof e.reason === 'string' && e.reason) return e.reason;
      if (typeof e.message === 'string' && e.message) return e.message;
      if (e.error) return formatRpcError(e.error, fallback);
      try { return JSON.stringify(e); } catch (_) {}
    }
    return String(e);
  }

  async function rpcCall(method, params = []) {
    const urls = st.cfg.rpc_urls?.length ? st.cfg.rpc_urls : [st.cfg.rpc_url];
    let lastErr;
    for (let i = 0; i < Math.max(urls.length, 3); i++) {
      const idx = (st.rpcIdx + i) % urls.length;
      try {
        const res = await fetch(urls[idx], {
          method: 'POST',
          headers: { 'Content-Type': 'application/json' },
          body: JSON.stringify({ jsonrpc: '2.0', id: 1, method, params })
        });
        const data = await res.json();
        if (data.error) throw new Error(formatRpcError(data.error, 'rpc error'));
        st.rpcIdx = idx;
        return data.result;
      } catch (err) {
        lastErr = err;
      }
    }
    throw lastErr || new Error('rpc unavailable');
  }

  async function viewRaw(circle, method, params = [], fresh = false) {
    const key = `raw:${circle}:${method}:${JSON.stringify(params)}`;
    const now = Date.now();
    const hit = st.viewCache.get(key);
    const ttl = Number(st.cfg?.cache_ttl_ms || 15000);
    if (!fresh && hit && now - hit.ts < ttl) return hit.val;
    const r = await rpcCall('circle_view', [circle, method, params]);
    const raw = r && typeof r === 'object' && 'result' in r ? r.result : r;
    st.viewCache.set(key, { ts: now, val: raw });
    return raw;
  }

  async function view(circle, method, params = [], fresh = false) {
    const key = `${circle}:${method}:${JSON.stringify(params)}`;
    const now = Date.now();
    const hit = st.viewCache.get(key);
    const ttl = Number(st.cfg?.cache_ttl_ms || 15000);
    if (!fresh && hit && now - hit.ts < ttl) return hit.val;
    const r = await rpcCall('circle_view', [circle, method, params]);
    const raw = r && typeof r === 'object' && 'result' in r ? r.result : r;
    const val = typeof raw === 'string' ? JSON.parse(raw) : raw;
    st.viewCache.set(key, { ts: now, val });
    return val;
  }

  async function findAccount(query, fresh = false) {
    const key = String(query || '').trim().toLowerCase();
    if (!key) return null;
    const now = Date.now();
    const hit = st.acctCache.get(key);
    if (!fresh && hit && now - hit.ts < 30000) return hit.val;
    for (let i = st.shards.length - 1; i >= 0; i--) {
      try {
        const acc = await view(st.shards[i].circle, 'get_account', [query.trim()], fresh);
        if (acc && acc.exists) {
          st.acctCache.set(key, { ts: now, val: acc });
          return acc;
        }
      } catch (_) {}
    }
    st.acctCache.set(key, { ts: now, val: null });
    return null;
  }

  async function findAllFunders(addr, fresh = false) {
    if (!CIRCLE_RE.test(addr || '')) return [];
    const now = Date.now();
    const hit = st.funderCache.get(addr);
    if (!fresh && hit && now - hit.ts < 30000) return hit.val;
    try {
      const acctInfo = await rpcCall('octra_account', [addr, 50]);
      const shardSet = new Set(st.shards.map((s) => s.circle));
      const txs = [...(acctInfo?.recent_txs || [])].sort((a, b) => (a.epoch || 0) - (b.epoch || 0));
      const seen = new Set();
      const funders = [];
      for (const t of txs) {
        const full = await rpcCall('octra_transaction', [t.hash]).catch(() => null);
        if (!full || full.status !== 'confirmed' || full.op_type !== 'standard' || full.to !== addr) continue;
        if (!CIRCLE_RE.test(full.from || '') || full.from === addr || shardSet.has(full.from)) continue;
        const amt = BigInt(full.amount_raw || 0);
        if (amt >= 100000n && !seen.has(full.from)) {
          seen.add(full.from);
          funders.push(full.from);
        }
      }
      st.funderCache.set(addr, { ts: now, val: funders });
      return funders;
    } catch (_) {
      return [];
    }
  }

  async function verifyFundingProof(acc) {
    if (!acc || !acc.exists || !CIRCLE_RE.test(acc.main_addr || '') || !acc.proof_tx) return false;
    if (acc.main_addr === acc.poster) return false;
    const key = `${acc.poster}:${acc.main_addr}:${acc.proof_tx}`;
    if (st.txProofCache.has(key)) return st.txProofCache.get(key);
    try {
      const tx = await rpcCall('octra_transaction', [acc.proof_tx]);
      const ok = Boolean(
        tx && tx.status === 'confirmed' &&
        tx.from === acc.main_addr &&
        tx.to === acc.poster &&
        BigInt(tx.amount_raw || 0) > 0n
      );
      st.txProofCache.set(key, ok);
      return ok;
    } catch (_) {
      return false;
    }
  }

  async function fetchBalance(addr, fresh = false) {
    if (!CIRCLE_RE.test(addr || '')) return null;
    const now = Date.now();
    const hit = st.balCache.get(addr);
    if (!fresh && hit && now - hit.ts < 30000) return hit.val;
    try {
      const r = await rpcCall('octra_balance', [addr]);
      const val = {
        raw: BigInt(r?.balance_raw || 0),
        nonce: Math.max(Number(r?.nonce || 0), Number(r?.pending_nonce || 0))
      };
      st.balCache.set(addr, { ts: now, val });
      return val;
    } catch (_) {
      return null;
    }
  }

  async function resolveHolderInfo(addr, fresh = false) {
    const [bal, acc] = await Promise.all([fetchBalance(addr, fresh), findAccount(addr, fresh)]);
    let totalRaw = bal ? bal.raw : 0n;
    const funderAddrs = [];
    const seen = new Set([addr]);
    if (acc && acc.exists) {
      if (acc.main_addr && acc.proof_tx && !seen.has(acc.main_addr) && await verifyFundingProof(acc)) {
        seen.add(acc.main_addr);
        funderAddrs.push(acc.main_addr);
      }
      const scanned = await findAllFunders(addr, fresh);
      for (const f of scanned) {
        if (!seen.has(f)) {
          seen.add(f);
          funderAddrs.push(f);
        }
      }
    }
    const funders = [];
    for (const f of funderAddrs) {
      const fb = await fetchBalance(f, fresh);
      const raw = fb ? fb.raw : 0n;
      totalRaw += raw;
      funders.push({ addr: f, raw });
    }
    return {
      totalRaw,
      posterRaw: bal ? bal.raw : 0n,
      verified: funders.length > 0,
      mainAddr: funders[0]?.addr || '',
      funders,
      handle: acc?.handle || ''
    };
  }

  async function hydrateBalances(rootEl) {
    const nodes = Array.from(rootEl.querySelectorAll('[data-bal]'));
    const addrs = [...new Set(nodes.map((n) => n.getAttribute('data-bal')).filter((a) => CIRCLE_RE.test(a)))];
    await Promise.all(addrs.map(async (addr) => {
      const info = await resolveHolderInfo(addr);
      const txt = fmtUnit(info.totalRaw, true);
      for (const el of nodes) {
        if (el.getAttribute('data-bal') === addr) {
          const pref = el.getAttribute('data-bal-prefix') || '';
          el.textContent = `${pref}${txt}${info.verified ? ' ✓' : ''}`;
          if (info.verified) {
            el.classList.remove('bal');
            el.classList.add('verified');
            el.title = `Includes ${info.funders.length} linked funder wallet${info.funders.length > 1 ? 's' : ''}: ${info.funders.map((f) => shortAddr(f.addr)).join(', ')}`;
          }
          el.classList.remove('hidden');
        }
      }
    }));
  }

  async function refreshAccountContext() {
    st.userRole = 0;
    st.account.mainAddr = '';
    st.account.proofTx = '';
    st.account.verifiedMain = false;
    if (st.account.signedIn && st.active) {
      const [u, acc] = await Promise.all([
        view(st.active.circle, 'get_user', [st.account.address], true).catch(() => null),
        findAccount(st.account.address, true).catch(() => null)
      ]);
      st.userRole = u?.role || 0;
      if (acc && acc.exists) {
        st.account.handle = acc.handle || st.account.handle;
        st.account.mainAddr = acc.main_addr || '';
        st.account.proofTx = acc.proof_tx || '';
        st.account.verifiedMain = await verifyFundingProof(acc);
      }
    }
    await updateHeaderButton();
  }

  async function updateHeaderButton() {
    const btn = $('wallet-btn');
    if (!st.account.signedIn) {
      btn.textContent = 'Sign In / Register';
      btn.classList.remove('connected');
      btn.removeAttribute('title');
      return;
    }
    btn.classList.add('connected');
    const bal = await fetchBalance(st.account.address);
    const label = st.account.handle ? `@${st.account.handle}` : shortAddr(st.account.address);
    btn.textContent = `${label} | ${fmtUnit(bal ? bal.raw : 0n, true)}`;
    btn.title = 'Forum wallet balance (open account for holder weight, top-up, and withdrawals)';
  }

  function flashBanner(id, text, kind = '') {
    const el = $(id);
    if (!el) return;
    const sticky = id === 'tx-banner' ? ' sticky-banner' : '';
    if (!text) { el.className = `banner${sticky} hidden`; el.textContent = ''; return; }
    el.className = `banner${sticky}${kind ? ` ${kind}` : ''}`;
    el.textContent = text;
  }

  function canonicalTx(tx) {
    let s = `{"from":${JSON.stringify(tx.from)},"to_":${JSON.stringify(tx.to_)},"amount":${JSON.stringify(tx.amount)},"nonce":${tx.nonce},"ou":${JSON.stringify(tx.ou)},"timestamp":${tx.timestamp},"op_type":${JSON.stringify(tx.op_type || 'standard')}`;
    if (tx.encrypted_data) s += `,"encrypted_data":${JSON.stringify(tx.encrypted_data)}`;
    if (tx.message) s += `,"message":${JSON.stringify(tx.message)}`;
    return s + '}';
  }

  async function waitTxConfirmed(txHash, opType = 'circle_call') {
    for (let i = 0; i < 40; i++) {
      await wait(2800);
      const tx = await rpcCall('octra_transaction', [txHash]).catch(() => null);
      if (tx && tx.status && tx.status !== 'pending') {
        if (tx.status !== 'confirmed') throw new Error(formatRpcError(tx.error, `tx ${tx.status}`));
        if (opType === 'circle_call') {
          const rcpt = await rpcCall('contract_receipt', [txHash]).catch(() => null);
          if (rcpt && rcpt.success === false) throw new Error(formatRpcError(rcpt.error, 'program execution failed'));
        }
        return tx;
      }
      if (opType === 'circle_call' && i >= 2) {
        const rcpt = await rpcCall('contract_receipt', [txHash]).catch(() => null);
        if (rcpt && typeof rcpt === 'object' && 'success' in rcpt) {
          if (rcpt.success === false) throw new Error(formatRpcError(rcpt.error, 'program execution failed'));
          return { status: 'confirmed', epoch: rcpt.epoch };
        }
      }
    }
    throw new Error(`submitted (${txHash.slice(0, 12)}...), still confirming`);
  }

  async function submitSignedTx(signer, to, amountRaw, ou, opType, encryptedData = null, message = null, nonceOverride = null) {
    const bal = await fetchBalance(signer.address, true);
    const nonce = nonceOverride ?? ((bal?.nonce || 0) + 1);
    const tx = {
      from: signer.address,
      to_: to,
      amount: String(amountRaw),
      nonce,
      ou: String(ou),
      timestamp: Date.now() / 1000,
      op_type: opType
    };
    if (encryptedData) tx.encrypted_data = encryptedData;
    if (message) tx.message = message;
    const sigBuf = new Uint8Array(await crypto.subtle.sign('Ed25519', signer.cryptoKey, new TextEncoder().encode(canonicalTx(tx))));
    const env = { ...tx, signature: bytesToB64(sigBuf), public_key: signer.pubB64 };
    const sub = await rpcCall('octra_submit', [env]);
    const txHash = sub?.tx_hash || sub?.hash;
    if (!txHash) throw new Error('transaction submit failed');
    return txHash;
  }

  async function executeCircleCall(method, params, amountRaw = '0', ou = '10000', targetCircle = null) {
    const cid = targetCircle || st.active?.circle;
    if (!cid) throw new Error('no active circle');
    if (!st.account.signedIn) {
      openAccountModal('signin');
      throw new Error('sign in or register first');
    }
    flashBanner('tx-banner', `Submitting ${method}...`);
    const txHash = await submitSignedTx(st.account, cid, amountRaw, ou, 'circle_call', method, JSON.stringify(params));
    flashBanner('tx-banner', `${method} submitted (${txHash.slice(0, 12)}...), confirming on-chain...`);
    await waitTxConfirmed(txHash, 'circle_call');
    st.viewCache.clear();
    st.balCache.clear();
    st.acctCache.clear();
    await walkShards();
    await refreshAccountContext();
    flashBanner('tx-banner', `${method} confirmed on-chain.`, 'ok');
    setTimeout(() => flashBanner('tx-banner', ''), 5000);
    await render();
  }

  async function compressImageFile(file) {
    if (!file || !file.type || !file.type.startsWith('image/')) throw new Error('select an image file');
    const imgUrl = URL.createObjectURL(file);
    let img;
    try {
      img = await new Promise((resolve, reject) => {
        const el = new Image();
        el.onload = () => resolve(el);
        el.onerror = () => reject(new Error('failed to decode image'));
        el.src = imgUrl;
      });
    } finally {
      URL.revokeObjectURL(imgUrl);
    }
    const canvas = document.createElement('canvas');
    const ctx = canvas.getContext('2d');
    const scales = [1024, 800, 640, 480, 360];
    const mimes = ['image/webp', 'image/jpeg'];
    const quals = [0.82, 0.7, 0.56, 0.42];
    for (const maxDim of scales) {
      let w = img.naturalWidth || img.width;
      let h = img.naturalHeight || img.height;
      if (w > maxDim || h > maxDim) {
        const s = maxDim / Math.max(w, h);
        w = Math.max(1, Math.round(w * s));
        h = Math.max(1, Math.round(h * s));
      }
      canvas.width = w;
      canvas.height = h;
      ctx.clearRect(0, 0, w, h);
      ctx.drawImage(img, 0, 0, w, h);
      for (const mime of mimes) {
        for (const q of quals) {
          const blob = await new Promise((r) => canvas.toBlob(r, mime, q));
          if (!blob || blob.type !== mime) continue;
          const bytes = new Uint8Array(await blob.arrayBuffer());
          if (bytes.length <= 44000) {
            return { contentType: mime, bytes, b64: bytesToB64(bytes), previewUrl: URL.createObjectURL(blob) };
          }
        }
      }
    }
    throw new Error('image too large to compress under 44 KB on-chain limit');
  }

  async function uploadNativeMedia(item, circle, privacyMode) {
    let ct = item.contentType;
    let b64 = item.b64;
    if (privacyMode === 1 && st.e2eKey) {
      const nonce = crypto.getRandomValues(new Uint8Array(12));
      const encCt = new Uint8Array(await crypto.subtle.encrypt({ name: 'AES-GCM', iv: nonce }, st.e2eKey, item.bytes));
      const merged = new Uint8Array(12 + encCt.length);
      merged.set(nonce, 0); merged.set(encCt, 12);
      ct = 'application/octet-stream';
      b64 = bytesToB64(merged);
    }
    flashBanner('tx-banner', `Uploading image on-chain (${Math.round(item.bytes.length / 1024)} KB)...`);
    const txHash = await submitSignedTx(st.account, circle, '0', 15000, 'circle_call', 'put_media', JSON.stringify([ct, b64]));
    flashBanner('tx-banner', `Confirming on-chain image (${txHash.slice(0, 12)}...)...`);
    await waitTxConfirmed(txHash, 'circle_call');
    const rcpt = await rpcCall('contract_receipt', [txHash]).catch(() => null);
    if (typeof rcpt?.return_value === 'string' && /^\/kv\/\d+$/.test(rcpt.return_value)) {
      return rcpt.return_value;
    }
    const m = await view(circle, 'get_meta', [], true);
    return `/kv/${m.media_count}`;
  }

  function wireImagePicker(ids, textareaId) {
    let attached = null;
    const fileIn = $(ids.file);
    const btn = $(ids.btn);
    const clr = $(ids.clr);
    const info = $(ids.info);
    const img = $(ids.img);
    const ta = $(textareaId);

    const setItem = (item) => {
      if (attached?.previewUrl) URL.revokeObjectURL(attached.previewUrl);
      attached = item;
      if (item) {
        img.src = item.previewUrl;
        img.hidden = false;
        clr.hidden = false;
        info.textContent = `${(item.bytes.length / 1024).toFixed(1)} KB ${item.contentType.split('/')[1].toUpperCase()}`;
      } else {
        img.removeAttribute('src');
        img.hidden = true;
        clr.hidden = true;
        info.textContent = 'Attach or paste image (metadata stripped, stored on-chain)';
        if (fileIn) fileIn.value = '';
      }
    };

    const handleFile = async (f) => {
      if (!f) return;
      try {
        info.textContent = 'Compressing image...';
        const item = await compressImageFile(f);
        setItem(item);
      } catch (err) {
        info.textContent = err.message || 'Image error';
      }
    };

    if (btn && fileIn) btn.onclick = () => fileIn.click();
    if (fileIn) fileIn.onchange = () => handleFile(fileIn.files?.[0]);
    if (clr) clr.onclick = () => setItem(null);
    if (ta) {
      ta.addEventListener('paste', (e) => {
        const items = e.clipboardData?.items || [];
        for (const it of items) {
          if (it.type && it.type.startsWith('image/')) {
            e.preventDefault();
            handleFile(it.getAsFile());
            break;
          }
        }
      });
    }
    return { get: () => attached, clear: () => setItem(null) };
  }

  async function fetchAssetUrl(circle, mediaPath) {
    if (!mediaPath) return '';
    let cid = circle;
    let p = mediaPath;
    if (mediaPath.startsWith('oct://')) {
      cid = mediaPath.slice(6, 53);
      p = mediaPath.slice(53);
    }
    if (!CIRCLE_RE.test(cid)) return '';
    const kvMatch = p.match(/^\/kv\/(\d+)$/);
    if (kvMatch) {
      const key = `${cid}${p}:${st.e2eKey ? 'u' : 'l'}`;
      if (st.assetCache.has(key)) return st.assetCache.get(key);
      try {
        const raw = await viewRaw(cid, 'get_media', [Number(kvMatch[1])]);
        if (typeof raw !== 'string') return '';
        const nl = raw.indexOf('\n');
        if (nl < 1) return '';
        let ct = raw.slice(0, nl);
        let bytes = b64ToBytes(raw.slice(nl + 1));
        if (ct === 'application/octet-stream') {
          if (!st.e2eKey) return '';
          const plain = await crypto.subtle.decrypt({ name: 'AES-GCM', iv: bytes.subarray(0, 12) }, st.e2eKey, bytes.subarray(12));
          bytes = new Uint8Array(plain);
          ct = 'image/webp';
        }
        if (!/^image\/(webp|jpeg|png|gif)$/i.test(ct)) return '';
        const url = URL.createObjectURL(new Blob([bytes], { type: ct }));
        st.assetCache.set(key, url);
        return url;
      } catch (_) {
        return '';
      }
    }
    if (!p.startsWith('/media/')) return '';
    const key = `${cid}${p}`;
    if (st.assetCache.has(key)) return st.assetCache.get(key);
    try {
      const a = await rpcCall('circle_asset', [cid, p]);
      const b64 = a?.body_b64 || a?.data_b64 || a?.content_b64;
      if (!b64) return '';
      const bytes = b64ToBytes(b64);
      const ct = /^image\/(svg\+xml|png|jpeg|webp|gif)$/i.test(a.content_type || '') ? a.content_type : 'application/octet-stream';
      const url = URL.createObjectURL(new Blob([bytes], { type: ct }));
      st.assetCache.set(key, url);
      return url;
    } catch (_) {
      return '';
    }
  }

  async function hydrateMedia(rootEl, circle) {
    const slots = rootEl.querySelectorAll('[data-media]');
    await Promise.all(Array.from(slots).map(async (el) => {
      const path = el.getAttribute('data-media');
      const url = await fetchAssetUrl(circle, path);
      if (!url) { el.textContent = `[media unavailable: ${path}]`; return; }
      const img = document.createElement('img');
      img.className = 'post-media';
      img.src = url;
      img.alt = path;
      el.replaceChildren(img);
    }));
  }

  async function walkShards() {
    const out = [];
    const seen = new Set();
    let cur = st.rootCircle;
    const maxHops = Number(st.cfg.max_shards_walk || 64);
    for (let i = 0; i < maxHops && cur && !seen.has(cur); i++) {
      seen.add(cur);
      const meta = await view(cur, 'get_meta', []);
      out.push({ index: meta.shard_index || (i + 1), circle: cur, meta });
      cur = meta.next_circle || '';
    }
    st.shards = out;
  }

  function applyTheme() {
    const t = st.cfg.theme || {};
    const root = document.documentElement.style;
    if (t.header_bg) root.setProperty('--header-bg', t.header_bg);
    if (t.header_border) root.setProperty('--header-border', t.header_border);
    if (t.accent) root.setProperty('--accent', t.accent);
    if (t.page_bg) root.setProperty('--page-bg', t.page_bg);
  }

  function parseRoute() {
    let p = location.pathname || '/';
    const sp = new URLSearchParams(location.search);
    const page = Math.max(1, Number(sp.get('page') || 1) || 1);
    let shardIdx = st.shards.length ? st.shards[st.shards.length - 1].index : 1;
    const sm = p.match(/^\/s\/(\d+)(\/.*)?$/);
    if (sm) { shardIdx = Number(sm[1]); p = sm[2] || '/'; }
    const tip = st.shards[st.shards.length - 1];
    const active = st.shards.find((s) => s.index === shardIdx) || tip;
    st.active = active;
    st.shardIdx = active.index;
    const prefix = active.index === tip.index ? '' : `/s/${active.index}`;
    return { p, sp, page, active, tip, prefix };
  }

  function renderE2eBanner(route) {
    const m = route.active.meta;
    const el = $('e2e-banner');
    if (m.privacy_mode !== 1) {
      el.className = 'banner hidden';
      el.replaceChildren();
      return;
    }
    if (st.e2eCircle !== route.active.circle) {
      st.e2eKey = null;
      st.e2eCircle = route.active.circle;
    }
    el.className = st.e2eKey ? 'banner ok' : 'banner';
    el.innerHTML = st.e2eKey
      ? `<span>Passphrase-encrypted private forum unlocked in memory.</span><button type="button" id="e2e-lock-btn" class="btn btn-sm">Lock</button>`
      : `<span>This is a passphrase-encrypted private forum. Enter the shared passphrase to read and post (stays in memory only).</span>
         <span class="form-row"><input id="e2e-pass-in" class="input input-inline" type="password" placeholder="shared passphrase"><button type="button" id="e2e-unlock-btn" class="btn btn-primary btn-sm">Unlock</button></span>`;
    const uBtn = $('e2e-unlock-btn');
    if (uBtn) {
      const unlock = async () => {
        const pw = $('e2e-pass-in').value;
        if (!pw || !m.salt) return;
        st.e2eKey = await deriveE2eKey(pw, m.salt);
        render();
      };
      uBtn.onclick = unlock;
      $('e2e-pass-in').onkeydown = (e) => { if (e.key === 'Enter') unlock(); };
    }
    const lBtn = $('e2e-lock-btn');
    if (lBtn) lBtn.onclick = () => { st.e2eKey = null; render(); };
  }

  function renderChrome(route) {
    const m = route.active.meta;
    const title = m.title || st.cfg.title || 'Octra Forum';
    document.title = title;
    $('site-title').textContent = title;
    $('site-title').href = routeHref('/');
    $('site-subtitle').textContent = m.description || st.cfg.subtitle || '';

    const nav = $('forum-nav');
    let navHtml = '<div class="nav-links">';
    navHtml += `<a href="${esc(routeHref(`${route.prefix}/`))}" class="${route.p === '/' ? 'active' : ''}">Board Index</a>`;
    navHtml += `<a href="${esc(routeHref(`${route.prefix}/recent`))}" class="${route.p === '/recent' ? 'active' : ''}">Recent Topics</a>`;
    navHtml += `<a href="${esc(routeHref('/shards'))}" class="${route.p === '/shards' ? 'active' : ''}">Shards</a>`;
    navHtml += `<a href="${esc(routeHref(`${route.prefix}/mod`))}" class="${route.p === '/mod' ? 'active' : ''}">Moderation</a>`;
    navHtml += `<a href="${esc(routeHref('/docs'))}" class="${route.p === '/docs' ? 'active' : ''}">Docs</a>`;
    navHtml += '</div>';
    if (st.shards.length > 1) {
      navHtml += '<select id="shard-picker" class="shard-select" aria-label="Select shard">';
      for (const s of st.shards) {
        const sel = s.index === route.active.index ? ' selected' : '';
        navHtml += `<option value="${s.index}"${sel}>Shard #${s.index}${s.meta.archived ? ' (archive)' : ' (active)'}</option>`;
      }
      navHtml += '</select>';
    }
    nav.innerHTML = navHtml;
    const picker = $('shard-picker');
    if (picker) {
      picker.onchange = () => {
        const idx = Number(picker.value);
        navTo(idx === route.tip.index ? routeHref('/') : routeHref(`/s/${idx}/`));
      };
    }

    const totalThreads = st.shards.reduce((a, s) => a + (s.meta.thread_count || 0), 0);
    const totalPosts = st.shards.reduce((a, s) => a + (s.meta.post_count || 0), 0);
    const modeBadge = m.privacy_mode === 1 ? ' | Private E2E' : (m.privacy_mode === 2 ? ' | Sealed' : '');
    $('stats-strip').innerHTML =
      `<span>Shard #${route.active.index}/${st.shards.length} | ${totalThreads} threads | ${totalPosts} replies | ${m.user_count || 0} users | epoch ${m.epoch || 0}${modeBadge}</span>` +
      `<span class="mono">${esc(st.cfg.network || 'octra')} | ${esc(shortAddr(route.active.circle))}</span>`;

    renderE2eBanner(route);

    if (m.archived && m.next_circle) {
      flashBanner('shard-banner', `Viewing archived shard #${route.active.index}. New posts go to active shard #${route.tip.index} (${route.tip.circle}).`);
    } else {
      flashBanner('shard-banner', '');
    }

    const disc = st.cfg.disclaimer || 'Independent open-source interface provided as is with no warranty or operator liability.';
    const src = st.cfg.source_url ? `<a href="${esc(st.cfg.source_url)}" target="_blank" rel="noopener noreferrer">octra-forum (MIT)</a>` : 'octra-forum (MIT)';
    $('forum-footer').innerHTML = `
      <div class="footer-links">
        <span>Powered by ${src}</span>
        <span>|</span>
        <a href="${esc(routeHref('/docs'))}">Docs</a>
        <span>|</span>
        <a href="${esc(routeHref('/launch'))}">Launch your own</a>
        <span>|</span>
        <a href="/llms.txt">llms.txt</a>
        <span>|</span>
        <a href="/agent.json">agent.json</a>
      </div>
      <div class="footer-disc">Reading <span class="mono">${esc(route.active.circle)}</span> directly via Octra JSON-RPC | ${esc(disc)}</div>`;
  }

  async function renderThreadRows(threads, cats, prefix) {
    if (!threads.length) return '<tr><td colspan="5" class="muted">No threads found.</td></tr>';
    const rows = [];
    for (const t of threads) {
      const decTitle = t.hidden ? '[hidden]' : await e2eDecrypt(t.title);
      const badges = [
        t.pinned ? '<span class="badge ok">PIN</span>' : '',
        t.locked ? '<span class="badge arch">LOCKED</span>' : '',
        t.hidden ? '<span class="badge err">HIDDEN</span>' : '',
        t.media ? '<span class="badge img">IMG</span>' : '',
        t.tips > 0 ? `<span class="badge tip">${esc(fmtUnit(t.tips, true))}</span>` : ''
      ].join('');
      const author = t.author_name ? esc(t.author_name) : `<span class="mono">${esc(shortAddr(t.author))}</span>`;
      rows.push(`<tr>
        <td class="num muted">#${t.tid}</td>
        <td>
          <div class="topic-title"><a href="${esc(routeHref(`${prefix}/t/${t.tid}`))}">${esc(decTitle)}</a>${badges}</div>
          <div class="topic-sub">${esc(cats[t.cat] || 'General')} | by <a href="${esc(routeHref(`/u/${t.author}`))}">${author}</a> <span class="badge bal hidden" data-bal="${esc(t.author)}"></span></div>
        </td>
        <td class="num">${t.replies}</td>
        <td class="num">${t.score}</td>
        <td class="num muted">${t.created}</td>
      </tr>`);
    }
    return rows.join('');
  }

  async function renderBoardIndex(route) {
    const app = $('app');
    const cats = route.active.meta.categories || ['General'];
    const eff = effectiveAddr();
    const canPost = !route.active.meta.archived;
    const previews = await Promise.all(cats.map((_, i) =>
      view(route.active.circle, 'get_threads', [i, 1, 1]).catch(() => ({ total: 0, threads: [] }))
    ));
    const rows = [];
    for (let i = 0; i < cats.length; i++) {
      const p = previews[i] || { total: 0, threads: [] };
      const latest = p.threads?.[0] || null;
      let lastHtml = '<span class="muted">No topics yet</span>';
      if (latest) {
        const decTitle = latest.hidden ? '[hidden]' : await e2eDecrypt(latest.title);
        const author = latest.author_name ? esc(latest.author_name) : `<span class="mono">${esc(shortAddr(latest.author))}</span>`;
        lastHtml = `<div class="topic-title"><a href="${esc(routeHref(`${route.prefix}/t/${latest.tid}`))}">${esc(decTitle)}</a></div>
          <div class="topic-sub">by <a href="${esc(routeHref(`/u/${latest.author}`))}">${author}</a> <span class="badge bal hidden" data-bal="${esc(latest.author)}"></span> | epoch ${latest.created}</div>`;
      }
      rows.push(`<tr>
        <td>
          <div class="board-name"><a href="${esc(routeHref(`${route.prefix}/c/${i}`))}">${esc(cats[i])}</a></div>
          <div class="board-desc">Browse and discuss topics in ${esc(cats[i])}.</div>
        </td>
        <td class="num">${p.total || 0}</td>
        <td>${lastHtml}</td>
      </tr>`);
    }

    const catOpts = cats.map((c, i) => `<option value="${i}">${esc(c)}</option>`).join('');
    app.innerHTML = `
      <div class="cat-bar">
        <span>Boards</span>
        <div class="cat-bar-right">
          ${eff ? `<a class="btn btn-sm" href="${esc(routeHref(`/u/${eff}`))}">My Profile</a>` : ''}
          ${canPost ? `<button type="button" id="toggle-compose" class="btn btn-accent btn-sm">+ New Topic</button>` : ''}
        </div>
      </div>
      <div id="compose-panel" class="box form-grid" hidden>
        <div class="form-row">
          <select id="nt-cat" class="input input-inline">${catOpts}</select>
          <input id="nt-title" class="input flex-1" type="text" maxlength="140" placeholder="Topic title">
        </div>
        <textarea id="nt-body" class="input" rows="5" maxlength="4096" placeholder="Write your post (plain text or markdown, paste an image directly)..."></textarea>
        <div class="attach-bar">
          <input id="nt-file" type="file" accept="image/*" hidden>
          <button type="button" id="nt-attach" class="btn btn-sm">Attach Image</button>
          <button type="button" id="nt-attach-clr" class="btn btn-sm btn-danger" hidden>Remove</button>
          <span id="nt-attach-info" class="muted">Attach or paste image (metadata stripped, stored on-chain)</span>
        </div>
        <img id="nt-attach-img" class="attach-preview" alt="attachment preview" hidden>
        <div class="form-row">
          <button type="button" id="nt-submit" class="btn btn-primary">Publish Topic</button>
          <button type="button" id="nt-cancel" class="btn">Cancel</button>
          <span class="muted">${eff ? `Posting as ${st.account.handle ? '@' + st.account.handle : shortAddr(eff)}` : 'Sign in or register to publish'}</span>
        </div>
      </div>
      <table class="board">
        <thead><tr><th>Board</th><th class="num">Topics</th><th>Latest Topic</th></tr></thead>
        <tbody>${rows.join('')}</tbody>
      </table>`;

    wireFeedComposer(route);
    await hydrateBalances(app);
  }

  function wireFeedComposer(route) {
    const ntPicker = wireImagePicker(
      { file: 'nt-file', btn: 'nt-attach', clr: 'nt-attach-clr', info: 'nt-attach-info', img: 'nt-attach-img' },
      'nt-body'
    );
    const tBtn = $('toggle-compose');
    if (tBtn) {
      tBtn.onclick = () => {
        if (!effectiveAddr()) return openAccountModal('register');
        $('compose-panel').hidden = !$('compose-panel').hidden;
        if (!$('compose-panel').hidden) $('nt-title').focus();
      };
    }
    const cBtn = $('nt-cancel');
    if (cBtn) cBtn.onclick = () => { $('compose-panel').hidden = true; };
    const sBtn = $('nt-submit');
    if (sBtn) {
      sBtn.onclick = async () => {
        const rawTitle = $('nt-title').value.trim();
        const rawBody = $('nt-body').value.trim();
        if (!rawTitle || !rawBody) return flashBanner('tx-banner', 'Title and body are required.', 'err');
        if (route.active.meta.privacy_mode === 1 && !st.e2eKey) return flashBanner('tx-banner', 'Unlock the forum passphrase first.', 'err');
        try {
          sBtn.disabled = true;
          let media = '';
          const att = ntPicker.get();
          if (att) media = await uploadNativeMedia(att, route.active.circle, route.active.meta.privacy_mode);
          const title = route.active.meta.privacy_mode === 1 ? await e2eEncrypt(rawTitle) : rawTitle;
          const body = route.active.meta.privacy_mode === 1 ? await e2eEncrypt(rawBody) : rawBody;
          await executeCircleCall('create_thread', [Number($('nt-cat').value), title, body, media]);
        } catch (err) {
          flashBanner('tx-banner', err.message || String(err), 'err');
          sBtn.disabled = false;
        }
      };
    }
  }

  async function renderFeed(route, cat = -1) {
    const app = $('app');
    const data = await view(route.active.circle, 'get_threads', [cat, route.page, 20]);
    const cats = route.active.meta.categories || [];
    const heading = cat < 0 ? 'Recent Topics' : (cats[cat] || `Board #${cat}`);
    const totalPages = Math.max(1, Math.ceil((data.total || 0) / 20));
    const base = cat < 0 ? `${route.prefix}/recent` : `${route.prefix}/c/${cat}`;
    const eff = effectiveAddr();
    const canPost = !route.active.meta.archived;
    const rowsHtml = await renderThreadRows(data.threads, cats, route.prefix);
    const catOpts = cats.map((c, i) => `<option value="${i}"${cat === i ? ' selected' : ''}>${esc(c)}</option>`).join('');

    app.innerHTML = `
      <div class="crumbs"><a href="${esc(routeHref(`${route.prefix}/`))}">Board Index</a> <span>&rsaquo;</span> <span>${esc(heading)}</span></div>
      <div class="cat-bar">
        <span>${esc(heading)} (${data.total})</span>
        <div class="cat-bar-right">
          ${eff ? `<a class="btn btn-sm" href="${esc(routeHref(`/u/${eff}`))}">My Profile</a>` : ''}
          ${canPost ? `<button type="button" id="toggle-compose" class="btn btn-accent btn-sm">+ New Topic</button>` : ''}
        </div>
      </div>
      <div id="compose-panel" class="box form-grid" hidden>
        <div class="form-row">
          <select id="nt-cat" class="input input-inline">${catOpts}</select>
          <input id="nt-title" class="input flex-1" type="text" maxlength="140" placeholder="Topic title">
        </div>
        <textarea id="nt-body" class="input" rows="5" maxlength="4096" placeholder="Write your post (plain text or markdown, paste an image directly)..."></textarea>
        <div class="attach-bar">
          <input id="nt-file" type="file" accept="image/*" hidden>
          <button type="button" id="nt-attach" class="btn btn-sm">Attach Image</button>
          <button type="button" id="nt-attach-clr" class="btn btn-sm btn-danger" hidden>Remove</button>
          <span id="nt-attach-info" class="muted">Attach or paste image (metadata stripped, stored on-chain)</span>
        </div>
        <img id="nt-attach-img" class="attach-preview" alt="attachment preview" hidden>
        <div class="form-row">
          <button type="button" id="nt-submit" class="btn btn-primary">Publish Topic</button>
          <button type="button" id="nt-cancel" class="btn">Cancel</button>
          <span class="muted">${eff ? `Posting as ${st.account.handle ? '@' + st.account.handle : shortAddr(eff)}` : 'Sign in or register to publish'}</span>
        </div>
      </div>
      <table class="board">
        <thead><tr><th class="num">ID</th><th>Topic</th><th class="num">Replies</th><th class="num">Score</th><th class="num">Epoch</th></tr></thead>
        <tbody>${rowsHtml}</tbody>
      </table>
      <div class="pager">
        <span>Page ${route.page} of ${totalPages}</span>
        <div>
          ${route.page > 1 ? `<a class="btn" href="${esc(routeHref(base, { page: route.page - 1 }))}">Prev</a>` : ''}
          ${route.page < totalPages ? `<a class="btn" href="${esc(routeHref(base, { page: route.page + 1 }))}">Next</a>` : ''}
        </div>
      </div>`;

    wireFeedComposer(route);
    await hydrateBalances(app);
  }

  async function renderThread(route, tid) {
    const app = $('app');
    const th = await view(route.active.circle, 'get_thread', [tid]);
    if (!th) { app.innerHTML = '<div class="box">Thread not found on this shard.</div>'; return; }
    const offset = (route.page - 1) * 50;
    const rp = await view(route.active.circle, 'get_replies', [tid, offset, 50]);
    const cats = route.active.meta.categories || [];
    const eff = effectiveAddr();
    const isMod = st.userRole >= 1;
    const writable = !route.active.meta.archived;
    const decThTitle = th.hidden ? '[hidden]' : await e2eDecrypt(th.title);
    const decThBody = th.hidden ? '[hidden by moderator]' : await e2eDecrypt(th.body);

    const buildPost = (opts) => {
      const isOwn = Boolean(eff && eff === opts.author);
      const canEdit = writable && eff && (isOwn || isMod) && (!th.locked || isMod);
      const pKey = `${opts.tt}:${opts.tid}:${opts.seq}`;
      return `
      <table class="post-table${opts.nested ? ' nested-reply' : ''}" data-post-key="${pKey}">
        <tr class="post-head"><td colspan="2"><div class="post-head-flex"><span>${esc(opts.headLeft)}</span><span>${esc(opts.headRight)}</span></div></td></tr>
        <tr>
          <td class="post-author">
            <a class="uname" href="${esc(routeHref(`/u/${opts.author}`))}">${esc(opts.name || shortAddr(opts.author))}</a>
            <div class="rank">${esc(ROLE[opts.role] || 'Member')}</div>
            <div class="stat"><span class="badge bal hidden" data-bal="${esc(opts.author)}" data-bal-prefix="Weight: "></span></div>
            <div class="stat">Score: ${opts.score}</div>
            <div class="stat">Tips: ${esc(fmtUnit(opts.tips))}</div>
            <div class="addr">${esc(opts.author)}</div>
          </td>
          <td class="post-body-cell">
            <div class="post-text">${esc(opts.body)}</div>
            ${!opts.hidden && opts.media ? `<div data-media="${esc(opts.media)}" class="muted">Loading on-chain media...</div>` : ''}
            <div class="post-actions">
              <span class="vote-pill${opts.score > 0 ? ' pos' : opts.score < 0 ? ' neg' : ''}" title="Net upvotes">${opts.score >= 0 ? '▲' : '▼'} ${opts.score}</span>
              ${writable && !isOwn ? `<button type="button" class="btn btn-sm" data-act="vote" data-tt="${opts.tt}" data-tid="${opts.tid}" data-seq="${opts.seq}" data-delta="1">Upvote</button>` : ''}
              ${writable && !isOwn ? `<button type="button" class="btn btn-sm" data-act="vote" data-tt="${opts.tt}" data-tid="${opts.tid}" data-seq="${opts.seq}" data-delta="-1">Downvote</button>` : ''}
              ${opts.tips > 0 ? `<span class="badge tip" title="Total tips received">Tipped ${esc(fmtUnit(opts.tips, true))}</span>` : ''}
              ${writable && !isOwn ? `<button type="button" class="btn btn-sm" data-act="tip-toggle" data-tt="${opts.tt}" data-tid="${opts.tid}" data-seq="${opts.seq}">Tip OCT</button>` : ''}
              ${writable && opts.tt === 1 && !th.locked ? `<button type="button" class="btn btn-sm" data-act="reply-to" data-seq="${opts.seq}">Reply</button>` : ''}
              ${writable && canEdit ? `<button type="button" class="btn btn-sm" data-act="edit-toggle" data-tt="${opts.tt}" data-tid="${opts.tid}" data-seq="${opts.seq}">Edit</button>` : ''}
              ${writable ? `<button type="button" class="btn btn-sm" data-act="flag" data-tt="${opts.tt}" data-tid="${opts.tid}" data-seq="${opts.seq}">Flag</button>` : ''}
              ${writable && isMod && opts.tt === 0 ? `<button type="button" class="btn btn-sm" data-act="mod" data-mact="${th.pinned ? 'unpin' : 'pin'}" data-a1="${th.tid}" data-a2="0">${th.pinned ? 'Unpin' : 'Pin'}</button>` : ''}
              ${writable && isMod && opts.tt === 0 ? `<button type="button" class="btn btn-sm" data-act="mod" data-mact="${th.locked ? 'unlock' : 'lock'}" data-a1="${th.tid}" data-a2="0">${th.locked ? 'Unlock' : 'Lock'}</button>` : ''}
              ${writable && isMod ? `<button type="button" class="btn btn-sm btn-danger" data-act="mod" data-mact="${opts.hidden ? 'unhide' : 'hide'}" data-a1="${opts.tid}" data-a2="${opts.seq}">${opts.hidden ? 'Unhide' : 'Hide'}</button>` : ''}
            </div>
            ${writable && !isOwn ? `
            <div class="inline-edit" data-tip-box="${pKey}" hidden>
              <div class="form-row">
                <button type="button" class="btn btn-sm" data-tip-send="0.05" data-tip-key="${pKey}" data-tt="${opts.tt}" data-tid="${opts.tid}" data-seq="${opts.seq}">0.05 OCT</button>
                <button type="button" class="btn btn-sm" data-tip-send="0.1" data-tip-key="${pKey}" data-tt="${opts.tt}" data-tid="${opts.tid}" data-seq="${opts.seq}">0.1 OCT</button>
                <button type="button" class="btn btn-sm" data-tip-send="0.5" data-tip-key="${pKey}" data-tt="${opts.tt}" data-tid="${opts.tid}" data-seq="${opts.seq}">0.5 OCT</button>
                <input type="text" class="input input-inline" placeholder="Custom OCT" data-tip-custom="${pKey}">
                <button type="button" class="btn btn-primary btn-sm" data-tip-custom-go="${pKey}" data-tip-key="${pKey}" data-tt="${opts.tt}" data-tid="${opts.tid}" data-seq="${opts.seq}">Send Tip</button>
              </div>
              <div class="tip-msg muted" data-tip-msg="${pKey}"></div>
            </div>` : ''}
            ${writable && canEdit ? `
            <div class="inline-edit form-grid" data-edit-box="${pKey}" hidden>
              ${opts.tt === 0 ? `<input type="text" class="input" data-edit-title value="${esc(opts.rawTitle || '')}">` : ''}
              <textarea class="input" rows="4" data-edit-body>${esc(opts.rawBody || '')}</textarea>
              <input type="text" class="input" data-edit-media value="${esc(opts.media || '')}" placeholder="optional /kv/... or /media/... path">
              <div class="form-row">
                <button type="button" class="btn btn-primary btn-sm" data-edit-save="${pKey}" data-tt="${opts.tt}" data-tid="${opts.tid}" data-seq="${opts.seq}">Save Edit</button>
              </div>
            </div>` : ''}
          </td>
        </tr>
      </table>`;
    };

    const catLabel = cats[th.cat] || 'General';
    let html = `<div class="crumbs"><a href="${esc(routeHref(`${route.prefix}/`))}">Board Index</a> <span>&rsaquo;</span> <a href="${esc(routeHref(`${route.prefix}/c/${th.cat}`))}">${esc(catLabel)}</a> <span>&rsaquo;</span> <span>#${th.tid} ${esc(decThTitle)}</span></div>`;
    html += `<div class="cat-bar"><span>#${th.tid} ${esc(decThTitle)}</span><span>${esc(catLabel)}</span></div>`;
    html += buildPost({
      tt: 0, tid: th.tid, seq: 0, nested: false,
      headLeft: `OP #${th.tid} | epoch ${th.created}${th.edited ? ` (edited ${th.edited})` : ''}`,
      headRight: `${th.pinned ? '[PIN] ' : ''}${th.locked ? '[LOCKED]' : ''}`,
      author: th.author, name: th.author_name, role: th.author_role,
      score: th.score, tips: th.tips, body: decThBody, rawTitle: decThTitle, rawBody: decThBody,
      hidden: th.hidden, media: th.media
    });

    for (const r of rp.replies) {
      const decBody = r.hidden ? '[hidden by moderator]' : await e2eDecrypt(r.body);
      html += buildPost({
        tt: 1, tid: th.tid, seq: r.seq, nested: r.parent > 0,
        headLeft: `Reply #${r.seq}${r.parent ? ` -> #${r.parent}` : ''} | epoch ${r.created}${r.edited ? ` (edited ${r.edited})` : ''}`,
        headRight: `Score ${r.score}`,
        author: r.author, name: r.author_name, role: r.author_role,
        score: r.score, tips: r.tips, body: decBody, rawBody: decBody,
        hidden: r.hidden, media: r.media
      });
    }

    const totalPages = Math.max(1, Math.ceil((rp.total || 0) / 50));
    if (totalPages > 1) {
      const base = `${route.prefix}/t/${tid}`;
      html += `<div class="pager"><span>Replies page ${route.page} of ${totalPages}</span><div>
        ${route.page > 1 ? `<a class="btn" href="${esc(routeHref(base, { page: route.page - 1 }))}">Prev</a>` : ''}
        ${route.page < totalPages ? `<a class="btn" href="${esc(routeHref(base, { page: route.page + 1 }))}">Next</a>` : ''}
      </div></div>`;
    }

    if (writable && !th.locked) {
      html += `
        <div class="box form-grid" id="reply-box">
          <div class="form-row">
            <strong>Post a Reply</strong>
            <span id="reply-parent-tag" class="badge ok" hidden></span>
            <button type="button" id="reply-parent-clear" class="btn btn-sm" hidden>Clear parent</button>
          </div>
          <textarea id="rp-body" class="input" rows="4" maxlength="2048" placeholder="Write a reply (or paste an image directly)..."></textarea>
          <div class="attach-bar">
            <input id="rp-file" type="file" accept="image/*" hidden>
            <button type="button" id="rp-attach" class="btn btn-sm">Attach Image</button>
            <button type="button" id="rp-attach-clr" class="btn btn-sm btn-danger" hidden>Remove</button>
            <span id="rp-attach-info" class="muted">Attach or paste image (metadata stripped, stored on-chain)</span>
          </div>
          <img id="rp-attach-img" class="attach-preview" alt="attachment preview" hidden>
          <div class="form-row">
            <button type="button" id="rp-submit" class="btn btn-primary">${eff ? 'Post Reply' : 'Sign In / Register to Reply'}</button>
            <span class="muted">${eff ? `Replying as ${st.account.handle ? '@' + st.account.handle : shortAddr(eff)}` : 'Persistent on-chain forum account, works across devices with zero downloads.'}</span>
          </div>
        </div>`;
    }
    app.innerHTML = html;

    const setReplyParent = (seq) => {
      st.replyParent = seq;
      const tag = $('reply-parent-tag');
      const clr = $('reply-parent-clear');
      if (!tag) return;
      if (seq > 0) { tag.textContent = `Replying to #${seq}`; tag.hidden = false; clr.hidden = false; }
      else { tag.hidden = true; clr.hidden = true; }
    };
    const clrBtn = $('reply-parent-clear');
    if (clrBtn) clrBtn.onclick = () => setReplyParent(0);

    app.onclick = async (e) => {
      const btn = e.target.closest('button');
      if (!btn) return;
      const act = btn.getAttribute('data-act');
      const tipVal = btn.getAttribute('data-tip-send');
      const tipCustomGo = btn.getAttribute('data-tip-custom-go');
      const editSave = btn.getAttribute('data-edit-save');
      try {
        if (act === 'vote') {
          await executeCircleCall('vote', [
            Number(btn.getAttribute('data-tt')),
            Number(btn.getAttribute('data-tid')),
            Number(btn.getAttribute('data-seq')),
            Number(btn.getAttribute('data-delta'))
          ]);
        } else if (act === 'tip-toggle') {
          const k = `${btn.getAttribute('data-tt')}:${btn.getAttribute('data-tid')}:${btn.getAttribute('data-seq')}`;
          const box = app.querySelector(`[data-tip-box="${k}"]`);
          if (box) box.hidden = !box.hidden;
        } else if (tipVal || tipCustomGo) {
          if (!st.account.signedIn) return openAccountModal('signin');
          const pKey = btn.getAttribute('data-tip-key');
          const msgEl = pKey ? app.querySelector(`[data-tip-msg="${pKey}"]`) : null;
          const boxEl = pKey ? app.querySelector(`[data-tip-box="${pKey}"]`) : null;
          const rawVal = tipVal || app.querySelector(`[data-tip-custom="${tipCustomGo}"]`)?.value;
          const micro = parseOctRaw(rawVal);
          if (!micro || BigInt(micro) <= 0n) {
            if (msgEl) msgEl.textContent = 'Enter a valid OCT tip amount.';
            return flashBanner('tx-banner', 'Enter a valid OCT tip amount.', 'err');
          }
          const bal = await fetchBalance(st.account.address, true);
          if (!bal || bal.raw < BigInt(micro) + 20000n) {
            const errTxt = `Insufficient forum account balance (${fmtUnit(bal?.raw || 0n)}). Open your Account menu to Add OCT.`;
            if (msgEl) msgEl.textContent = errTxt;
            return flashBanner('tx-banner', errTxt, 'err');
          }
          if (boxEl) boxEl.querySelectorAll('button').forEach((b) => { b.disabled = true; });
          if (msgEl) msgEl.textContent = `Sending ${rawVal} OCT tip on-chain (waiting for epoch)...`;
          try {
            await executeCircleCall('tip', [
              Number(btn.getAttribute('data-tt')),
              Number(btn.getAttribute('data-tid')),
              Number(btn.getAttribute('data-seq'))
            ], micro, '20000');
          } catch (err) {
            if (boxEl) boxEl.querySelectorAll('button').forEach((b) => { b.disabled = false; });
            if (msgEl) msgEl.textContent = err.message || String(err);
            throw err;
          }
        } else if (act === 'reply-to') {
          setReplyParent(Number(btn.getAttribute('data-seq')));
          $('rp-body')?.focus();
        } else if (act === 'edit-toggle') {
          const k = `${btn.getAttribute('data-tt')}:${btn.getAttribute('data-tid')}:${btn.getAttribute('data-seq')}`;
          const box = app.querySelector(`[data-edit-box="${k}"]`);
          if (box) box.hidden = !box.hidden;
        } else if (editSave) {
          const box = app.querySelector(`[data-edit-box="${editSave}"]`);
          const rawTitle = box.querySelector('[data-edit-title]')?.value.trim() || '';
          const rawBody = box.querySelector('[data-edit-body]')?.value.trim() || '';
          const media = box.querySelector('[data-edit-media]')?.value.trim() || '';
          if (!rawBody) return flashBanner('tx-banner', 'Body cannot be empty.', 'err');
          if (route.active.meta.privacy_mode === 1 && !st.e2eKey) return flashBanner('tx-banner', 'Unlock passphrase first.', 'err');
          const title = rawTitle && route.active.meta.privacy_mode === 1 ? await e2eEncrypt(rawTitle) : rawTitle;
          const body = route.active.meta.privacy_mode === 1 ? await e2eEncrypt(rawBody) : rawBody;
          await executeCircleCall('edit_post', [
            Number(btn.getAttribute('data-tt')),
            Number(btn.getAttribute('data-tid')),
            Number(btn.getAttribute('data-seq')),
            title, body, media
          ], '0', '15000');
        } else if (act === 'flag') {
          const reason = prompt('Reason for flagging this post:');
          if (!reason || !reason.trim()) return;
          await executeCircleCall('flag', [
            Number(btn.getAttribute('data-tt')),
            Number(btn.getAttribute('data-tid')),
            Number(btn.getAttribute('data-seq')),
            reason.trim()
          ]);
        } else if (act === 'mod') {
          await executeCircleCall('mod_action', [
            btn.getAttribute('data-mact'),
            Number(btn.getAttribute('data-a1')),
            Number(btn.getAttribute('data-a2')),
            ''
          ]);
        }
      } catch (err) {
        flashBanner('tx-banner', err.message || String(err), 'err');
      }
    };

    const rpPicker = wireImagePicker(
      { file: 'rp-file', btn: 'rp-attach', clr: 'rp-attach-clr', info: 'rp-attach-info', img: 'rp-attach-img' },
      'rp-body'
    );
    const rpSubmit = $('rp-submit');
    if (rpSubmit) {
      rpSubmit.onclick = async () => {
        if (!effectiveAddr()) return openAccountModal('register');
        const rawBody = $('rp-body').value.trim();
        if (!rawBody) return flashBanner('tx-banner', 'Reply text is required.', 'err');
        if (route.active.meta.privacy_mode === 1 && !st.e2eKey) return flashBanner('tx-banner', 'Unlock passphrase first.', 'err');
        try {
          rpSubmit.disabled = true;
          let media = '';
          const att = rpPicker.get();
          if (att) media = await uploadNativeMedia(att, route.active.circle, route.active.meta.privacy_mode);
          const body = route.active.meta.privacy_mode === 1 ? await e2eEncrypt(rawBody) : rawBody;
          const parent = st.replyParent || 0;
          st.replyParent = 0;
          await executeCircleCall('create_reply', [th.tid, parent, body, media], '0', '15000');
        } catch (err) {
          flashBanner('tx-banner', err.message || String(err), 'err');
          rpSubmit.disabled = false;
        }
      };
    }

    await Promise.all([hydrateMedia(app, route.active.circle), hydrateBalances(app)]);
  }

  async function renderUser(addr) {
    const app = $('app');
    const [results, holder] = await Promise.all([
      Promise.all(st.shards.map((s) => view(s.circle, 'get_user', [addr]).catch(() => null))),
      resolveHolderInfo(addr)
    ]);
    let name = '';
    let bio = '';
    let role = 0;
    let banned = false;
    let rep = 0;
    let posts = 0;
    let tipsIn = 0n;
    let tipsOut = 0n;
    for (const u of results) {
      if (!u || !u.exists) continue;
      if (u.name) name = u.name;
      if (u.bio) bio = u.bio;
      role = Math.max(role, u.role || 0);
      banned = banned || Boolean(u.banned);
      rep += Number(u.rep || 0);
      posts += Number(u.posts || 0);
      tipsIn += BigInt(u.tips_in || 0);
      tipsOut += BigInt(u.tips_out || 0);
    }
    const isSelf = effectiveAddr() === addr && !st.active.meta.archived;
    app.innerHTML = `
      <div class="cat-bar"><span>Profile${holder.handle ? ` (@${esc(holder.handle)})` : ''}</span><span>${esc(ROLE[role] || 'Member')}${banned ? ' [BANNED]' : ''}</span></div>
      <table class="board">
        <tr><th class="th-label">Display Name</th><td>${esc(name || '(unset)')}</td></tr>
        <tr><th>Forum Account Address</th><td class="mono">${esc(addr)}</td></tr>
        <tr><th>Total Holder Weight</th><td><strong>${esc(fmtUnit(holder.totalRaw))}</strong>${holder.verified ? ` <span class="badge verified">${holder.funders.length} Linked Funder${holder.funders.length > 1 ? 's' : ''} ✓</span>` : ''}</td></tr>
        <tr><th>Forum Wallet Balance</th><td>${esc(fmtUnit(holder.posterRaw))}</td></tr>
        ${holder.funders.length ? `<tr><th>Linked Funder Wallets</th><td><div class="funder-list">${holder.funders.map((f) => `<div>${esc(f.addr)} (${esc(fmtUnit(f.raw, true))})</div>`).join('')}</div></td></tr>` : ''}
        <tr><th>Bio</th><td>${esc(bio || '(none)')}</td></tr>
        <tr><th>Lifetime Posts</th><td>${posts}</td></tr>
        <tr><th>Lifetime Reputation</th><td>${rep}</td></tr>
        <tr><th>Tips Received</th><td>${esc(fmtUnit(tipsIn))}</td></tr>
        <tr><th>Tips Sent</th><td>${esc(fmtUnit(tipsOut))}</td></tr>
      </table>
      ${isSelf ? `
      <div class="box form-grid">
        <strong>Edit Profile</strong>
        <input id="pr-name" class="input" type="text" maxlength="48" value="${esc(name)}" placeholder="Display name">
        <input id="pr-bio" class="input" type="text" maxlength="200" value="${esc(bio)}" placeholder="Short bio">
        <div class="form-row"><button type="button" id="pr-save" class="btn btn-primary">Save Profile On-Chain</button></div>
      </div>` : ''}`;
    const sv = $('pr-save');
    if (sv) {
      sv.onclick = async () => {
        try {
          sv.disabled = true;
          await executeCircleCall('set_profile', [$('pr-name').value.trim(), $('pr-bio').value.trim()]);
        } catch (err) {
          flashBanner('tx-banner', err.message || String(err), 'err');
          sv.disabled = false;
        }
      };
    }
  }

  async function renderMod(route) {
    const app = $('app');
    const [fl, ml] = await Promise.all([
      view(route.active.circle, 'get_flags', [0, 30]),
      view(route.active.circle, 'get_mod_log', [0, 30])
    ]);
    const isAdmin = st.userRole >= 2;
    const isMod = st.userRole >= 1;
    const flagRows = fl.flags.length
      ? fl.flags.map((f) => `<tr>
          <td>#${f.fid}</td>
          <td>${esc(FLAG_ST[f.status] || f.status)}</td>
          <td>${f.tt === 0 ? 'Thread' : 'Reply'} #${f.tid}${f.seq ? `:${f.seq}` : ''}</td>
          <td>${esc(f.reason)}</td>
          <td class="mono">${esc(shortAddr(f.reporter))}</td>
          ${isMod ? `<td>${f.status === 0 ? `<button type="button" class="btn btn-sm" data-res-flag="${f.fid}">Resolve</button>` : ''}</td>` : ''}
        </tr>`).join('')
      : `<tr><td colspan="${isMod ? 6 : 5}" class="muted">No flags.</td></tr>`;
    const logRows = ml.logs.length
      ? ml.logs.map((l) => `<tr><td>#${l.mid}</td><td>${esc(l.action)}</td><td class="mono">${esc(l.target)}</td><td>${esc(l.note)}</td><td class="mono">${esc(shortAddr(l.actor))}</td><td class="num">${l.epoch}</td></tr>`).join('')
      : '<tr><td colspan="6" class="muted">No moderation actions recorded.</td></tr>';
    app.innerHTML = `
      ${isAdmin ? `
      <div class="box form-grid">
        <strong>Member Allowlist (Gated Forums)</strong>
        <div class="form-row">
          <input id="mod-mem-addr" class="input flex-1" placeholder="Member Octra address (oct...)">
          <button type="button" id="mod-mem-add" class="btn btn-primary">Allow Member</button>
          <button type="button" id="mod-mem-del" class="btn btn-danger">Revoke</button>
        </div>
      </div>` : ''}
      <div class="cat-bar"><span>Flags (Shard #${route.active.index})</span><span>${fl.total} total</span></div>
      <table class="board"><thead><tr><th>ID</th><th>Status</th><th>Target</th><th>Reason</th><th>Reporter</th>${isMod ? '<th>Action</th>' : ''}</tr></thead><tbody>${flagRows}</tbody></table>
      <div class="cat-bar"><span>Moderation Log</span><span>${ml.total} total</span></div>
      <table class="board"><thead><tr><th>ID</th><th>Action</th><th>Target</th><th>Note</th><th>Actor</th><th class="num">Epoch</th></tr></thead><tbody>${logRows}</tbody></table>`;

    app.onclick = async (e) => {
      const b = e.target.closest('[data-res-flag]');
      if (!b) return;
      try {
        await executeCircleCall('mod_action', ['resolve', Number(b.getAttribute('data-res-flag')), 0, 'resolved']);
      } catch (err) { flashBanner('tx-banner', err.message || String(err), 'err'); }
    };
    const addM = $('mod-mem-add');
    const delM = $('mod-mem-del');
    if (addM) addM.onclick = () => executeCircleCall('set_member', [$('mod-mem-addr').value.trim(), 1]).catch((e) => flashBanner('tx-banner', e.message, 'err'));
    if (delM) delM.onclick = () => executeCircleCall('set_member', [$('mod-mem-addr').value.trim(), 0]).catch((e) => flashBanner('tx-banner', e.message, 'err'));
  }

  function renderShards() {
    const rows = st.shards.map((s) => {
      const pct = Math.min(100, Math.round(((s.meta.kv_bytes || 0) / 33554432) * 1000) / 10);
      return `<tr>
        <td class="num">#${s.index}</td>
        <td><a href="${esc(routeHref(s.index === st.shards[st.shards.length - 1].index ? '/' : `/s/${s.index}/`))}" class="mono">${esc(s.circle)}</a></td>
        <td>${s.meta.archived ? '<span class="badge arch">ARCHIVED</span>' : '<span class="badge ok">ACTIVE</span>'}</td>
        <td class="num">${s.meta.thread_count}</td>
        <td class="num">${s.meta.post_count}</td>
        <td class="num">${s.meta.kv_entries} (${pct}%)</td>
      </tr>`;
    }).join('');
    $('app').innerHTML = `
      <div class="cat-bar"><span>On-Chain Shard Chain</span><span>${st.shards.length} shards</span></div>
      <table class="board"><thead><tr><th class="num">Shard</th><th>Circle ID</th><th>Status</th><th class="num">Threads</th><th class="num">Replies</th><th class="num">Storage</th></tr></thead><tbody>${rows}</tbody></table>`;
  }

  async function renderSearch(route, q) {
    const query = (q || '').trim().toLowerCase();
    const data = await view(route.active.circle, 'get_threads', [-1, 1, 25]);
    const hits = [];
    for (const t of data.threads) {
      const title = await e2eDecrypt(t.title);
      const body = await e2eDecrypt(t.body);
      if (!query || `${title} ${body} ${t.author_name}`.toLowerCase().includes(query)) hits.push(t);
    }
    const cats = route.active.meta.categories || [];
    $('app').innerHTML = `
      <div class="cat-bar"><span>Search: ${esc(q)}</span><span>${hits.length} matches</span></div>
      <table class="board"><thead><tr><th class="num">ID</th><th>Topic</th><th class="num">Replies</th><th class="num">Score</th><th class="num">Epoch</th></tr></thead>
      <tbody>${await renderThreadRows(hits, cats, route.prefix)}</tbody></table>`;
    await hydrateBalances($('app'));
  }

  function renderDocs() {
    const m = st.active.meta;
    const src = st.cfg.source_url || 'https://github.com/octralex/octra-forum';
    $('app').innerHTML = `
      <div class="cat-bar"><span>Documentation</span><span>Architecture &amp; Usage</span></div>
      <div class="box docs-box">
        <h3>What Is This Forum?</h3>
        <p><strong>${esc(m.title || 'Octra Forum')}</strong> runs natively on the Octra network with no backend server, no database, and no custodial accounts. Every topic, reply, vote, tip, moderation action, encrypted account vault, and uploaded image lives on-chain inside a linked chain of Octra Circles.</p>

        <h3>Technologies Used</h3>
        <table class="board">
          <thead><tr><th>Layer</th><th>Technology</th><th>Role</th></tr></thead>
          <tbody>
            <tr><td><strong>On-Chain Program</strong></td><td>Octra <code>wasm_v1</code> Circle (<code>#![no_std]</code> Rust → <code>wasm32-unknown-unknown</code>, Binaryen <code>wasm-opt -Oz</code>, 0 crates)</td><td>Enforces forum rules, packed binary KV state, encrypted account vaults, native OCT tipping, media storage, and on-chain shard spawning (~34 KB binary).</td></tr>
            <tr><td><strong>Sharding &amp; Scale</strong></td><td>Native Octra <code>circle_spawn</code> (<code>spawn_next</code>)</td><td>Automatically links successor shards (<code>prev_circle</code> / <code>next_circle</code>) as storage grows toward the 32 MB per-shard limit.</td></tr>
            <tr><td><strong>Accounts &amp; Signing</strong></td><td>Browser WebCrypto API (<code>Ed25519</code>, <code>PBKDF2-SHA256</code> 210k iterations, <code>AES-256-GCM</code>)</td><td>Generates a persistent forum account encrypted locally with your password and stored in-circle; signs transactions directly in your browser without extensions or downloads.</td></tr>
            <tr><td><strong>Holder Weight &amp; Tips</strong></td><td>Octra L1 JSON-RPC (<code>octra_balance</code>, <code>octra_account</code>, <code>octra_transaction</code>) + <code>call_value</code> / <code>oct_transfer</code></td><td>Automatically links every wallet that funds your account (&ge; 0.1 OCT) to compute combined OCT holder weight; routes tips atomically on-chain.</td></tr>
            <tr><td><strong>Native Media</strong></td><td>In-Circle KV (<code>put_media</code> / <code>get_media</code>) + HTML5 <code>&lt;canvas&gt;</code> WebP/JPEG encoder + Blob URLs</td><td>Compresses attached or pasted images to &le; 44 KB and strips all EXIF/GPS/XMP metadata client-side before storing on-chain.</td></tr>
            <tr><td><strong>Privacy Modes</strong></td><td>Public (<code>0</code>), Passphrase-Encrypted E2E (<code>1</code>, WebCrypto <code>AES-256-GCM</code>), Passphrase-Sealed Circle (<code>2</code>, Octra native <code>sealed_read</code> <code>OCRS1</code>)</td><td>Supports open forums, multi-user encrypted private groups with member allowlists, and native passphrase-sealed Octra Circles.</td></tr>
            <tr><td><strong>Web Interface</strong></td><td>Zero-dependency static HTML/CSS/JS SPA + strict CSP (<code>script-src 'self'</code>, <code>style-src 'self'</code>)</td><td>Stateless static frontend communicating directly with Octra JSON-RPC endpoints.</td></tr>
            <tr><td><strong>CLI &amp; Agents</strong></td><td>Zero-dependency Node 20+ ESM CLI (<code>cli/forum.mjs</code>), <a href="/llms.txt">/llms.txt</a>, <a href="/agent.json">/agent.json</a></td><td>Direct JSON-RPC discovery and scripting for terminal users and autonomous agents.</td></tr>
          </tbody>
        </table>

        <h3>How Accounts, Holder Weight &amp; Tips Work</h3>
        <ul>
          <li><strong>Register once (1 OCT):</strong> Click <em>Sign In / Register</em>, choose a username and password, and send <strong>1 OCT</strong> from your regular Octra wallet to the generated account address. Your 1 OCT stays 100% yours for posting fees, tipping, or withdrawal back anytime.</li>
          <li><strong>Add OCT &amp; link multiple wallets:</strong> Open your Account panel and send OCT from any of your wallets to your forum address. Any wallet sending &ge; 0.1 OCT is automatically linked and included in your verified holder weight.</li>
          <li><strong>Sign in anywhere:</strong> Because your password-encrypted key vault lives on-chain inside the Circle, you can sign in from any browser or device with just username and password.</li>
          <li><strong>Privacy on image uploads:</strong> Every image attached or pasted in a post is re-encoded locally in your browser via HTML5 Canvas before upload, stripping EXIF, GPS, camera, and timestamp metadata.</li>
        </ul>

        <h3>Run Your Own Forum</h3>
        <p>This forum software is open source under the MIT License (<a href="${esc(src)}" target="_blank" rel="noopener noreferrer">${esc(src)}</a>). Fork the repository to customize the title, branding, and RPC config for your own community, or <a href="${esc(routeHref('/launch'))}">deploy a new Public, Encrypted, or Sealed Circle</a> directly on-chain.</p>
      </div>`;
  }

  function renderLaunch() {
    const app = $('app');
    const eff = effectiveAddr();
    app.innerHTML = `
      <div class="cat-bar"><span>Launch Your Own Octra Forum</span><span>wasm_v1 Circle</span></div>
      <div class="box form-grid">
        <div>
          <label class="field-label" for="ln-mode">Privacy Mode</label>
          <select id="ln-mode" class="input">
            <option value="public">Public Forum (open read, mirrorable at /?c=&lt;id&gt;, public_resources)</option>
            <option value="encrypted">Passphrase-Encrypted Private Group (E2E AES-256-GCM posts, multi-user + optional allowlist)</option>
            <option value="sealed">Passphrase-Sealed Octra Circle (native sealed_read OCRS1 encrypted assets, owner-gated state)</option>
          </select>
        </div>
        <div>
          <label class="field-label" for="ln-title">Forum Title</label>
          <input id="ln-title" class="input" type="text" maxlength="80" value="Community Forum">
        </div>
        <div>
          <label class="field-label" for="ln-desc">Description</label>
          <input id="ln-desc" class="input" type="text" maxlength="280" value="Decentralized on-chain discussion">
        </div>
        <div>
          <label class="field-label" for="ln-cats">Categories (comma separated)</label>
          <input id="ln-cats" class="input" type="text" maxlength="512" value="General, Development, Meta">
        </div>
        <div id="ln-pass-wrap" class="form-grid" hidden>
          <div>
            <label class="field-label" for="ln-pass">Shared Passphrase (stays strictly on your device)</label>
            <input id="ln-pass" class="input" type="password" placeholder="enter strong passphrase" autocomplete="off">
          </div>
          <label id="ln-gate-wrap"><input id="ln-gated" type="checkbox" checked> Require member allowlist for posting</label>
          <div id="ln-seal-opts" class="form-row" hidden>
            <label for="ln-keyid">Key ID:</label>
            <input id="ln-keyid" class="input input-inline" type="text" value="k1">
            <label for="ln-pad">Padding:</label>
            <select id="ln-pad" class="input input-inline">
              <option value="4k" selected>4k</option>
              <option value="16k">16k</option>
              <option value="32k">32k</option>
              <option value="none">none</option>
            </select>
          </div>
        </div>
        <label><input id="ln-ui" type="checkbox" checked> Upload built-in on-chain Circle UI (/index.html)</label>
        <div class="form-row">
          <button type="button" id="ln-go" class="btn btn-primary">${eff ? 'Deploy Forum On-Chain' : 'Sign In to Deploy'}</button>
          <span class="muted">Deploys audited 33 KB wasm_v1 program (~0.75 OCT deploy + init + UI).</span>
        </div>
        <div id="ln-out" class="code-box" hidden></div>
        <details>
          <summary class="muted">Or deploy from terminal via zero-dependency CLI (cli/forum.mjs)</summary>
          <div id="ln-cli" class="code-box mt-8"></div>
        </details>
      </div>`;

    const syncUi = () => {
      const m = $('ln-mode').value;
      $('ln-pass-wrap').hidden = m === 'public';
      $('ln-gate-wrap').hidden = m !== 'encrypted';
      $('ln-seal-opts').hidden = m !== 'sealed';
      const flag = m === 'sealed' ? 'deploy-sealed --passphrase "<passphrase>"'
        : (m === 'encrypted' ? 'deploy --encrypted --gated --passphrase "<passphrase>"' : 'deploy');
      $('ln-cli').textContent = `node cli/forum.mjs ${flag} --rpc ${st.cfg.rpc_url} --wallet ./wallet.json --title "${$('ln-title').value}" --cats "${$('ln-cats').value}"`;
    };
    $('ln-mode').onchange = syncUi;
    $('ln-title').oninput = syncUi;
    $('ln-cats').oninput = syncUi;
    syncUi();

    $('ln-go').onclick = async () => {
      if (!st.account.signedIn) return openAccountModal('signin');
      const mode = $('ln-mode').value;
      const title = $('ln-title').value.trim();
      const desc = $('ln-desc').value.trim();
      const cats = $('ln-cats').value.trim();
      const pass = $('ln-pass').value;
      const withUi = $('ln-ui').checked;
      const isSealed = mode === 'sealed';
      const isEnc = mode === 'encrypted';
      if (!title) return flashBanner('tx-banner', 'Forum title is required.', 'err');
      if ((isSealed || isEnc) && !pass) return flashBanner('tx-banner', 'Passphrase is required for private/sealed mode.', 'err');

      const btn = $('ln-go');
      const out = $('ln-out');
      btn.disabled = true;
      out.hidden = false;
      try {
        out.textContent = 'Loading bundled forum.wasm...';
        const wasmRes = await fetch('/assets/forum.wasm');
        if (!wasmRes.ok) throw new Error('failed to load /assets/forum.wasm');
        const codeB64 = bytesToB64(new Uint8Array(await wasmRes.arrayBuffer()));
        const deployOu = Math.max(200000, codeB64.length * 16 + 4096);
        let uiBytes = null;
        if (withUi) {
          const uiRes = await fetch('/assets/circle-index.html');
          if (uiRes.ok) uiBytes = new Uint8Array(await uiRes.arrayBuffer());
        }
        const pmode = isSealed ? 2 : (isEnc ? 1 : 0);
        const gated = isSealed ? true : (isEnc && $('ln-gated').checked);
        const salt = isEnc ? randHex(16) : '';
        const keyId = $('ln-keyid').value.trim() || 'k1';
        const pad = $('ln-pad').value || '4k';

        out.textContent = 'Step 1/3: deploying wasm_v1 circle...';
        const body = JSON.stringify({
          runtime: 'wasm_v1',
          privacy_class: isSealed ? 'sealed' : 'public',
          browser_mode: isSealed ? 'native_sealed' : 'gateway_allowed',
          resource_mode: isSealed ? 'sealed_read' : 'public_resources',
          code_b64: codeB64,
          policy_hash: null, members_root: null, export_policy: null,
          limits: { max_stable_bytes: '33554432', max_assets_bytes: '33554432', max_inline_value: '65536', max_wasm_bytes: '33554432' }
        });
        const bal = await fetchBalance(st.account.address, true);
        const nonce = (bal?.nonce || 0) + 1;
        const cid = await deriveCircleId(st.account.address, nonce, body);
        const depTx = await submitSignedTx(st.account, cid, '0', deployOu, 'deploy_circle', null, body, nonce);
        out.textContent = `Step 1/3 confirming ${cid} (${depTx.slice(0, 12)}...)...`;
        await waitTxConfirmed(depTx, 'deploy_circle');

        out.textContent = 'Step 2/3: initializing forum metadata...';
        const initTx = await submitSignedTx(st.account, cid, '0', 10000, 'circle_call', 'init', JSON.stringify([title, desc, cats, '', 1, pmode, gated ? 1 : 0, salt]));
        await waitTxConfirmed(initTx, 'circle_call');

        if (uiBytes) {
          out.textContent = isSealed ? 'Step 3/3: encrypting & uploading sealed UI (OCRS1)...' : 'Step 3/3: uploading on-chain circle UI...';
          if (isSealed) {
            const enc = await encryptSealedBytes(cid, keyId, pass, uiBytes, pad);
            const meta = JSON.stringify({ path: '/index.html', content_type: 'text/html', encoding: 'identity', key_id: keyId, plaintext_hash: enc.plaintext_hash, padding_class: pad, metadata_mode: 'reveal' });
            const uTx = await submitSignedTx(st.account, cid, '0', assetOu(enc.ciphertext_b64.length), 'circle_asset_put_encrypted', enc.ciphertext_b64, meta);
            await waitTxConfirmed(uTx, 'circle_asset_put_encrypted');
          } else {
            const b64 = bytesToB64(uiBytes);
            const meta = JSON.stringify({ path: '/index.html', content_type: 'text/html', encoding: 'identity' });
            const uTx = await submitSignedTx(st.account, cid, '0', assetOu(b64.length), 'circle_asset_put', b64, meta);
            await waitTxConfirmed(uTx, 'circle_asset_put');
          }
        }
        out.innerHTML = `Forum deployed: <strong>${esc(cid)}</strong>\n` +
          (isSealed
            ? `Open in Octra webcli Circles: oct://${esc(cid)}/index.html (with your passphrase)`
            : `Open here: <a href="/?c=${esc(cid)}">${esc(location.origin)}/?c=${esc(cid)}</a>\nCircle URI: oct://${esc(cid)}/index.html`);
      } catch (err) {
        out.textContent = `Error: ${err.message || err}`;
      } finally {
        btn.disabled = false;
      }
    };
  }

  function stopRegPoll() {
    if (st.regPollTimer) { clearInterval(st.regPollTimer); st.regPollTimer = null; }
  }

  function closeAccountModal() {
    stopRegPoll();
    $('wallet-modal').classList.add('hidden');
  }

  function openAccountModal(initialTab = null) {
    stopRegPoll();
    const modal = $('wallet-modal');
    modal.classList.remove('hidden');
    let pending = loadPendingReg();
    let tab = st.account.signedIn ? 'account' : (initialTab || (pending ? 'register' : 'signin'));

    const draw = async () => {
      stopRegPoll();
      const body = $('wm-body');
      if (st.account.signedIn) {
        $('wm-title').textContent = st.account.handle ? `Account @${st.account.handle}` : 'Forum Account';
        const holder = await resolveHolderInfo(st.account.address, true);
        const funderHtml = holder.funders.length
          ? holder.funders.map((f) => `<div>${esc(f.addr)} — <strong>${esc(fmtUnit(f.raw, true))}</strong></div>`).join('')
          : '<div class="muted">None linked yet (send &ge; 0.1 OCT from any Octra wallet below).</div>';
        body.innerHTML = `
          <div class="code-box">Username: <strong>${esc(st.account.handle ? '@' + st.account.handle : '(imported key)')}</strong>
Forum Wallet Balance: <strong>${esc(fmtUnit(holder.posterRaw))}</strong> (for fees and tipping)
Total Holder Weight: <strong>${esc(fmtUnit(holder.totalRaw))}${holder.verified ? ' ✓' : ''}</strong></div>
          <div class="form-grid">
            <strong>Add OCT (Top Up &amp; Auto-Link Funder Wallet)</strong>
            <div class="muted">Send OCT from any of your Octra wallets to your forum address below. Any wallet sending &ge; 0.1 OCT is automatically linked to your holder weight.</div>
            <div class="copy-row">
              <span class="copy-val">${esc(st.account.address)}</span>
              <button type="button" id="ac-copy-addr" class="btn btn-sm">Copy</button>
            </div>
            <div class="form-row">
              <button type="button" id="ac-check-topup" class="btn btn-primary btn-sm">Refresh Balance &amp; Linked Wallets</button>
            </div>
            <div>
              <div class="field-label">Linked Funder Wallets (${holder.funders.length})</div>
              <div class="code-box funder-list">${funderHtml}</div>
            </div>
          </div>
          <div class="form-grid">
            <strong>Withdraw OCT</strong>
            <div class="form-row">
              <input id="wd-to" class="input flex-1" type="text" placeholder="Recipient address (oct...)" value="${esc(holder.mainAddr || '')}">
              <input id="wd-amt" class="input input-inline" type="text" placeholder="OCT (e.g. 0.5)">
              <button type="button" id="wd-go" class="btn">Send</button>
            </div>
          </div>
          ${st.account.handle ? `
          <details>
            <summary class="muted">Change forum password (re-encrypts on-chain vault)</summary>
            <div class="form-grid mt-8">
              <input id="cp-pass1" class="input" type="password" placeholder="New password (min 8 chars)" autocomplete="new-password">
              <input id="cp-pass2" class="input" type="password" placeholder="Confirm new password" autocomplete="new-password">
              <div class="form-row"><button type="button" id="cp-go" class="btn">Update On-Chain Vault</button></div>
            </div>
          </details>` : ''}
          <div class="form-row">
            <button type="button" id="ac-export" class="btn">Export Backup JSON</button>
            <button type="button" id="ac-logout" class="btn btn-danger">Sign Out</button>
          </div>
          <div id="wm-msg"></div>`;

        const setMsg = (txt, cls = 'status-wait') => {
          const el = $('wm-msg');
          el.className = txt ? cls : '';
          el.textContent = txt;
        };
        $('ac-copy-addr').onclick = async () => {
          try { await navigator.clipboard.writeText(st.account.address); } catch (_) {}
          setMsg('Copied account address. Send OCT from any wallet to top up and auto-link its holder weight.', 'status-ok');
        };
        $('ac-check-topup').onclick = async () => {
          $('ac-check-topup').disabled = true;
          setMsg('Checking on-chain balance and incoming funder transfers...', 'status-wait');
          st.balCache.clear();
          st.funderCache.clear();
          st.acctCache.clear();
          await refreshAccountContext();
          await draw();
          render();
        };
        $('wd-go').onclick = async () => {
          const to = $('wd-to').value.trim();
          const raw = parseOctRaw($('wd-amt').value.trim());
          if (!CIRCLE_RE.test(to)) return setMsg('Invalid recipient Octra address.', 'status-err');
          if (!raw || BigInt(raw) <= 0n) return setMsg('Enter a valid OCT amount.', 'status-err');
          try {
            $('wd-go').disabled = true;
            setMsg('Submitting withdrawal...', 'status-wait');
            const h = await submitSignedTx(st.account, to, raw, 1000, 'standard');
            setMsg(`Submitted (${h.slice(0, 12)}...), confirming...`, 'status-wait');
            await waitTxConfirmed(h, 'standard');
            st.balCache.clear();
            await updateHeaderButton();
            setMsg('Withdrawal confirmed on-chain.', 'status-ok');
            draw();
          } catch (err) { setMsg(err.message || String(err), 'status-err'); $('wd-go').disabled = false; }
        };
        const cpGo = $('cp-go');
        if (cpGo) cpGo.onclick = async () => {
          const p1 = $('cp-pass1').value;
          const p2 = $('cp-pass2').value;
          if (p1.length < 8) return setMsg('Password must be at least 8 characters.', 'status-err');
          if (p1 !== p2) return setMsg('Passwords do not match.', 'status-err');
          try {
            cpGo.disabled = true;
            setMsg('Re-encrypting vault and updating on-chain...', 'status-wait');
            const newVault = await encryptVault(b64ToBytes(st.account.privB64), b64ToBytes(st.account.pubB64), p1);
            await executeCircleCall('register_account', [st.account.handle, newVault, st.account.mainAddr || '', st.account.proofTx || '']);
            setMsg('Password updated on-chain.', 'status-ok');
          } catch (err) { setMsg(err.message || String(err), 'status-err'); }
          finally { cpGo.disabled = false; }
        };
        $('ac-export').onclick = () => {
          const blob = new Blob([JSON.stringify({
            handle: st.account.handle,
            address: st.account.address,
            private_key: st.account.privB64,
            public_key: st.account.pubB64
          }, null, 2)], { type: 'application/json' });
          const a = document.createElement('a');
          a.href = URL.createObjectURL(blob);
          a.download = `octra-forum-${st.account.handle || st.account.address.slice(0, 10)}.json`;
          a.click();
        };
        $('ac-logout').onclick = async () => {
          st.account = { signedIn: false, handle: '', address: '', mainAddr: '', proofTx: '', verifiedMain: false, privB64: '', pubB64: '', cryptoKey: null, persist: false };
          saveSession();
          await refreshAccountContext();
          closeAccountModal();
          render();
        };
        return;
      }

      $('wm-title').textContent = 'Sign In or Register';
      body.innerHTML = `
        <div class="tab-bar">
          <button type="button" class="tab-btn${tab === 'signin' ? ' active' : ''}" id="wm-tab-in">Sign In</button>
          <button type="button" class="tab-btn${tab === 'register' ? ' active' : ''}" id="wm-tab-reg">Register New Account</button>
        </div>
        <div id="wm-pane"></div>
        <div id="wm-msg"></div>`;

      $('wm-tab-in').onclick = () => { tab = 'signin'; draw(); };
      $('wm-tab-reg').onclick = () => { tab = 'register'; draw(); };
      const pane = $('wm-pane');
      const setMsg = (txt, cls = 'status-wait') => {
        const el = $('wm-msg');
        el.className = txt ? cls : '';
        el.textContent = txt;
      };

      if (tab === 'signin') {
        pane.innerHTML = `
          <div class="form-grid">
            <div class="muted">Your encrypted forum wallet lives permanently inside the on-chain Circle. Sign in from any browser or device with your username and password.</div>
            <div>
              <label class="field-label" for="si-user">Username or Account Address</label>
              <input id="si-user" class="input" type="text" placeholder="e.g. alex" autocomplete="username">
            </div>
            <div>
              <label class="field-label" for="si-pass">Password</label>
              <input id="si-pass" class="input" type="password" placeholder="your forum password" autocomplete="current-password">
            </div>
            <label><input type="checkbox" id="si-persist" checked> Stay signed in on this browser</label>
            <div class="form-row">
              <button type="button" id="si-go" class="btn btn-primary">Sign In</button>
            </div>
            <details>
              <summary class="muted">Advanced: sign in with raw wallet.json</summary>
              <div class="form-grid mt-8">
                <textarea id="si-raw" class="input" rows="3" placeholder='{"private_key":"...","public_key":"...","address":"oct..."}'></textarea>
                <div class="form-row"><button type="button" id="si-raw-go" class="btn">Import Key</button></div>
              </div>
            </details>
          </div>`;

        const doSignIn = async () => {
          const q = $('si-user').value.trim();
          const pw = $('si-pass').value;
          if (!q || !pw) return setMsg('Enter username and password.', 'status-err');
          try {
            $('si-go').disabled = true;
            setMsg('Fetching encrypted account from Circle...', 'status-wait');
            const acc = await findAccount(q, true);
            if (!acc || !acc.exists || !acc.vault) throw new Error('Account not found on-chain.');
            setMsg('Decrypting account key locally...', 'status-wait');
            const k = await decryptVault(acc.vault, pw);
            if (k.address !== acc.poster) throw new Error('Account key mismatch.');
            st.account = {
              signedIn: true,
              handle: acc.handle || '',
              address: k.address,
              mainAddr: acc.main_addr || '',
              proofTx: acc.proof_tx || '',
              verifiedMain: false,
              privB64: k.privB64,
              pubB64: k.pubB64,
              cryptoKey: k.cryptoKey,
              persist: $('si-persist').checked
            };
            saveSession();
            await refreshAccountContext();
            closeAccountModal();
            flashBanner('tx-banner', `Signed in as @${st.account.handle}.`, 'ok');
            setTimeout(() => flashBanner('tx-banner', ''), 4000);
            render();
          } catch (err) {
            setMsg(err.message === 'The operation failed for an operation-specific reason' ? 'Wrong password.' : (err.message || String(err)), 'status-err');
            $('si-go').disabled = false;
          }
        };
        $('si-go').onclick = doSignIn;
        $('si-pass').onkeydown = (e) => { if (e.key === 'Enter') doSignIn(); };
        $('si-raw-go').onclick = async () => {
          try {
            const j = JSON.parse($('si-raw').value.trim());
            const cryptoKey = await importEd25519Key(j.private_key);
            const pubBytes = b64ToBytes(j.public_key);
            const address = CIRCLE_RE.test(j.address || '') ? j.address : await deriveAddressFromPub(pubBytes);
            st.account = {
              signedIn: true, handle: j.handle || '', address,
              mainAddr: '', proofTx: '', verifiedMain: false,
              privB64: j.private_key, pubB64: j.public_key, cryptoKey,
              persist: $('si-persist').checked
            };
            saveSession();
            await refreshAccountContext();
            closeAccountModal();
            render();
          } catch (err) { setMsg(`Invalid wallet JSON: ${err.message}`, 'status-err'); }
        };
      } else {
        if (!pending) {
          pane.innerHTML = `
            <div class="form-grid">
              <div class="muted">Creates a persistent on-chain forum wallet encrypted with your password. Fund it once from your regular Octra wallet (e.g. <code>webcli</code> → <strong>send</strong>) — zero downloads, works on every device.</div>
              <div>
                <label class="field-label" for="rg-handle">Username (3–32 chars: letters, numbers, _ or -)</label>
                <input id="rg-handle" class="input" type="text" maxlength="32" placeholder="e.g. alex" autocomplete="username">
              </div>
              <div>
                <label class="field-label" for="rg-p1">Forum Password (min 8 chars, encrypts your key locally)</label>
                <input id="rg-p1" class="input" type="password" placeholder="choose a strong password" autocomplete="new-password">
              </div>
              <div>
                <label class="field-label" for="rg-p2">Confirm Password</label>
                <input id="rg-p2" class="input" type="password" placeholder="repeat password" autocomplete="new-password">
              </div>
              <label><input type="checkbox" id="rg-persist" checked> Stay signed in on this browser</label>
              <div class="form-row">
                <button type="button" id="rg-next" class="btn btn-primary">Continue to Fund Account</button>
              </div>
            </div>`;

          $('rg-next').onclick = async () => {
            const handle = $('rg-handle').value.trim();
            const p1 = $('rg-p1').value;
            const p2 = $('rg-p2').value;
            if (!HANDLE_RE.test(handle)) return setMsg('Username must be 3–32 chars (letters, numbers, _ or -).', 'status-err');
            if (p1.length < 8) return setMsg('Password must be at least 8 characters.', 'status-err');
            if (p1 !== p2) return setMsg('Passwords do not match.', 'status-err');
            try {
              $('rg-next').disabled = true;
              setMsg('Checking username availability...', 'status-wait');
              const existing = await findAccount(handle, true);
              if (existing && existing.exists) throw new Error(`Username "${handle}" is already taken.`);
              setMsg('Generating and encrypting your in-circle account key...', 'status-wait');
              const kp = await generateKeypair();
              const vault = await encryptVault(kp.privRaw, kp.pubRaw, p1);
              pending = {
                handle,
                address: kp.address,
                privB64: kp.privB64,
                pubB64: kp.pubB64,
                vault,
                persist: $('rg-persist').checked
              };
              savePendingReg(pending);
              draw();
            } catch (err) {
              setMsg(err.message || String(err), 'status-err');
              $('rg-next').disabled = false;
            }
          };
        } else {
          pane.innerHTML = `
            <div class="form-grid">
              <div class="muted">In your Octra wallet (e.g. <code>webcli</code> → <strong>send</strong> tab), send <strong>1 OCT</strong> to your new forum account below. Your funder wallet's OCT balance automatically counts toward your holder weight, and your 1 OCT stays yours for posting fees, tips, or withdrawal back anytime.</div>
              <div>
                <div class="field-label">1. Recipient Address</div>
                <div class="copy-row">
                  <span class="copy-val">${esc(pending.address)}</span>
                  <button type="button" id="rg-cp-addr" class="btn btn-sm">Copy</button>
                </div>
              </div>
              <div>
                <div class="field-label">2. Amount</div>
                <div class="copy-row">
                  <span class="copy-val">1 OCT</span>
                </div>
              </div>
              <div id="rg-status" class="status-wait">Waiting for 1 OCT transfer to confirm on-chain...</div>
              <div class="form-row">
                <button type="button" id="rg-check" class="btn btn-primary">Check Now</button>
                <button type="button" id="rg-reset" class="btn">Start Over</button>
              </div>
            </div>`;

          $('rg-cp-addr').onclick = async () => { try { await navigator.clipboard.writeText(pending.address); } catch (_) {} $('rg-cp-addr').textContent = 'Copied'; };
          $('rg-reset').onclick = () => { stopRegPoll(); savePendingReg(null); pending = null; draw(); };

          let busy = false;
          const pollFunding = async () => {
            if (busy || !pending) return;
            busy = true;
            try {
              const acctInfo = await rpcCall('octra_account', [pending.address, 10]).catch(() => null);
              const balRaw = BigInt(acctInfo?.balance_raw || 0);
              if (balRaw < 1000000n) {
                const sEl = $('rg-status');
                if (sEl) {
                  sEl.textContent = balRaw > 0n
                    ? `Received ${fmtUnit(balRaw)} — send ${fmtUnit(1000000n - balRaw)} more to reach 1 OCT.`
                    : `Waiting for 1 OCT transfer to ${shortAddr(pending.address)}...`;
                }
                busy = false;
                return;
              }
              stopRegPoll();
              const sEl = $('rg-status');
              if (sEl) sEl.textContent = `Received ${fmtUnit(balRaw)}! Linking original funder wallet and registering @${pending.handle} on-chain...`;

              let mainAddr = '';
              let proofTx = '';
              const txs = [...(acctInfo?.recent_txs || [])].sort((a, b) => (a.epoch || 0) - (b.epoch || 0));
              for (const t of txs) {
                const full = await rpcCall('octra_transaction', [t.hash]).catch(() => null);
                if (full && full.status === 'confirmed' && full.to === pending.address && CIRCLE_RE.test(full.from || '') && full.from !== pending.address && BigInt(full.amount_raw || 0) > 0n) {
                  mainAddr = full.from;
                  proofTx = full.tx_hash || t.hash;
                  if (BigInt(full.amount_raw || 0) >= 1000000n) break;
                }
              }

              const cryptoKey = await importEd25519Key(pending.privB64);
              const signer = { address: pending.address, pubB64: pending.pubB64, cryptoKey };
              const txHash = await submitSignedTx(signer, st.active.circle, '0', 10000, 'circle_call', 'register_account', JSON.stringify([pending.handle, pending.vault, mainAddr, proofTx]));
              if (sEl) sEl.textContent = `Registering @${pending.handle} (${txHash.slice(0, 12)}...), waiting for epoch confirmation...`;
              await waitTxConfirmed(txHash, 'circle_call');

              st.account = {
                signedIn: true,
                handle: pending.handle,
                address: pending.address,
                mainAddr,
                proofTx,
                verifiedMain: Boolean(mainAddr && proofTx),
                privB64: pending.privB64,
                pubB64: pending.pubB64,
                cryptoKey,
                persist: pending.persist
              };
              savePendingReg(null);
              pending = null;
              saveSession();
              st.viewCache.clear();
              st.balCache.clear();
              st.acctCache.clear();
              st.funderCache.clear();
              await walkShards();
              await refreshAccountContext();
              closeAccountModal();
              flashBanner('tx-banner', `Account @${st.account.handle} registered on-chain${mainAddr ? ` (holder weight includes ${shortAddr(mainAddr)})` : ''}!`, 'ok');
              setTimeout(() => flashBanner('tx-banner', ''), 6000);
              render();
            } catch (err) {
              const sEl = $('rg-status');
              if (sEl) { sEl.className = 'status-err'; sEl.textContent = `Registration error: ${err.message || err}`; }
            } finally {
              busy = false;
            }
          };

          $('rg-check').onclick = pollFunding;
          pollFunding();
          st.regPollTimer = setInterval(pollFunding, 3500);
        }
      }
    };
    draw();
  }

  async function render() {
    const route = parseRoute();
    renderChrome(route);
    try {
      const mCat = route.p.match(/^\/c\/(\d+)$/);
      const mThr = route.p.match(/^\/t\/(\d+)$/);
      const mUsr = route.p.match(/^\/u\/(oct[1-9A-HJ-NP-Za-km-z]{44})$/);
      if (route.p === '/shards') renderShards();
      else if (route.p === '/docs') renderDocs();
      else if (route.p === '/launch') renderLaunch();
      else if (route.p === '/recent') await renderFeed(route, -1);
      else if (route.p === '/mod') await renderMod(route);
      else if (route.p === '/search') await renderSearch(route, route.sp.get('q') || '');
      else if (mCat) await renderFeed(route, Number(mCat[1]));
      else if (mThr) await renderThread(route, Number(mThr[1]));
      else if (mUsr) await renderUser(mUsr[1]);
      else await renderBoardIndex(route);
    } catch (err) {
      $('app').innerHTML = `<div class="box">Error loading state: ${esc(err.message || err)}</div>`;
    }
  }

  function navTo(href) {
    history.pushState({}, '', href);
    render();
  }

  document.addEventListener('click', (e) => {
    const a = e.target.closest('a[href]');
    if (!a || a.target === '_blank' || e.metaKey || e.ctrlKey || e.shiftKey) return;
    const href = a.getAttribute('href') || '';
    if (!href.startsWith('/') || href.startsWith('/llms.txt') || href.startsWith('/agent.json')) return;
    e.preventDefault();
    navTo(href);
  });

  window.addEventListener('popstate', () => render());

  $('search-form').onsubmit = (e) => {
    e.preventDefault();
    navTo(routeHref('/search', { q: $('search-input').value.trim() }));
  };
  $('wallet-btn').onclick = () => openAccountModal();
  $('wm-close').onclick = closeAccountModal;
  $('wallet-modal').onclick = (e) => { if (e.target === $('wallet-modal')) closeAccountModal(); };

  (async () => {
    try {
      const res = await fetch('/forum.config.json', { cache: 'no-store' });
      st.cfg = await res.json();
      applyTheme();
      await restoreSession();
      const qCircle = new URLSearchParams(location.search).get('c') || '';
      if (qCircle && CIRCLE_RE.test(qCircle)) {
        st.customCircle = qCircle;
        st.rootCircle = qCircle;
      } else {
        st.rootCircle = st.cfg.root_circle;
      }
      await walkShards();
      st.active = st.shards[st.shards.length - 1];
      await refreshAccountContext();
      await render();
    } catch (err) {
      $('app').innerHTML = `<div class="box">Failed to boot client: ${esc(err.message || err)}</div>`;
    }
  })();
})();
