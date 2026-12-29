(() => {
  'use strict';
  const CIRCLE_RE = /^oct[1-9A-HJ-NP-Za-km-z]{44}$/;
  const HANDLE_RE = /^[a-zA-Z0-9_-]{3,32}$/;
  const RESERVED_NAMES = new Set([
    'octra', 'octralabs',
    'octrateam', 'octraadmin', 'octraofficial', 'octrasupport'
  ]);
  const CYR_MAP = {
    'а':'a','в':'b','е':'e','ё':'e','і':'i','ј':'j','к':'k','м':'m','н':'h','о':'o','р':'p','с':'c','т':'t','у':'y','х':'x','ѕ':'s',
    'А':'a','В':'b','Е':'e','Ё':'e','І':'i','Ј':'j','К':'k','М':'m','Н':'h','О':'o','Р':'p','С':'c','Т':'t','У':'y','Х':'x','Ѕ':'s',
    'α':'a','β':'b','ε':'e','ι':'i','κ':'k','ν':'v','ο':'o','ρ':'p','τ':'t','υ':'u','χ':'x',
    'Α':'a','Β':'b','Ε':'e','Ι':'i','Κ':'k','Ν':'v','Ο':'o','Ρ':'p','Τ':'t','Υ':'u','Χ':'x'
  };
  const CYR_RE = new RegExp(`[${Object.keys(CYR_MAP).join('')}]`, 'g');
  const INVIS_RE = /[\u00ad\u034f\u200b-\u200f\u202a-\u202e\u2060-\u206f\ufeff]/g;
  const foldConfusables = (s) => String(s || '')
    .replace(INVIS_RE, '')
    .replace(CYR_RE, (ch) => CYR_MAP[ch] || ch);
  const normReserved = (s) => foldConfusables(s)
    .toLowerCase()
    .replace(/0/g, 'o').replace(/1/g, 'l').replace(/3/g, 'e').replace(/4/g, 'a').replace(/5/g, 's').replace(/7/g, 't')
    .replace(/[^a-z0-9]+/g, '');
  const isReservedName = (s) => RESERVED_NAMES.has(normReserved(s));
  const ROLE = ['member', 'moderator', 'admin'];
  const FLAG_ST = ['open', 'resolved', 'dismissed'];
  const LOWER_TOKEN_RE = /((?:https?:\/\/|oct:\/\/)[^\s<>"')]+|\boct[1-9A-HJ-NP-Za-km-z]{30,52}\b|\boct[1-9A-HJ-NP-Za-km-z]{5,12}\.\.\.[1-9A-HJ-NP-Za-km-z]{4,8}\b|@[A-Za-z0-9_-]{3,32}\b|\b(?:0x)?[0-9a-fA-F]{16,}\b|[A-Za-z\u0400-\u04FF0-9]+)/g;
  const ACRONYM_RE = /^(?:[A-Z\u0410-\u042F\u0401]{2,}|(?=[A-Z\u0410-\u042F\u04010-9]*[A-Z\u0410-\u042F\u0401])(?=[A-Z\u0410-\u042F\u04010-9]*[0-9])[A-Z\u0410-\u042F\u04010-9]{2,})$/;
  const FORCE_LOWER = new Set(['OCTRA', 'PIN', 'PINNED', 'LOCKED', 'HIDDEN', 'BANNED', 'UNENCRYPTED', 'ACTIVE', 'ARCHIVED', 'IMG', 'OP']);
  const SKIP_CASE_SEL = 'code, pre, textarea, script, style, svg, .code-box, .mono, .addr, .copy-val, .funder-list, .uname, .author-link, .mention, .mention-menu';
  const SKIP_CASE_ATTR_SEL = 'code, pre, script, style, svg, .code-box, .mono, .addr, .copy-val, .funder-list';

  function lowerText(s) {
    return String(s ?? '').replace(LOWER_TOKEN_RE, (tok) => {
      if (tok.startsWith('http://') || tok.startsWith('https://') || tok.startsWith('oct://') || tok.startsWith('@')) return tok;
      if (/^oct[1-9A-HJ-NP-Za-km-z]{30,52}$/.test(tok) || /^oct[1-9A-HJ-NP-Za-km-z]{5,12}\.\.\.[1-9A-HJ-NP-Za-km-z]{4,8}$/.test(tok)) return tok;
      if (/^(?:0x)?[0-9a-fA-F]{16,}$/.test(tok)) return tok;
      if (FORCE_LOWER.has(tok)) return tok.toLowerCase();
      if (ACRONYM_RE.test(tok)) return tok;
      return tok.toLowerCase();
    });
  }

  function normalizeCase(root) {
    if (!root) return;
    const walker = document.createTreeWalker(root, NodeFilter.SHOW_TEXT);
    let node;
    while ((node = walker.nextNode())) {
      const parent = node.parentElement;
      if (!parent || parent.closest(SKIP_CASE_SEL)) continue;
      const cur = node.nodeValue;
      if (!cur || !/[A-Z\u0410-\u042F\u0401]/.test(cur)) continue;
      const next = lowerText(cur);
      if (next !== cur) node.nodeValue = next;
    }
    const attrs = ['placeholder', 'title', 'aria-label'];
    const els = root.querySelectorAll('[placeholder],[title],[aria-label]');
    for (const el of els) {
      if (el.closest(SKIP_CASE_ATTR_SEL)) continue;
      for (const a of attrs) {
        const v = el.getAttribute(a);
        if (v && /[A-Z\u0410-\u042F\u0401]/.test(v)) {
          const nv = lowerText(v);
          if (nv !== v) el.setAttribute(a, nv);
        }
      }
    }
  }
  const B58 = '123456789ABCDEFGHJKLMNPQRSTUVWXYZabcdefghijkmnopqrstuvwxyz';
  const PKCS8_PREFIX = Uint8Array.from([0x30,0x2e,0x02,0x01,0x00,0x30,0x05,0x06,0x03,0x2b,0x65,0x70,0x04,0x22,0x04,0x20]);
  const SPKI_PREFIX = Uint8Array.from([0x30,0x2a,0x30,0x05,0x06,0x03,0x2b,0x65,0x70,0x03,0x21,0x00]);
  const PAD_BYTES = { '4k': 4096, '16k': 16384, '32k': 32768, '128k': 131072 };
  const LEGACY_SESSION_KEY = 'octra_forum_acct_v2';
  const $ = (id) => document.getElementById(id);

  const initCustomCircle = (() => {
    try {
      const c = new URLSearchParams(location.search).get('c') || '';
      return CIRCLE_RE.test(c) ? c : '';
    } catch (_) {
      return '';
    }
  })();

  const st = {
    cfg: null,
    ver: null,
    bootReady: false,
    pendingNav: null,
    pendingModal: null,
    rootCircle: '',
    customCircle: initCustomCircle,
    shards: [],
    active: null,
    chainTruncated: false,
    assetCache: new Map(),
    viewCache: new Map(),
    mediaCache: new Map(),
    circleFp: new Map(),
    circleFreshUntil: new Map(),
    circleMetaFetchedAt: new Map(),
    balCache: new Map(),
    holderCache: new Map(),
    bioCache: new Map(),
    handleCache: new Map(),
    acctCache: new Map(),
    txProofCache: new Map(),
    txDetailCache: new Map(),
    priceOracle: null,
    priceOracleAttemptTs: 0,
    userDir: null,
    feedCache: null,
    usingSnapshot: false,
    e2eKey: null,
    e2eCircle: '',
    e2eWarn: '',
    userRole: 0,
    replyParent: 0,
    regPollTimer: null,
    localNonce: new Map(),
    submitChain: Promise.resolve(),
    stageItems: [],
    stageNextId: 1,
    stagePumping: false,
    stageClearTimer: null,
    stageRefreshTimer: null,
    stageRefreshing: false,
    stageNeedRefresh: false,
    stageRefreshEpoch: 0,
    stageNeedAcctRefresh: false,
    stageSkipScroll: false,
    stageRefreshPendingUi: false,
    stageCircles: new Set(),
    directTxBusy: 0,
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
  const num = (v, def = 0) => {
    const n = Number(v);
    return Number.isFinite(n) ? Math.trunc(n) : def;
  };
  const bigStr = (v) => {
    const s = String(v ?? '0').trim();
    return /^\d+$/.test(s) ? s : '0';
  };
  const str = (v) => (typeof v === 'string' ? v : '');
  const utf8Len = (s) => new TextEncoder().encode(String(s || '')).length;
  const unitLabel = () => st.cfg?.unit || 'OCT';
  const shortAddr = (a) => a && a.length > 16 ? `${a.slice(0, 9)}...${a.slice(-5)}` : (a || '');
  const wait = (ms) => new Promise((r) => setTimeout(r, ms));

  function sessionKey() { return `octra_forum_acct_v3:${st.rootCircle}`; }
  function pendingKey() { return `octra_forum_pending_reg_v3:${st.rootCircle}`; }

  function normMeta(m) {
    if (!m || typeof m !== 'object') return {};
    return {
      version: str(m.version),
      initialized: Boolean(m.initialized),
      archived: Boolean(m.archived),
      shard_index: Math.max(1, num(m.shard_index, 1)),
      owner: str(m.owner),
      title: str(m.title),
      description: str(m.description),
      categories: Array.isArray(m.categories) ? m.categories.map((c) => str(c)).filter(Boolean) : ['General'],
      prev_circle: str(m.prev_circle),
      next_circle: str(m.next_circle),
      thread_count: Math.max(0, num(m.thread_count)),
      post_count: Math.max(0, num(m.post_count)),
      flag_count: Math.max(0, num(m.flag_count)),
      mod_count: Math.max(0, num(m.mod_count)),
      user_count: Math.max(0, num(m.user_count)),
      indexed_users: Math.max(0, num(m.indexed_users)),
      kv_entries: Math.max(0, num(m.kv_entries)),
      kv_bytes: Math.max(0, num(m.kv_bytes)),
      privacy_mode: Math.max(0, num(m.privacy_mode)),
      gated: Boolean(m.gated),
      salt: str(m.salt),
      media_count: Math.max(0, num(m.media_count)),
      reg_cooldown: Math.max(0, num(m.reg_cooldown)),
      post_cooldown: Math.max(0, num(m.post_cooldown)),
      min_rep_topic: num(m.min_rep_topic),
      min_rep_media: num(m.min_rep_media),
      min_rep_vote: num(m.min_rep_vote),
      media_enabled: m.media_enabled !== false,
      reg_paused: Boolean(m.reg_paused),
      read_only: Boolean(m.read_only),
      max_media_kb: Math.min(60, Math.max(8, num(m.max_media_kb, 60))),
      epoch: Math.max(0, num(m.epoch))
    };
  }

  function normThread(t) {
    if (!t || typeof t !== 'object') return null;
    return {
      tid: Math.max(0, num(t.tid)),
      cat: Math.max(0, num(t.cat)),
      author: str(t.author),
      author_name: str(t.author_name),
      author_role: Math.max(0, Math.min(2, num(t.author_role))),
      created: Math.max(0, num(t.created)),
      edited: Math.max(0, num(t.edited)),
      locked: Boolean(t.locked),
      pinned: Boolean(t.pinned),
      hidden: Boolean(t.hidden),
      score: num(t.score),
      tips: bigStr(t.tips),
      replies: Math.max(0, num(t.replies)),
      last_activity: normReply(t.last_activity),
      title: str(t.title),
      body: str(t.body),
      media: str(t.media)
    };
  }

  function normReply(r) {
    if (!r || typeof r !== 'object') return null;
    return {
      seq: Math.max(0, num(r.seq)),
      parent: Math.max(0, num(r.parent)),
      author: str(r.author),
      author_name: str(r.author_name),
      author_role: Math.max(0, Math.min(2, num(r.author_role))),
      created: Math.max(0, num(r.created)),
      edited: Math.max(0, num(r.edited)),
      hidden: Boolean(r.hidden),
      score: num(r.score),
      tips: bigStr(r.tips),
      body: str(r.body),
      media: str(r.media)
    };
  }

  function normUser(u) {
    if (!u || typeof u !== 'object') return null;
    return {
      addr: str(u.addr),
      exists: Boolean(u.exists),
      handle: str(u.handle),
      role: Math.max(0, Math.min(2, num(u.role))),
      banned: Boolean(u.banned),
      joined: Math.max(0, num(u.joined)),
      last_post: Math.max(0, num(u.last_post)),
      rep: num(u.rep),
      posts: Math.max(0, num(u.posts)),
      tips_in: bigStr(u.tips_in),
      tips_out: bigStr(u.tips_out),
      name: str(u.name),
      bio: str(u.bio)
    };
  }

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

  function genStrongPassphrase() {
    const chars = 'ABCDEFGHJKLMNPQRSTUVWXYZabcdefghijkmnopqrstuvwxyz23456789!@#$%^&*-_';
    const out = [];
    const buf = crypto.getRandomValues(new Uint8Array(24));
    for (const x of buf) out.push(chars[x % chars.length]);
    return out.join('');
  }

  function evaluatePassphrase(pw, handle = '') {
    const s = String(pw || '');
    const len = s.length;
    if (len < 12) return { ok: false, level: 'weak', bits: 0, reason: 'must be at least 12 characters (use generate for a 24-char random passphrase)' };
    const low = s.toLowerCase();
    const h = String(handle || '').trim().toLowerCase();
    if (h.length >= 3 && low.includes(h)) {
      return { ok: false, level: 'weak', bits: 0, reason: 'cannot contain your username' };
    }
    const hasLower = /[a-z]/.test(s);
    const hasUpper = /[A-Z]/.test(s);
    const hasDigit = /[0-9]/.test(s);
    const hasSym = /[^a-zA-Z0-9]/.test(s);
    const classes = (hasLower ? 1 : 0) + (hasUpper ? 1 : 0) + (hasDigit ? 1 : 0) + (hasSym ? 1 : 0);
    const uniq = new Set(s).size;
    const words = s.trim().split(/[\s\-_./]+/).filter((w) => w.length >= 3);
    const uniqWords = new Set(words.map((w) => w.toLowerCase())).size;
    const weakWord = /(password|passphrase|octraforum|octra|qwerty|letmein|welcome|admin|123456|abcdef|iloveyou)/i.test(low);
    const hasRun = /(?:0123|1234|2345|3456|4567|5678|6789|abcd|bcde|cdef|qwer|wert|asdf|zxcv)/i.test(low) || /(.)\1{3,}/.test(s);
    let pool = (hasLower ? 26 : 0) + (hasUpper ? 26 : 0) + (hasDigit ? 10 : 0) + (hasSym ? 32 : 0);
    if (pool < 2) pool = 2;
    let bits = Math.round(Math.min(len, uniq * 2) * Math.log2(pool));
    if (uniqWords >= 4 && len >= 18) bits = Math.max(bits, uniqWords * 15);
    if (weakWord) bits = Math.max(0, bits - 28);
    if (hasRun) bits = Math.max(0, bits - 20);
    if (uniq < Math.min(8, Math.ceil(len * 0.45))) {
      return { ok: false, level: 'weak', bits, reason: 'too repetitive, use more unique characters or click generate' };
    }
    if (weakWord && len < 20) {
      return { ok: false, level: 'weak', bits, reason: 'avoid common words or forum names in public onchain vaults' };
    }
    if (hasRun && len < 18) {
      return { ok: false, level: 'weak', bits, reason: 'avoid keyboard or number sequences, use a random passphrase' };
    }
    if (bits < 60 || (classes < 3 && len < 18 && uniqWords < 4)) {
      return { ok: false, level: 'weak', bits, reason: 'too weak for a public onchain vault: mix upper, lower, digits, and symbols (or 18+ chars / click generate)' };
    }
    const level = bits >= 85 ? 'strong' : 'fair';
    return { ok: true, level, bits, reason: `${level} (~${bits} bits)` };
  }

  function wirePassMeter(inputId, meterId, handleGetter) {
    const inp = $(inputId);
    const meter = $(meterId);
    if (!inp || !meter) return;
    const sync = () => {
      const v = inp.value;
      if (!v) { meter.textContent = ''; meter.className = 'pw-meter'; return; }
      const ev = evaluatePassphrase(v, typeof handleGetter === 'function' ? handleGetter() : handleGetter);
      meter.className = `pw-meter ${ev.level}`;
      meter.textContent = lowerText(ev.ok ? `strength: ${ev.reason}` : `weak: ${ev.reason}`);
    };
    inp.oninput = sync;
    sync();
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

  async function verifyKeypairMatch(cryptoKey, pubBytes) {
    if (pubBytes.length !== 32) throw new Error('public key must be 32 bytes');
    const spki = new Uint8Array(SPKI_PREFIX.length + 32);
    spki.set(SPKI_PREFIX, 0);
    spki.set(pubBytes, SPKI_PREFIX.length);
    const pubKey = await crypto.subtle.importKey('spki', spki, 'Ed25519', false, ['verify']);
    const msg = new TextEncoder().encode('octra-forum-key-check');
    const sig = await crypto.subtle.sign('Ed25519', cryptoKey, msg);
    const ok = await crypto.subtle.verify('Ed25519', pubKey, sig, msg);
    if (!ok) throw new Error('private key does not match public key');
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
      { name: 'PBKDF2', salt, iterations: 600000, hash: 'SHA-256' },
      mat, { name: 'AES-GCM', length: 256 }, false, ['encrypt']
    );
    const plain = new Uint8Array(64);
    plain.set(privRaw, 0);
    plain.set(pubRaw, 32);
    const ct = new Uint8Array(await crypto.subtle.encrypt({ name: 'AES-GCM', iv: nonce }, key, plain));
    const out = new Uint8Array(16 + 12 + ct.length);
    out.set(salt, 0); out.set(nonce, 16); out.set(ct, 28);
    return 'V2:' + bytesToB64(out);
  }

  async function decryptVault(blob, password) {
    if (typeof blob !== 'string') throw new Error('unsupported vault format');
    let iters = 0;
    if (blob.startsWith('V2:')) iters = 600000;
    else if (blob.startsWith('V1:')) iters = 210000;
    else throw new Error('unsupported vault format');
    const raw = b64ToBytes(blob.slice(3));
    if (raw.length < 16 + 12 + 64 + 16) throw new Error('corrupted vault');
    const salt = raw.subarray(0, 16);
    const nonce = raw.subarray(16, 28);
    const ct = raw.subarray(28);
    const mat = await crypto.subtle.importKey('raw', new TextEncoder().encode(password), 'PBKDF2', false, ['deriveKey']);
    const key = await crypto.subtle.deriveKey(
      { name: 'PBKDF2', salt, iterations: iters, hash: 'SHA-256' },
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

  function e2eAad(circle, author, field) {
    return `octra:e2e2:${circle}:${author}:${field}`;
  }

  async function e2eEncrypt(text, circle = '', author = '', field = '') {
    if (!st.e2eKey || !text) return text;
    const nonce = crypto.getRandomValues(new Uint8Array(12));
    const alg = { name: 'AES-GCM', iv: nonce };
    const useV2 = Boolean(circle && author && field);
    if (useV2) alg.additionalData = new TextEncoder().encode(e2eAad(circle, author, field));
    const ct = new Uint8Array(await crypto.subtle.encrypt(alg, st.e2eKey, new TextEncoder().encode(text)));
    const out = new Uint8Array(12 + ct.length);
    out.set(nonce, 0); out.set(ct, 12);
    return (useV2 ? 'E2E2:' : 'E2E1:') + bytesToB64(out);
  }

  async function e2eDecrypt(val, circle = '', author = '', field = '') {
    if (typeof val !== 'string') return { text: '', ok: true, plaintext: true };
    const isV2 = val.startsWith('E2E2:');
    const isV1 = val.startsWith('E2E1:');
    if (!isV1 && !isV2) return { text: val, ok: true, plaintext: true };
    if (!st.e2eKey) return { text: '[encrypted - enter passphrase above]', ok: false, plaintext: false };
    try {
      const raw = b64ToBytes(val.slice(5));
      const alg = { name: 'AES-GCM', iv: raw.subarray(0, 12) };
      if (isV2 && circle && author && field) alg.additionalData = new TextEncoder().encode(e2eAad(circle, author, field));
      const plain = await crypto.subtle.decrypt(alg, st.e2eKey, raw.subarray(12));
      return { text: new TextDecoder().decode(plain), ok: true, plaintext: false };
    } catch (_) {
      return { text: '[encrypted - wrong passphrase]', ok: false, plaintext: false };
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

  function parseUnitRaw(val) {
    const s = String(val || '').trim();
    if (!/^\d+(\.\d+)?$/.test(s)) return null;
    const dec = Math.max(0, num(st.cfg?.unit_decimals, 6));
    const [w, f = ''] = s.split('.');
    return (BigInt(w || '0') * (10n ** BigInt(dec)) + BigInt(f.padEnd(dec, '0').slice(0, dec))).toString();
  }

  function fmtUnit(raw, compact = false) {
    const dec = Math.max(0, num(st.cfg?.unit_decimals, 6));
    const unit = unitLabel();
    const v = BigInt(bigStr(raw));
    if (v === 0n) return `0 ${unit}`;
    if (dec === 0) return `${v.toString()} ${unit}`;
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
      const k = sessionKey();
      sessionStorage.removeItem(k);
      localStorage.removeItem(k);
      if (!st.customCircle) {
        sessionStorage.removeItem(LEGACY_SESSION_KEY);
        localStorage.removeItem(LEGACY_SESSION_KEY);
      }
      if (!st.account.signedIn) return;
      const data = JSON.stringify({
        handle: st.account.handle,
        address: st.account.address,
        privB64: st.account.privB64,
        pubB64: st.account.pubB64,
        persist: st.account.persist
      });
      (st.account.persist ? localStorage : sessionStorage).setItem(k, data);
    } catch (_) {}
  }

  async function restoreSession() {
    try {
      const k = sessionKey();
      let rawStr = localStorage.getItem(k) || sessionStorage.getItem(k);
      let migrated = false;
      if (!rawStr && !st.customCircle) {
        rawStr = localStorage.getItem(LEGACY_SESSION_KEY) || sessionStorage.getItem(LEGACY_SESSION_KEY);
        migrated = Boolean(rawStr);
      }
      const raw = JSON.parse(rawStr || 'null');
      if (!raw || !raw.privB64 || !raw.pubB64 || !CIRCLE_RE.test(raw.address || '')) return;
      st.account.cryptoKey = await importEd25519Key(raw.privB64);
      st.account.signedIn = true;
      st.account.handle = str(raw.handle);
      st.account.address = raw.address;
      st.account.privB64 = raw.privB64;
      st.account.pubB64 = raw.pubB64;
      st.account.persist = Boolean(raw.persist);
      if (migrated) saveSession();
    } catch (_) {}
  }

  function loadPendingReg() {
    try {
      const k = pendingKey();
      const sRaw = sessionStorage.getItem(k);
      if (sRaw) {
        const sObj = JSON.parse(sRaw);
        if (sObj && typeof sObj === 'object' && sObj.address) return sObj;
      }
      const lRaw = localStorage.getItem(k);
      if (!lRaw) return null;
      const lObj = JSON.parse(lRaw);
      if (!lObj || typeof lObj !== 'object' || !lObj.address) return null;
      if (lObj.privB64 && !lObj.persist) {
        savePendingReg(lObj);
      }
      return lObj;
    } catch (_) { return null; }
  }

  function savePendingReg(obj) {
    try {
      const k = pendingKey();
      sessionStorage.removeItem(k);
      localStorage.removeItem(k);
      if (!obj) return true;
      if (obj.persist) {
        const raw = JSON.stringify(obj);
        localStorage.setItem(k, raw);
        return localStorage.getItem(k) === raw;
      }
      const fullRaw = JSON.stringify(obj);
      sessionStorage.setItem(k, fullRaw);
      if (obj.vault) {
        const stub = {
          handle: obj.handle,
          address: obj.address,
          pubB64: obj.pubB64,
          vault: obj.vault,
          persist: false,
          backedUp: Boolean(obj.backedUp)
        };
        try { localStorage.setItem(k, JSON.stringify(stub)); } catch (_) {}
      }
      return sessionStorage.getItem(k) === fullRaw;
    } catch (_) {
      return false;
    }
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

  const WASM_ERR = {
    61: 'Forum metadata appears corrupted onchain.',
    62: 'Storage bucket failed integrity check, write aborted.',
    100: 'Forum is not initialized.',
    101: 'This circle is archived and read-only.',
    103: 'Your account is banned from posting on this forum.',
    104: 'This private forum requires member allowlist approval.',
    118: 'Invalid username or vault format (3-32 letters, numbers, _ or -).',
    119: 'Username is already taken.',
    120: 'Display name or bio contains disallowed characters or exceeds byte limits.',
    121: 'This username or display name is reserved and cannot be used.',
    130: 'Selected board does not exist.',
    131: 'Topic title or body is empty or exceeds maximum UTF-8 byte length.',
    132: 'Invalid media attachment path.',
    133: 'Private E2E forums only accept encrypted content.',
    140: 'Reply body is empty, too long (UTF-8 bytes), or has an invalid media path.',
    142: 'This topic is locked or hidden.',
    154: 'Edited topic title or body exceeds maximum UTF-8 byte length.',
    155: 'Edited reply exceeds maximum UTF-8 byte length.',
    165: 'You cannot vote on your own post.',
    166: 'Voter bucket capacity reached for this post.',
    171: 'Transfer amount must be greater than zero.',
    173: 'You cannot tip your own post.',
    177: 'Onchain value transfer failed.',
    178: 'Tip counter overflow.',
    190: 'Owner, admin, or moderator permissions are required.',
    193: 'Maximum of 16 pinned topics reached.',
    201: 'Cannot modify the forum owner role.',
    212: 'Insufficient role hierarchy to ban this account.',
    241: 'Invalid WASM Base64 payload.',
    245: 'Unsupported media content type.',
    250: 'Forum is currently in emergency read-only mode.',
    251: 'New account registrations are temporarily paused by an admin.',
    252: 'New-account cooldown is active. Wait for the registration cooldown epochs to pass.',
    253: 'Post cooldown is active. Wait before submitting another post.',
    254: 'Insufficient reputation to create a new topic.',
    255: 'Insufficient reputation to upload or attach images.',
    256: 'Image uploads are currently disabled by an admin.',
    257: 'Insufficient reputation to vote on posts.',
    258: 'Image exceeds the admin maximum size limit.',
    259: 'Board index rebuild is in progress, retry once complete.'
  };

  function formatRpcError(e, fallback = 'request failed') {
    if (!e) return fallback;
    let msg = '';
    if (typeof e === 'string') msg = e;
    else if (typeof e === 'object') {
      if (typeof e.reason === 'string' && e.reason) msg = e.reason;
      else if (typeof e.message === 'string' && e.message) msg = typeof e.data === 'string' && e.data ? `${e.message}: ${e.data}` : e.message;
      else if (e.error) msg = formatRpcError(e.error, fallback);
      else { try { msg = JSON.stringify(e); } catch (_) { msg = String(e); } }
    } else msg = String(e);
    const m = msg.match(/wasm export returned (\d+)/);
    if (m && WASM_ERR[Number(m[1])]) return WASM_ERR[Number(m[1])];
    if (/malformed transaction/i.test(msg)) return `${msg} (raw HTML tags are rejected onchain, use markdown \`\`\`lang code blocks instead)`;
    return msg || fallback;
  }

  const LANG_ALIAS = {
    py: 'python', python: 'python', python3: 'python',
    rs: 'rust', rust: 'rust',
    aml: 'aml', octra: 'aml', octb: 'aml',
    ml: 'ocaml', mli: 'ocaml', ocaml: 'ocaml',
    js: 'javascript', javascript: 'javascript', mjs: 'javascript', cjs: 'javascript', jsx: 'javascript',
    ts: 'typescript', typescript: 'typescript', tsx: 'typescript',
    c: 'c', h: 'c', cpp: 'cpp', cc: 'cpp', cxx: 'cpp', hpp: 'cpp', 'c++': 'cpp',
    sol: 'solidity', solidity: 'solidity',
    go: 'go', golang: 'go',
    sh: 'bash', bash: 'bash', zsh: 'bash', shell: 'bash',
    json: 'json', jsonc: 'json',
    sql: 'sql', toml: 'toml', yaml: 'yaml', yml: 'yaml',
    html: 'html', xml: 'html', svg: 'html', css: 'css'
  };

  const LANG_KW = {
    python: new Set(['def','class','return','if','elif','else','for','while','in','not','and','or','is','import','from','as','pass','break','continue','try','except','finally','raise','with','yield','lambda','async','await','global','nonlocal','assert','del','match','case','True','False','None','self','cls']),
    rust: new Set(['fn','let','mut','const','static','pub','struct','enum','impl','trait','for','in','while','loop','if','else','match','return','break','continue','use','mod','crate','super','self','Self','where','as','ref','move','async','await','unsafe','extern','type','dyn','true','false']),
    aml: new Set(['public','private','view','fn','let','mut','const','return','if','else','for','while','in','match','struct','enum','contract','program','circle','state','storage','event','emit','require','assert','true','false','self','caller','import','export','as','type','impl','mod','use']),
    ocaml: new Set(['let','rec','in','fun','function','match','with','if','then','else','type','module','struct','sig','end','open','val','and','or','not','of','as','when','try','begin','for','to','downto','do','done','while','exception','raise','true','false','mutable','private','include','functor']),
    javascript: new Set(['function','const','let','var','return','if','else','for','while','do','switch','case','default','break','continue','try','catch','finally','throw','new','class','extends','super','this','import','export','from','as','async','await','yield','typeof','instanceof','in','of','void','delete','true','false','null','undefined']),
    typescript: new Set(['function','const','let','var','return','if','else','for','while','do','switch','case','default','break','continue','try','catch','finally','throw','new','class','extends','super','this','import','export','from','as','async','await','yield','typeof','instanceof','in','of','void','delete','true','false','null','undefined','interface','type','enum','implements','private','public','protected','readonly']),
    c: new Set(['if','else','for','while','do','switch','case','default','break','continue','return','struct','union','enum','typedef','const','static','extern','inline','sizeof','goto','volatile','true','false','NULL']),
    cpp: new Set(['if','else','for','while','do','switch','case','default','break','continue','return','struct','class','union','enum','typedef','using','namespace','template','typename','public','private','protected','virtual','override','const','constexpr','static','extern','inline','auto','new','delete','try','catch','throw','nullptr','true','false','this']),
    solidity: new Set(['pragma','solidity','contract','interface','library','function','modifier','event','error','struct','enum','mapping','public','private','internal','external','view','pure','payable','memory','storage','calldata','returns','return','if','else','for','while','emit','revert','require','assert','import','is','constant','immutable','true','false']),
    go: new Set(['package','import','func','return','var','const','type','struct','interface','map','chan','if','else','for','range','switch','case','default','break','continue','go','defer','select','fallthrough','true','false','nil']),
    bash: new Set(['if','then','else','elif','fi','for','in','do','done','while','until','case','esac','function','return','local','export','readonly','set','unset','true','false','echo','exit','cd','curl','grep','awk','sed']),
    sql: new Set(['SELECT','FROM','WHERE','INSERT','INTO','VALUES','UPDATE','SET','DELETE','CREATE','TABLE','INDEX','DROP','ALTER','JOIN','LEFT','RIGHT','INNER','ON','GROUP','BY','ORDER','LIMIT','AS','AND','OR','NOT','NULL','PRIMARY','KEY','UNIQUE','DEFAULT','select','from','where','insert','into','values','update','set','delete','create','table','join','left','on','group','by','order','limit','as','and','or','not','null']),
    json: new Set(['true','false','null']),
    yaml: new Set(['true','false','null','yes','no']),
    toml: new Set(['true','false'])
  };

  const LANG_TY = {
    python: new Set(['str','int','float','bool','bytes','list','dict','set','tuple','object','type','len','range','print','enumerate','zip','map','filter','any','all','sum','min','max','open','isinstance','super']),
    rust: new Set(['u8','u16','u32','u64','u128','usize','i8','i16','i32','i64','i128','isize','f32','f64','bool','char','str','String','Vec','Option','Result','Some','None','Ok','Err','Box','Arc','Rc']),
    aml: new Set(['address','int','uint','u8','u16','u32','u64','i32','i64','bool','string','bytes','map','vec','option','result','fhe','fhe_add','fhe_sub','fhe_mul','fhe_enc','fhe_dec','fhe_eq','fhe_lt','fhe_gt','fhe_select']),
    ocaml: new Set(['int','int32','int64','float','bool','char','string','bytes','unit','list','array','option','result','Some','None','Ok','Error','Buffer','List','String','Option','Result','Lwt','Z']),
    javascript: new Set(['Promise','Array','Map','Set','Uint8Array','Buffer','Error','JSON','Math','BigInt','Date','URL','console','Object','Number','String','Boolean']),
    typescript: new Set(['string','number','boolean','bigint','symbol','any','unknown','never','object','Promise','Array','Map','Set','Uint8Array','Buffer','Error','JSON','Math','BigInt','Date','URL','console']),
    c: new Set(['void','char','short','int','long','float','double','signed','unsigned','size_t','uint8_t','uint16_t','uint32_t','uint64_t','int32_t','int64_t','bool']),
    cpp: new Set(['void','char','short','int','long','float','double','signed','unsigned','size_t','uint8_t','uint16_t','uint32_t','uint64_t','int32_t','int64_t','bool','string','vector','map','optional','std']),
    solidity: new Set(['address','bool','string','bytes','bytes32','uint','uint8','uint16','uint32','uint64','uint128','uint256','int','int256']),
    go: new Set(['string','int','int32','int64','uint','uint8','uint32','uint64','byte','rune','bool','float32','float64','error','any'])
  };

  function highlightCode(code, rawLang) {
    const lang = LANG_ALIAS[String(rawLang || '').trim().toLowerCase()] || '';
    const kw = LANG_KW[lang] || null;
    const ty = LANG_TY[lang] || null;
    const hashCm = lang === 'python' || lang === 'bash' || lang === 'toml' || lang === 'yaml' || lang === 'aml';
    const slashCm = !lang || lang === 'rust' || lang === 'aml' || lang === 'javascript' || lang === 'typescript' || lang === 'c' || lang === 'cpp' || lang === 'solidity' || lang === 'go' || lang === 'css' || lang === 'json';
    const n = code.length;
    let i = 0;
    let out = '';
    while (i < n) {
      const ch = code[i];
      const next = code[i + 1] || '';
      if ((slashCm && ch === '/' && next === '/') ||
          (lang === 'sql' && ch === '-' && next === '-') ||
          (hashCm && ch === '#')) {
        const s = i;
        while (i < n && code[i] !== '\n') i++;
        out += `<span class="tok-cm">${esc(code.slice(s, i))}</span>`;
        continue;
      }
      if (slashCm && ch === '/' && next === '*') {
        const s = i;
        i += 2;
        while (i < n && !(code[i] === '*' && code[i + 1] === '/')) i++;
        if (i < n) i += 2;
        out += `<span class="tok-cm">${esc(code.slice(s, i))}</span>`;
        continue;
      }
      if (lang === 'ocaml' && ch === '(' && next === '*') {
        const s = i;
        i += 2;
        while (i < n && !(code[i] === '*' && code[i + 1] === ')')) i++;
        if (i < n) i += 2;
        out += `<span class="tok-cm">${esc(code.slice(s, i))}</span>`;
        continue;
      }
      if (lang === 'rust' && ch === '#' && (next === '[' || (next === '!' && code[i + 2] === '['))) {
        const s = i;
        while (i < n && code[i] !== ']' && code[i] !== '\n') i++;
        if (i < n && code[i] === ']') i++;
        out += `<span class="tok-attr">${esc(code.slice(s, i))}</span>`;
        continue;
      }
      if ((lang === 'c' || lang === 'cpp') && ch === '#') {
        const s = i;
        while (i < n && code[i] !== '\n') i++;
        out += `<span class="tok-attr">${esc(code.slice(s, i))}</span>`;
        continue;
      }
      if (lang === 'python' && (ch === 'f' || ch === 'r' || ch === 'b' || ch === 'u' || ch === 'F' || ch === 'R' || ch === 'B') && (next === '"' || next === "'")) {
        const s = i;
        const q = next;
        i += 2;
        const triple = code[i] === q && code[i + 1] === q;
        if (triple) i += 2;
        while (i < n) {
          if (code[i] === '\\' && i + 1 < n) { i += 2; continue; }
          if (triple) {
            if (code[i] === q && code[i + 1] === q && code[i + 2] === q) { i += 3; break; }
          } else if (code[i] === q || code[i] === '\n') {
            if (code[i] === q) i++;
            break;
          }
          i++;
        }
        out += `<span class="tok-str">${esc(code.slice(s, i))}</span>`;
        continue;
      }
      if (ch === '"' || ch === '`' || (ch === "'" && !(lang === 'rust' || lang === 'ocaml'))) {
        const s = i;
        const q = ch;
        i++;
        const triple = q !== '`' && code[i] === q && code[i + 1] === q;
        if (triple) i += 2;
        while (i < n) {
          if (code[i] === '\\' && i + 1 < n) { i += 2; continue; }
          if (triple) {
            if (code[i] === q && code[i + 1] === q && code[i + 2] === q) { i += 3; break; }
          } else if (code[i] === q || (q !== '`' && code[i] === '\n')) {
            if (code[i] === q) i++;
            break;
          }
          i++;
        }
        const tok = code.slice(s, i);
        let j = i;
        while (j < n && (code[j] === ' ' || code[j] === '\t')) j++;
        const cls = lang === 'json' && q === '"' && code[j] === ':' ? 'tok-key' : 'tok-str';
        out += `<span class="${cls}">${esc(tok)}</span>`;
        continue;
      }
      if (ch === '@' && /[A-Za-z_]/.test(next)) {
        const s = i;
        i++;
        while (i < n && /[A-Za-z0-9_.]/.test(code[i])) i++;
        out += `<span class="tok-attr">${esc(code.slice(s, i))}</span>`;
        continue;
      }
      if (/[0-9]/.test(ch)) {
        const s = i;
        if (ch === '0' && (next === 'x' || next === 'X' || next === 'b' || next === 'B')) {
          i += 2;
          while (i < n && /[0-9a-fA-F_]/.test(code[i])) i++;
        } else {
          while (i < n && /[0-9_]/.test(code[i])) i++;
          if (code[i] === '.' && /[0-9]/.test(code[i + 1] || '')) {
            i++;
            while (i < n && /[0-9_]/.test(code[i])) i++;
          }
        }
        out += `<span class="tok-num">${esc(code.slice(s, i))}</span>`;
        continue;
      }
      if (/[A-Za-z_]/.test(ch)) {
        const s = i;
        while (i < n && /[A-Za-z0-9_]/.test(code[i])) i++;
        const word = code.slice(s, i);
        if (kw && kw.has(word)) out += `<span class="tok-kw">${esc(word)}</span>`;
        else if (ty && ty.has(word)) out += `<span class="tok-ty">${esc(word)}</span>`;
        else if (code[i] === '(') out += `<span class="tok-fn">${esc(word)}</span>`;
        else out += esc(word);
        continue;
      }
      out += esc(ch);
      i++;
    }
    return out;
  }

  function formatInlineMd(text) {
    const codes = [];
    const masked = String(text || '').replace(/\u0000/g, '').replace(/`([^`\n]+)`/g, (_, inner) => {
      const cls = !inner.includes(' ') && inner.length <= 24 ? 'inline-code inline-code-nowrap' : 'inline-code';
      const idx = codes.push(`<code class="${cls}">${esc(inner)}</code>`) - 1;
      return `\u0000CODE${idx}\u0000`;
    });
    let s = esc(masked);
    s = s.replace(/\[([^\]]+)\]\((https?:\/\/(?:(?!&quot;|&#39;|&lt;|&gt;)[^\s)])+)\)/g, (_, label, url) => `<a href="${url}" target="_blank" rel="noopener noreferrer">${label}</a>`);
    s = s.replace(/(^|[\s(])(https?:\/\/(?:(?!&quot;|&#39;|&lt;|&gt;)[^\s<)])+)/g, (_, pre, url) => {
      const clean = url.replace(/[.,;:!?]+$/, '');
      const trail = url.slice(clean.length);
      return `${pre}<a href="${clean}" target="_blank" rel="noopener noreferrer">${clean}</a>${trail}`;
    });
    s = s.replace(/\*\*([^*\n]+)\*\*/g, '<strong>$1</strong>');
    s = s.replace(/(^|[^*])\*([^*\s\n](?:[^*\n]*[^*\s\n])?)\*(?!\*)/g, '$1<em>$2</em>');
    const myLow = (st.account.signedIn && st.account.handle) ? st.account.handle.toLowerCase() : '';
    const byHandle = st.userDir?.byHandle || null;
    s = s.replace(/(^|[\s(])@([A-Za-z0-9_-]{3,32})(?=$|[^A-Za-z0-9_-])/g, (_, pre, h) => {
      const low = h.toLowerCase();
      const cls = myLow && low === myLow ? 'mention mention-me' : 'mention';
      const addr = byHandle ? byHandle.get(low) : '';
      if (addr) return `${pre}<a class="${cls}" href="${esc(routeHref(`/u/${addr}`))}">@${esc(h)}</a>`;
      return `${pre}<span class="${cls}">@${esc(h)}</span>`;
    });
    return s.replace(/\u0000CODE(\d+)\u0000/g, (_, i) => codes[Number(i)] || '');
  }

  function renderProseBlock(chunk) {
    const trimmed = chunk.replace(/^\r?\n+|\r?\n+$/g, '');
    if (!trimmed) return '';
    const lines = trimmed.split(/\r?\n/);
    let html = '';
    let buf = [];
    const flush = () => {
      if (!buf.length) return;
      html += `<div class="md-prose">${buf.map(formatInlineMd).join('\n')}</div>`;
      buf = [];
    };
    for (const line of lines) {
      const hm = line.match(/^#{1,3}\s+(.+)$/);
      if (hm) {
        flush();
        html += `<div class="md-h">${formatInlineMd(hm[1])}</div>`;
        continue;
      }
      const qm = line.match(/^>\s?(.*)$/);
      if (qm) {
        flush();
        html += `<blockquote class="md-quote">${formatInlineMd(qm[1])}</blockquote>`;
        continue;
      }
      buf.push(line);
    }
    flush();
    return html;
  }

  function renderPostBody(raw) {
    const text = String(raw || '');
    const fenceRe = /```([a-zA-Z0-9_+-]*)[ \t]*\r?\n([\s\S]*?)```/g;
    let html = '';
    let last = 0;
    let m;
    while ((m = fenceRe.exec(text)) !== null) {
      if (m.index > last) html += renderProseBlock(text.slice(last, m.index));
      const rawLang = (m[1] || '').trim().slice(0, 24);
      const code = m[2].replace(/\r?\n$/, '');
      const label = rawLang || 'code';
      html += `<div class="code-wrap"><div class="code-head"><span class="code-lang">${esc(label)}</span><button type="button" class="code-copy" data-copy-code>copy</button></div><pre class="code-pre"><code>${highlightCode(code, rawLang)}</code></pre></div>`;
      last = fenceRe.lastIndex;
    }
    if (last < text.length) html += renderProseBlock(text.slice(last));
    return html || '<div class="md-prose"></div>';
  }

  let cadenceCache = { ts: 0, sec: null, sample: 0, head: 0 };

  async function fetchEpochCadence(force = false) {
    const now = Date.now();
    if (!force && cadenceCache.sec && now - cadenceCache.ts < 60000) return cadenceCache;
    try {
      const ns = await rpcCall('node_status', []);
      const head = num(ns?.head_epoch || ns?.epoch || ns?.current_epoch);
      if (!head) return cadenceCache;
      const ids = Array.from({ length: 16 }, (_, i) => head - i).filter((x) => x > 0);
      const sums = await rpcCall('epoch_summaries', [ids]);
      const arr = Array.isArray(sums) ? sums : [];
      const gaps = [];
      for (let i = 0; i + 1 < arr.length; i++) {
        const a = Number(arr[i]?.finalized_at);
        const b = Number(arr[i + 1]?.finalized_at);
        if (Number.isFinite(a) && Number.isFinite(b) && a > b && a - b < 3600) gaps.push(a - b);
      }
      gaps.sort((x, y) => x - y);
      const sec = gaps.length ? gaps[Math.floor(gaps.length / 2)] : null;
      if (sec) cadenceCache = { ts: now, sec, sample: gaps.length, head };
    } catch (_) {}
    return cadenceCache;
  }

  function fmtDuration(totalSec) {
    if (!Number.isFinite(totalSec) || totalSec <= 0) return '0s';
    const s = Math.round(totalSec);
    if (s < 60) return `${s}s`;
    const d = Math.floor(s / 86400);
    const h = Math.floor((s % 86400) / 3600);
    const m = Math.floor((s % 3600) / 60);
    const r = s % 60;
    const parts = [];
    if (d) parts.push(`${d}d`);
    if (h) parts.push(`${h}h`);
    if (m) parts.push(`${m}m`);
    if (!d && !h && r) parts.push(`${r}s`);
    return parts.join(' ');
  }

  let rpcInFlight = 0;
  const rpcWaiters = [];
  const MAX_RPC_CONC = 6;
  const MAX_CIRCLE_VIEW_CONC = 3;
  const viewQueues = new Map();
  const viewInflight = new Map();
  let navGen = 0;
  const isGen = (g) => g === navGen;
  const modalStack = [];
  let modalKeysBound = false;
  const TX_STORE_KEY = 'octra_forum_tx_v1';
  const MEDIA_STORE_KEY = 'octra_forum_media_v1';
  const BOOT_STORE_KEY = 'octra_forum_boot_v1';
  const snapStoreKey = () => `octra_forum_snap_v2:${st.rootCircle}`;
  let snapSaveTimer = null;

  function saveBootCache() {
    try {
      if (st.cfg && typeof st.cfg === 'object' && CIRCLE_RE.test(st.cfg.root_circle || '')) {
        localStorage.setItem(BOOT_STORE_KEY, JSON.stringify({ cfg: st.cfg, ver: st.ver || null, ts: Date.now() }));
      }
    } catch (_) {}
  }

  function loadBootCache() {
    try {
      const obj = JSON.parse(localStorage.getItem(BOOT_STORE_KEY) || 'null');
      if (obj && obj.cfg && typeof obj.cfg === 'object' && CIRCLE_RE.test(obj.cfg.root_circle || '')) {
        return obj;
      }
    } catch (_) {}
    return null;
  }

  function hasStoredSession() {
    try {
      const k = sessionKey();
      if (localStorage.getItem(k) || sessionStorage.getItem(k)) return true;
      if (!st.customCircle && (localStorage.getItem(LEGACY_SESSION_KEY) || sessionStorage.getItem(LEGACY_SESSION_KEY))) return true;
    } catch (_) {}
    return false;
  }

  function loadPersistentCaches() {
    try {
      const txObj = JSON.parse(localStorage.getItem(TX_STORE_KEY) || 'null');
      if (txObj && typeof txObj === 'object') {
        for (const [h, v] of Object.entries(txObj)) {
          if (v && v.status === 'confirmed') st.txDetailCache.set(h, v);
        }
      }
    } catch (_) {}
    try {
      const medObj = JSON.parse(localStorage.getItem(MEDIA_STORE_KEY) || 'null');
      if (medObj && typeof medObj === 'object') {
        for (const [k, v] of Object.entries(medObj)) {
          if (typeof v === 'string' && v.includes('\n')) st.mediaCache.set(k, v);
        }
      }
    } catch (_) {}
    try {
      try { localStorage.removeItem(`octra_forum_snap_v1:${st.rootCircle}`); } catch (_) {}
      const snap = JSON.parse(localStorage.getItem(snapStoreKey()) || 'null');
      if (snap && Array.isArray(snap.shards) && snap.shards.length && snap.views && typeof snap.views === 'object') {
        const now = Date.now();
        for (const s of snap.shards) {
          const fp = metaFingerprint(s?.meta);
          if (s?.circle && fp) st.circleFp.set(s.circle, fp);
        }
        for (const [k, entry] of Object.entries(snap.views)) {
          if (entry && 'val' in entry) st.viewCache.set(k, { ts: num(entry.ts, now), fp: str(entry.fp), val: entry.val });
        }
        if (snap.holders && typeof snap.holders === 'object') {
          for (const [addr, h] of Object.entries(snap.holders)) {
            if (!CIRCLE_RE.test(addr) || !h || typeof h.totalRaw !== 'string' || !/^\d+$/.test(h.totalRaw)) continue;
            st.holderCache.set(addr, {
              totalRaw: h.totalRaw,
              posterRaw: typeof h.posterRaw === 'string' && /^\d+$/.test(h.posterRaw) ? h.posterRaw : h.totalRaw,
              hasFunders: Boolean(h.hasFunders),
              mainAddr: str(h.mainAddr),
              handle: str(h.handle),
              safeName: str(h.safeName),
              ts: num(h.ts, now)
            });
          }
        }
        if (snap.bios && typeof snap.bios === 'object') {
          for (const [addr, bio] of Object.entries(snap.bios)) {
            if (CIRCLE_RE.test(addr) && typeof bio === 'string') {
              st.bioCache.set(addr, bio);
            }
          }
        }
        if (snap.handles && typeof snap.handles === 'object') {
          for (const [addr, h] of Object.entries(snap.handles)) {
            if (CIRCLE_RE.test(addr) && typeof h === 'string' && h) {
              st.handleCache.set(addr, h);
            }
          }
        }
        const quote = snap.priceOracle;
        const source = oracleConfig();
        if (source && quote?.program === source.program && quote.pair === source.pair &&
            Number.isFinite(quote.price) && quote.price > 0 && Number.isFinite(quote.ts) &&
            quote.ts <= now && now - quote.ts < 300000) st.priceOracle = quote;
      }
    } catch (_) {}
  }

  function saveTxCache() {
    try {
      const entries = Array.from(st.txDetailCache.entries()).slice(-200);
      localStorage.setItem(TX_STORE_KEY, JSON.stringify(Object.fromEntries(entries)));
    } catch (_) {}
  }

  function saveMediaCache() {
    try {
      const entries = Array.from(st.mediaCache.entries());
      const out = {};
      let total = 0;
      for (let i = entries.length - 1; i >= 0; i--) {
        const [k, v] = entries[i];
        if (total + v.length > 1200000) continue;
        out[k] = v;
        total += v.length;
      }
      localStorage.setItem(MEDIA_STORE_KEY, JSON.stringify(out));
    } catch (_) {}
  }

  function flushSnapSave() {
    if (snapSaveTimer) {
      clearTimeout(snapSaveTimer);
      snapSaveTimer = null;
    }
    try {
      if (!st.rootCircle || !st.shards.length) return;
      if (st.shards.some((s) => num(s.meta?.privacy_mode) !== 0)) return;
      const views = {};
      let bytes = 0;
      const entries = Array.from(st.viewCache.entries()).reverse();
      for (const [k, entry] of entries) {
        if (k.startsWith('raw:') || !entry) continue;
        const serialized = JSON.stringify(entry);
        if (serialized.length > 64000 || bytes + serialized.length > 200000) continue;
        views[k] = { ts: entry.ts, fp: entry.fp || '', val: entry.val };
        bytes += serialized.length;
      }
      const holders = {};
      for (const [addr, h] of Array.from(st.holderCache.entries()).slice(-200)) {
        holders[addr] = h;
      }
      const bios = {};
      for (const [addr, bio] of Array.from(st.bioCache.entries()).slice(-300)) {
        bios[addr] = bio;
      }
      const handles = {};
      for (const [addr, h] of Array.from(st.handleCache.entries()).slice(-300)) {
        handles[addr] = h;
      }
      localStorage.setItem(snapStoreKey(), JSON.stringify({ ts: Date.now(), shards: st.shards, views, holders, bios, handles, priceOracle: st.priceOracle }));
    } catch (_) {}
  }

  function scheduleSnapSave() {
    if (snapSaveTimer) return;
    snapSaveTimer = setTimeout(flushSnapSave, 500);
  }

  function evictCircleViews(circle = '') {
    const until = Date.now() + 10000;
    if (!circle) {
      st.viewCache.clear();
      st.userDir = null;
      for (const s of st.shards) if (s?.circle) st.circleFreshUntil.set(s.circle, until);
      return;
    }
    if (st.userDir && st.userDir.circle === circle) st.userDir = null;
    st.circleFreshUntil.set(circle, until);
    const pref = `${circle}:`;
    const rPref = `raw:${circle}:`;
    for (const k of Array.from(st.viewCache.keys())) {
      if (k.startsWith(pref) || k.startsWith(rPref)) st.viewCache.delete(k);
    }
  }

  async function runCircleViewQueued(circle, fn) {
    let q = viewQueues.get(circle);
    if (!q) {
      q = { active: 0, waiters: [] };
      viewQueues.set(circle, q);
    }
    if (q.active < MAX_CIRCLE_VIEW_CONC) {
      q.active++;
    } else {
      await new Promise((r) => q.waiters.push(r));
    }
    try {
      return await fn();
    } finally {
      const next = q.waiters.shift();
      if (next) {
        next();
      } else {
        q.active--;
        if (q.active === 0 && viewQueues.get(circle) === q) viewQueues.delete(circle);
      }
    }
  }

  async function acquireRpcSlot() {
    if (rpcInFlight < MAX_RPC_CONC) { rpcInFlight++; return; }
    await new Promise((r) => rpcWaiters.push(r));
  }
  function releaseRpcSlot() {
    const next = rpcWaiters.shift();
    if (next) { next(); return; }
    rpcInFlight = Math.max(0, rpcInFlight - 1);
  }

  async function rpcCall(method, params = [], opts = null) {
    const urls = st.cfg.rpc_urls?.length ? st.cfg.rpc_urls : [st.cfg.rpc_url];
    const isWrite = method === 'octra_submit' || method === 'octra_submitBatch';
    const defaultMax = isWrite ? 1 : Math.min(6, Math.max(urls.length * 2, 4));
    const maxAttempts = opts?.maxAttempts ? Math.max(1, num(opts.maxAttempts, 1)) : defaultMax;
    const timeoutMs = isWrite ? 15000 : 6000;
    const headers = { 'Content-Type': 'application/json' };
    if (opts?.fresh) headers['X-Fresh'] = '1';
    let lastErr;
    await acquireRpcSlot();
    try {
      for (let i = 0; i < maxAttempts; i++) {
        const idx = urls.length > 1
          ? (i < 2 ? 0 : ((i - 1) % urls.length))
          : 0;
        try {
          const ctrl = new AbortController();
          const timer = setTimeout(() => ctrl.abort(), timeoutMs);
          let res;
          let data;
          try {
            res = await fetch(urls[idx], {
              method: 'POST',
              headers,
              body: JSON.stringify({ jsonrpc: '2.0', id: 1, method, params }),
              signal: ctrl.signal
            });
            if ((res.status === 404 || res.status === 405) && urls.length > 1 && i + 1 < maxAttempts) {
              lastErr = new Error(`rpc http ${res.status}`);
              continue;
            }
            if (res.status === 429 || res.status >= 500) {
              lastErr = new Error(`rpc http ${res.status}`);
              if (i + 1 < maxAttempts) {
                const ra = Number(res.headers.get('retry-after') || 0);
                const delay = ra > 0 ? Math.min(ra * 1000, 6000) : Math.min(3500, (250 * (2 ** Math.min(i, 4))) + Math.floor(Math.random() * 200));
                await wait(delay);
                continue;
              }
              throw lastErr;
            }
            if (!res.ok) {
              const perm = new Error(`rpc http ${res.status}`);
              perm.permanent = true;
              throw perm;
            }
            data = await res.json();
          } finally {
            clearTimeout(timer);
          }
          if (data.error) {
            const code = data.error.code;
            if ((code === -32012 || code === -32005) && i + 1 < maxAttempts) {
              lastErr = new Error(formatRpcError(data.error, 'rpc busy'));
              await wait(Math.min(3000, 220 * (2 ** Math.min(i, 4))) + Math.floor(Math.random() * 140));
              continue;
            }
            const perm = new Error(formatRpcError(data.error, 'rpc error'));
            perm.permanent = true;
            perm.rpcCode = code;
            throw perm;
          }
          if (opts?.meta) {
            opts.meta.fetchedAt = Number(res.headers.get('x-rpc-fetched') || 0);
            opts.meta.cache = res.headers.get('x-rpc-cache') || '';
          }
          return data.result;
        } catch (err) {
          if (err?.permanent) throw err;
          lastErr = err?.name === 'AbortError' ? new Error('rpc request timed out') : err;
          if (i + 1 < maxAttempts) {
            await wait(Math.min(3000, 250 * (2 ** Math.min(i, 4))) + Math.floor(Math.random() * 150));
          }
        }
      }
      throw lastErr || new Error('rpc unavailable');
    } finally {
      releaseRpcSlot();
    }
  }

  async function viewRaw(circle, method, params = [], fresh = false) {
    if (method === 'get_media') {
      const mKey = `${circle}:m:${params[0]}`;
      if (!fresh && st.mediaCache.has(mKey)) return st.mediaCache.get(mKey);
      const inflightKey = `raw:${mKey}`;
      if (!fresh && viewInflight.has(inflightKey)) return viewInflight.get(inflightKey);
      const p = runCircleViewQueued(circle, async () => {
        const r = await rpcCall('circle_view', [circle, method, params], { fresh });
        const raw = r && typeof r === 'object' && 'result' in r ? r.result : r;
        if (typeof raw === 'string' && raw.includes('\n')) {
          st.mediaCache.set(mKey, raw);
          saveMediaCache();
        }
        return raw;
      }).finally(() => viewInflight.delete(inflightKey));
      viewInflight.set(inflightKey, p);
      return p;
    }
    const key = `raw:${circle}:${method}:${JSON.stringify(params)}`;
    const now = Date.now();
    const hit = st.viewCache.get(key);
    const curFp = st.circleFp.get(circle) || '';
    const ttl = num(st.cfg?.cache_ttl_ms, 30000);
    const fpMismatch = Boolean(curFp && hit && hit.fp && hit.fp !== curFp);
    const isArchived = st.shards.some((s) => s.circle === circle && s.meta?.archived);
    if (!fresh && hit && !fpMismatch && ((isArchived && curFp && hit.fp === curFp) || st.usingSnapshot || now - hit.ts < ttl)) return hit.val;
    if (!fresh && viewInflight.has(key)) return viewInflight.get(key);
    const useFresh = fresh || Date.now() < (st.circleFreshUntil.get(circle) || 0);
    const p = runCircleViewQueued(circle, async () => {
      try {
        const rpcMeta = {};
        let r = await rpcCall('circle_view', [circle, method, params], { fresh: useFresh, meta: rpcMeta });
        const metaTs = st.circleMetaFetchedAt.get(circle) || 0;
        if (!useFresh && metaTs > 0 && rpcMeta.fetchedAt > 0 && rpcMeta.fetchedAt < metaTs) {
          r = await rpcCall('circle_view', [circle, method, params], { fresh: true, meta: rpcMeta });
        }
        const raw = r && typeof r === 'object' && 'result' in r ? r.result : r;
        st.viewCache.set(key, { ts: Date.now(), fp: st.circleFp.get(circle) || curFp, val: raw });
        return raw;
      } catch (err) {
        if (!fresh && hit) return hit.val;
        throw err;
      }
    }).finally(() => viewInflight.delete(key));
    viewInflight.set(key, p);
    return p;
  }

  async function view(circle, method, params = [], fresh = false) {
    const key = `${circle}:${method}:${JSON.stringify(params)}`;
    const now = Date.now();
    const hit = st.viewCache.get(key);
    const curFp = st.circleFp.get(circle) || '';
    const ttl = num(st.cfg?.cache_ttl_ms, 30000);
    const fpMismatch = Boolean(curFp && hit && hit.fp && hit.fp !== curFp);
    const isArchived = st.shards.some((s) => s.circle === circle && s.meta?.archived);
    const immutableByFp = method !== 'get_meta' && isArchived && Boolean(curFp && hit && hit.fp === curFp);
    if (!fresh && hit && !fpMismatch && (immutableByFp || st.usingSnapshot || now - hit.ts < ttl)) return hit.val;
    if (!fresh && viewInflight.has(key)) return viewInflight.get(key);
    const useFresh = fresh || (method !== 'get_media' && Date.now() < (st.circleFreshUntil.get(circle) || 0));
    const p = runCircleViewQueued(circle, async () => {
      try {
        const rpcMeta = {};
        let r = await rpcCall('circle_view', [circle, method, params], { fresh: useFresh, meta: rpcMeta });
        if (method !== 'get_meta' && method !== 'get_media' && !useFresh) {
          const metaTs = st.circleMetaFetchedAt.get(circle) || 0;
          if (metaTs > 0 && rpcMeta.fetchedAt > 0 && rpcMeta.fetchedAt < metaTs) {
            r = await rpcCall('circle_view', [circle, method, params], { fresh: true, meta: rpcMeta });
          }
        }
        const raw = r && typeof r === 'object' && 'result' in r ? r.result : r;
        const val = typeof raw === 'string' ? JSON.parse(raw) : raw;
        let fp = st.circleFp.get(circle) || curFp;
        if (method === 'get_meta' && val && typeof val === 'object') {
          if (rpcMeta.fetchedAt > 0) st.circleMetaFetchedAt.set(circle, rpcMeta.fetchedAt);
          const nm = normMeta(val);
          const nextFp = metaFingerprint(nm);
          if (fp && nextFp && fp !== nextFp) evictCircleViews(circle);
          if (nextFp) { st.circleFp.set(circle, nextFp); fp = nextFp; }
        }
        st.viewCache.set(key, { ts: Date.now(), fp, val });
        scheduleSnapSave();
        return val;
      } catch (err) {
        if (!fresh && hit) {
          setTimeout(() => checkLiveUpdates(), 2500);
          return hit.val;
        }
        throw err;
      }
    }).finally(() => viewInflight.delete(key));
    viewInflight.set(key, p);
    return p;
  }

  async function findAccount(query, fresh = false) {
    const trimmed = String(query || '').trim();
    const key = trimmed.toLowerCase();
    if (!key) return null;
    const now = Date.now();
    const hit = st.acctCache.get(key);
    if (!fresh && hit && now - hit.ts < 300000) return hit.val;

    let canonical = null;
    let hadErr = false;
    if (CIRCLE_RE.test(trimmed)) {
      for (let i = st.shards.length - 1; i >= 0; i--) {
        try {
          const acc = await view(st.shards[i].circle, 'get_account', [trimmed], fresh);
          if (acc && acc.exists) { canonical = acc; break; }
        } catch (_) { hadErr = true; }
      }
    } else {
      for (let i = 0; i < st.shards.length; i++) {
        try {
          const acc = await view(st.shards[i].circle, 'get_account', [trimmed], fresh);
          if (acc && acc.exists && CIRCLE_RE.test(acc.poster || '')) {
            canonical = acc;
            for (let j = st.shards.length - 1; j > i; j--) {
              try {
                const newer = await view(st.shards[j].circle, 'get_account', [acc.poster], fresh);
                if (newer && newer.exists && newer.poster === acc.poster && newer.vault) {
                  canonical = newer;
                  break;
                }
              } catch (_) {}
            }
            break;
          }
        } catch (_) { hadErr = true; }
      }
    }
    if (canonical || !hadErr) st.acctCache.set(key, { ts: now, val: canonical });
    return canonical;
  }

  async function fetchTxDetail(hash) {
    if (!hash) return null;
    if (st.txDetailCache.has(hash)) return st.txDetailCache.get(hash);
    const full = await rpcCall('octra_transaction', [hash]).catch(() => null);
    if (full && full.status === 'confirmed') {
      const compact = {
        status: full.status,
        op_type: full.op_type,
        from: full.from,
        to: full.to,
        amount_raw: full.amount_raw
      };
      st.txDetailCache.set(hash, compact);
      saveTxCache();
      return compact;
    }
    return full;
  }

  async function scanMyFundingCandidates(addr) {
    if (!CIRCLE_RE.test(addr || '')) return [];
    const acctInfo = await rpcCall('octra_account', [addr, 30]);
    const shardSet = new Set(st.shards.map((s) => s.circle));
    const txs = [...(acctInfo?.recent_txs || [])].sort((a, b) => num(b.epoch) - num(a.epoch));
    const seen = new Set();
    const out = [];
    const minRaw = 10n ** BigInt(Math.max(0, num(st.cfg?.unit_decimals, 6)));
    for (const t of txs) {
      const full = await fetchTxDetail(t.hash);
      if (!full || full.status !== 'confirmed' || full.op_type !== 'standard' || full.to !== addr) continue;
      if (!CIRCLE_RE.test(full.from || '') || full.from === addr || shardSet.has(full.from)) continue;
      const amt = BigInt(bigStr(full.amount_raw));
      if (amt >= minRaw && !seen.has(full.from)) {
        seen.add(full.from);
        const bal = await fetchBalance(full.from).catch(() => null);
        out.push({
          addr: full.from,
          txHash: t.hash,
          amountRaw: amt,
          balRaw: bal ? bal.raw : 0n
        });
      }
    }
    return out;
  }

  async function checkHandleCollision(rawName, ownerAddr) {
    const name = String(rawName || '').trim();
    if (!name) return null;
    const folded = foldConfusables(name);
    const cleanFold = folded.replace(/[^a-zA-Z0-9_-]+/g, '');
    const leetL = cleanFold.toLowerCase().replace(/0/g, 'o').replace(/1/g, 'l').replace(/3/g, 'e').replace(/4/g, 'a').replace(/5/g, 's').replace(/7/g, 't');
    const leetI = cleanFold.toLowerCase().replace(/0/g, 'o').replace(/1/g, 'i').replace(/3/g, 'e').replace(/4/g, 'a').replace(/5/g, 's').replace(/7/g, 't');
    const candidates = new Set();
    for (const c of [name, folded, cleanFold, leetL, leetI]) {
      if (c && HANDLE_RE.test(c)) candidates.add(c.toLowerCase());
    }
    for (const cand of candidates) {
      const acc = await findAccount(cand).catch(() => null);
      if (acc && acc.exists && acc.poster && acc.poster !== ownerAddr) {
        return acc.handle || cand;
      }
    }
    return null;
  }

  async function resolveSafeAuthorLabel(addr, rawName, ownHandle = '') {
    const handle = str(ownHandle).trim();
    const raw = str(rawName).trim();
    if (handle) {
      if (!raw || raw.toLowerCase() === handle.toLowerCase() || isReservedName(raw)) return `@${handle}`;
      const col = await checkHandleCollision(raw, addr);
      return col ? `@${handle}` : `@${handle} (${raw})`;
    }
    if (raw) {
      if (isReservedName(raw)) return shortAddr(addr);
      const col = await checkHandleCollision(raw, addr);
      if (col) return shortAddr(addr);
      return raw;
    }
    return shortAddr(addr);
  }

  async function verifyFundingProof(acc) {
    if (!acc || !acc.exists || !CIRCLE_RE.test(acc.main_addr || '') || !acc.proof_tx) return false;
    if (acc.main_addr === acc.poster) return false;
    const key = `${acc.poster}:${acc.main_addr}:${acc.proof_tx}`;
    if (st.txProofCache.has(key)) return st.txProofCache.get(key);
    try {
      const tx = await fetchTxDetail(acc.proof_tx);
      if (!tx || !tx.status) return null;
      const minRaw = 10n ** BigInt(Math.max(0, num(st.cfg?.unit_decimals, 6)));
      const shardSet = new Set(st.shards.map((s) => s.circle));
      const ok = Boolean(
        tx.status === 'confirmed' &&
        tx.op_type === 'standard' &&
        tx.from === acc.main_addr &&
        tx.to === acc.poster &&
        !shardSet.has(tx.from) &&
        BigInt(bigStr(tx.amount_raw)) >= minRaw
      );
      if (tx.status === 'confirmed') st.txProofCache.set(key, ok);
      return ok;
    } catch (_) {
      return null;
    }
  }

  async function fetchBalance(addr, fresh = false) {
    if (!CIRCLE_RE.test(addr || '')) return null;
    const now = Date.now();
    const hit = st.balCache.get(addr);
    if (!fresh && hit && now - hit.ts < 60000) return hit.val;
    try {
      const r = await rpcCall('octra_balance', [addr], { fresh });
      if (!r || typeof r !== 'object') return !fresh && hit ? hit.val : null;
      const rawStr = typeof r.balance_raw === 'string' || typeof r.balance_raw === 'number'
        ? String(r.balance_raw).trim() : '';
      if (!/^\d+$/.test(rawStr)) return !fresh && hit ? hit.val : null;
      const val = {
        raw: BigInt(rawStr),
        nonce: Math.max(num(r.nonce), num(r.pending_nonce))
      };
      st.balCache.set(addr, { ts: now, val });
      return val;
    } catch (err) {
      if (err?.rpcCode === 100 || /sender not found|account not found/i.test(err?.message || '')) {
        const zero = { raw: 0n, nonce: 0 };
        st.balCache.set(addr, { ts: now, val: zero });
        return zero;
      }
      return !fresh && hit ? hit.val : null;
    }
  }

  async function resolveHolderInfo(addr, fresh = false, includeFunders = true) {
    const prev = st.holderCache.get(addr) || null;
    const [bal, acc] = await Promise.all([fetchBalance(addr, fresh), includeFunders ? findAccount(addr, fresh) : Promise.resolve(null)]);
    let complete = bal !== null;
    let totalRaw = bal ? bal.raw : 0n;
    const funders = [];
    if (includeFunders && acc && acc.exists && acc.main_addr && acc.proof_tx && acc.main_addr !== addr) {
      const proof = await verifyFundingProof(acc);
      if (proof === null) {
        complete = false;
      } else if (proof === true) {
        const mBal = await fetchBalance(acc.main_addr, fresh);
        if (mBal === null) {
          complete = false;
        } else {
          totalRaw += mBal.raw;
          funders.push({ addr: acc.main_addr, raw: mBal.raw, proofTx: acc.proof_tx });
        }
      }
    }
    if (!complete && !fresh && prev) {
      return {
        totalRaw: BigInt(prev.totalRaw),
        posterRaw: BigInt(prev.posterRaw),
        hasFunders: prev.hasFunders,
        mainAddr: prev.mainAddr,
        proofTx: '',
        funders: prev.mainAddr ? [{ addr: prev.mainAddr, raw: BigInt(prev.totalRaw) > BigInt(prev.posterRaw) ? BigInt(prev.totalRaw) - BigInt(prev.posterRaw) : 0n, proofTx: '' }] : [],
        handle: prev.handle || str(acc?.handle),
        complete: false
      };
    }
    const handle = str(acc?.handle) || prev?.handle || '';
    if (complete) {
      st.holderCache.set(addr, {
        totalRaw: totalRaw.toString(),
        posterRaw: (bal ? bal.raw : 0n).toString(),
        hasFunders: funders.length > 0,
        mainAddr: funders[0]?.addr || '',
        handle,
        safeName: prev?.safeName || (handle ? `@${handle}` : ''),
        ts: Date.now()
      });
      scheduleSnapSave();
    }
    return {
      totalRaw,
      posterRaw: bal ? bal.raw : 0n,
      hasFunders: funders.length > 0,
      mainAddr: funders[0]?.addr || '',
      proofTx: funders[0]?.proofTx || '',
      funders,
      handle,
      complete
    };
  }

  const avatarPathCache = new Map();

  function hashAvatarSeed(addr) {
    const s = String(addr || '').trim();
    let h1 = 0x811c9dc5 >>> 0;
    let h2 = 0x9e3779b9 >>> 0;
    for (let i = 0; i < s.length; i++) {
      const c = s.charCodeAt(i);
      h1 ^= c;
      h1 = Math.imul(h1, 0x01000193) >>> 0;
      h2 ^= (c + i) & 0xff;
      h2 = Math.imul(h2, 0x85ebca6b) >>> 0;
    }
    h1 ^= h1 >>> 16; h1 = Math.imul(h1, 0x85ebca6b) >>> 0; h1 ^= h1 >>> 13;
    h2 ^= h2 >>> 16; h2 = Math.imul(h2, 0xc2b2ae35) >>> 0; h2 ^= h2 >>> 13;
    return [h1 >>> 0, h2 >>> 0];
  }

  function avatarPathFor(addr) {
    const key = String(addr || '').trim();
    if (!key) return '';
    if (avatarPathCache.has(key)) return avatarPathCache.get(key);
    let [h1, h2] = hashAvatarSeed(key);
    let bits = h1 & 0x7fff;
    const scoreBits = (b) => {
      let pop = 0;
      let rows = 0;
      for (let y = 0; y < 5; y++) {
        const row = (b >> (y * 3)) & 7;
        if (row) rows++;
        if (row & 1) pop++;
        if (row & 2) pop++;
        if (row & 4) pop++;
      }
      return { pop, rows };
    };
    for (let step = 0; step < 6; step++) {
      const sc = scoreBits(bits);
      if (sc.pop >= 5 && sc.pop <= 10 && sc.rows >= 4) break;
      h1 = Math.imul(h1 ^ (h2 + step * 0x9e3779b9), 0x85ebca6b) >>> 0;
      h2 = Math.imul(h2 ^ (h1 >>> 13), 0xc2b2ae35) >>> 0;
      bits = h1 & 0x7fff;
    }
    const sc = scoreBits(bits);
    if (sc.pop < 4) bits |= 0x2a54;
    if (sc.pop > 11) bits &= 0x55ab;
    let d = '';
    for (let y = 0; y < 5; y++) {
      for (let x = 0; x < 5; x++) {
        const mx = x < 3 ? x : 4 - x;
        if ((bits >> (y * 3 + mx)) & 1) {
          d += `M${x + 1} ${y + 1}h1v1h-1z`;
        }
      }
    }
    avatarPathCache.set(key, d);
    return d;
  }

  function renderAvatarHtml(addr, size = 'md') {
    if (!CIRCLE_RE.test(addr || '')) return '';
    const d = avatarPathFor(addr);
    const cls = size === 'xs' ? 'avatar avatar-xs' : (size === 'sm' ? 'avatar avatar-sm' : 'avatar avatar-md');
    return `<svg class="${cls}" viewBox="0 0 7 7" shape-rendering="crispEdges" aria-hidden="true"><rect width="7" height="7" fill="#ffffff"/><path d="${d}" fill="#0000db"/></svg>`;
  }

  function oracleConfig() {
    const o = st.cfg?.price_oracle;
    if (!o || typeof o !== 'object' || !CIRCLE_RE.test(o.program || '')) return null;
    return {
      program: o.program,
      pair: str(o.pair || 'oct-usd'),
      ttl: Math.max(1, Math.min(60, num(o.ttl, 60))),
      decimals: Math.max(0, Math.min(18, num(o.decimals, 8)))
    };
  }

  function currentUsdPrice() {
    const o = st.priceOracle;
    if (!o || !Number.isFinite(o.price) || o.price <= 0) return null;
    if (Date.now() - o.ts > 300000) return null;
    return o.price;
  }

  function fmtUsdAmount(usd) {
    if (!Number.isFinite(usd) || usd < 0) return '';
    if (usd === 0) return '$0.00';
    if (usd >= 1000) return `$${Math.round(usd).toLocaleString('en-US')}`;
    if (usd >= 0.01) return `$${usd.toFixed(2)}`;
    if (usd >= 0.001) return `$${usd.toFixed(3)}`;
    return '<$0.001';
  }

  function fmtRawUsd(raw, prefix = '≈ ') {
    const p = currentUsdPrice();
    if (!p) return '';
    const v = BigInt(raw || 0);
    const d = Math.max(0, num(st.cfg?.unit_decimals, 6));
    const units = Number(v) / (10 ** d);
    if (!Number.isFinite(units)) return '';
    return `${prefix}${fmtUsdAmount(units * p)}`;
  }

  function fmtUnitPrice() {
    const p = currentUsdPrice();
    if (!p) return '';
    return p >= 1 ? `$${p.toFixed(2)}` : `$${p.toFixed(4)}`;
  }

  function updateTipHint(node, cur, unit) {
    const micro = cur ? parseUnitRaw(cur) : null;
    let nextTxt = '';
    if (micro && BigInt(micro) > 0n) {
      const txt = fmtRawUsd(micro);
      nextTxt = txt ? `${fmtUnit(micro, true)} ${txt}` : '';
    } else {
      const up = fmtUnitPrice();
      nextTxt = up ? `1 ${unit} ≈ ${up} (onchain oracle)` : '';
    }
    node.textContent = nextTxt;
    node.classList.toggle('hidden', !nextTxt);
  }

  function updateOracleDom() {
    const o = oracleConfig();
    const el = $('oracle-price');
    if (el) {
      const p = fmtUnitPrice();
      if (p && o) {
        el.innerHTML = `<span class="stats-sep">|</span><span class="nowrap">${esc(unitLabel())} ${esc(p)}</span>`;
        el.classList.remove('hidden');
        el.title = `live onchain ${o.pair} oracle (${shortAddr(o.program)})`;
      } else {
        el.textContent = '';
        el.classList.add('hidden');
        el.removeAttribute('title');
      }
    }
    for (const node of document.querySelectorAll('[data-usd-raw]')) {
      const raw = node.getAttribute('data-usd-raw') || '0';
      const txt = fmtRawUsd(raw);
      const mode = node.getAttribute('data-usd-mode') || '';
      if (mode === 'parens') {
        node.textContent = txt ? (node.hasAttribute('data-usd-nospace') ? `(${txt})` : ` (${txt})`) : '';
        node.classList.toggle('hidden', !txt);
      } else if (mode === 'title') {
        const base = node.getAttribute('data-title-base') || '';
        node.title = txt ? `${base}${base ? ' | ' : ''}${txt} (onchain oracle)` : base;
      } else {
        node.textContent = txt;
        node.classList.toggle('hidden', !txt);
      }
    }
    for (const node of document.querySelectorAll('[data-tip-usd-hint]')) {
      const box = node.closest('[data-tip-box]');
      const inp = box?.querySelector('[data-tip-custom]');
      updateTipHint(node, inp?.value.trim() || '', unitLabel());
    }
  }

  async function refreshOraclePrice(force = false) {
    const o = oracleConfig();
    if (!o) return null;
    const now = Date.now();
    if (!force && now - st.priceOracleAttemptTs < 55000) return st.priceOracle;
    st.priceOracleAttemptTs = now;
    try {
      const res = await rpcCall('octra_programCall', [o.program, 'get_price', [o.pair, o.ttl]], { maxAttempts: 2 });
      const rawStr = typeof res?.result === 'string' || typeof res?.result === 'number' ? String(res.result).trim() : '';
      if (/^\d+$/.test(rawStr)) {
        const raw = BigInt(rawStr);
        const price = Number(raw) / (10 ** o.decimals);
        if (Number.isFinite(price) && price > 0) {
          st.priceOracle = { raw: rawStr, price, ts: now, program: o.program, pair: o.pair };
          updateOracleDom();
          scheduleSnapSave();
          return st.priceOracle;
        }
      }
    } catch (_) {}
    if (st.priceOracle && now - st.priceOracle.ts > 300000) {
      st.priceOracle = null;
      updateOracleDom();
    }
    return st.priceOracle;
  }

  function renderWeightBadgeHtml(addr, prefix = 'weight: ') {
    const cached = CIRCLE_RE.test(addr || '') ? st.holderCache.get(addr) : null;
    const prefAttr = prefix ? ` data-bal-prefix="${esc(prefix)}"` : '';
    if (cached && typeof cached.totalRaw === 'string' && /^\d+$/.test(cached.totalRaw)) {
      const txt = `${lowerText(prefix)}${fmtUnit(BigInt(cached.totalRaw), true)}`;
      const baseTitle = cached.hasFunders && cached.mainAddr
        ? `holder weight (forum wallet + linked wallet ${shortAddr(cached.mainAddr)})`
        : 'holder weight';
      const usd = fmtRawUsd(cached.totalRaw);
      const title = usd ? `${baseTitle} | ${usd} (onchain oracle)` : baseTitle;
      return `<span class="badge bal" data-bal="${esc(addr)}"${prefAttr} data-usd-raw="${esc(cached.totalRaw)}" data-usd-mode="title" data-title-base="${esc(baseTitle)}" title="${esc(title)}">${esc(txt)}</span>`;
    }
    const ph = `${lowerText(prefix)}0.00 ${unitLabel()}`;
    return `<span class="badge bal bal-placeholder" data-bal="${esc(addr)}"${prefAttr} aria-hidden="true">${esc(ph)}</span>`;
  }

  function getCachedBio(addr) {
    return CIRCLE_RE.test(addr || '') ? str(st.bioCache.get(addr)) : '';
  }

  function renderAuthorBioHtml(addr) {
    const bio = getCachedBio(addr);
    return `<div class="author-bio${bio ? '' : ' hidden'}" data-author-bio="${esc(addr)}">${esc(bio)}</div>`;
  }

  function applyBioDom(rootEl, addr, bio) {
    const clean = lowerText(str(bio).trim());
    for (const el of rootEl.querySelectorAll(`[data-author-bio="${addr}"]`)) {
      el.textContent = clean;
      el.classList.toggle('hidden', !clean);
    }
  }

  function hydrateListing(app, directory, batch, gen) {
    directory.then(() => hydrateAuthors(app, null, gen)).catch(() => {});
    if (batch) hydrateLastReplies(app, batch, gen).catch(() => {});
  }

  function hydratePostAuthors(app, circle, gen) {
    ensureUserDir(circle).then(() => {
      if (!isGen(gen)) return;
      hydrateBios(app, circle, gen).catch(() => {});
      hydrateAuthors(app, null, gen).catch(() => {});
    }).catch(() => {
      if (isGen(gen)) hydrateBios(app, circle, gen).catch(() => {});
    });
  }

  async function hydrateBios(rootEl, circle, gen = navGen) {
    if (!rootEl || !CIRCLE_RE.test(circle || '') || !isGen(gen)) return;
    const nodes = rootEl.querySelectorAll('[data-author-bio]');
    const missing = new Set();
    for (const n of nodes) {
      const a = n.getAttribute('data-author-bio') || '';
      if (!CIRCLE_RE.test(a)) continue;
      if (st.bioCache.has(a)) {
        applyBioDom(rootEl, a, st.bioCache.get(a));
      } else {
        missing.add(a);
      }
    }
    if (!missing.size) return;
    let changed = false;
    const list = Array.from(missing);
    for (let i = 0; i < list.length; i += 4) {
      if (!isGen(gen)) return;
      await Promise.all(list.slice(i, i + 4).map(async (addr) => {
        try {
          const u = normUser(await view(circle, 'get_user', [addr]));
          if (!u) return;
          const bio = u.exists ? str(u.bio).trim() : '';
          st.bioCache.set(addr, bio);
          changed = true;
          if (isGen(gen)) applyBioDom(rootEl, addr, bio);
        } catch (_) {}
      }));
    }
    if (changed) scheduleSnapSave();
  }

  function renderAuthorLabelSync(addr, rawName, withShort = false) {
    const valid = CIRCLE_RE.test(addr || '');
    const cached = valid ? st.holderCache.get(addr) : null;
    const dirHandle = valid ? str(st.handleCache.get(addr)) : '';
    const handle = cached?.handle || dirHandle;
    const label = cached?.safeName || (handle ? `@${handle}` : str(rawName));
    if (withShort) {
      const name = !handle && !cached?.safeName && HANDLE_RE.test(label) ? `<span class="pending-handle">${esc(label)}</span>` : esc(label);
      return label
        ? `${name}<span class="addr-parens"> <span class="mono nowrap">(${esc(shortAddr(addr))})</span></span>`
        : `<span class="mono nowrap">${esc(shortAddr(addr))}</span>`;
    }
    return label ? esc(label) : `<span class="mono nowrap">${esc(shortAddr(addr))}</span>`;
  }

  async function hydrateAuthors(rootEl, infoMap = null, gen = navGen) {
    if (!rootEl || !isGen(gen)) return;
    const nodes = Array.from(rootEl.querySelectorAll('[data-author-id]'));
    if (!nodes.length) return;
    const addrs = [...new Set(nodes.map((n) => n.getAttribute('data-author-id')).filter((a) => CIRCLE_RE.test(a)))];
    const resolved = new Map();
    for (let i = 0; i < addrs.length; i += 6) {
      if (!isGen(gen)) return;
      await Promise.all(addrs.slice(i, i + 6).map(async (addr) => {
        let handle = infoMap?.get(addr)?.handle;
        if (handle === undefined) {
          const cached = st.holderCache.get(addr);
          const dirH = str(st.handleCache.get(addr));
          if (cached && cached.handle) {
            handle = cached.handle;
          } else if (dirH) {
            handle = dirH;
          } else {
            const acc = await findAccount(addr).catch(() => null);
            handle = str(acc?.handle);
          }
        }
        if (!isGen(gen)) return;
        const matching = nodes.filter((el) => el.isConnected && el.getAttribute('data-author-id') === addr);
        for (const el of matching) {
          const raw = el.getAttribute('data-author-raw') || '';
          const safe = await resolveSafeAuthorLabel(addr, raw, handle);
          resolved.set(`${addr}:${raw}`, safe);
          const h = st.holderCache.get(addr);
          if (h && safe && h.safeName !== safe) {
            h.safeName = safe;
            scheduleSnapSave();
          }
        }
      }));
    }
    if (!isGen(gen)) return;
    for (const el of nodes) {
      if (!el.isConnected) continue;
      const addr = el.getAttribute('data-author-id') || '';
      const raw = el.getAttribute('data-author-raw') || '';
      const safe = resolved.get(`${addr}:${raw}`);
      if (!safe) continue;
      if (el.getAttribute('data-author-short') === '1') {
        const want = `${esc(safe)}<span class="addr-parens"> <span class="mono nowrap">(${esc(shortAddr(addr))})</span></span>`;
        if (el.innerHTML !== want) el.innerHTML = want;
      } else if (el.textContent !== safe) {
        el.textContent = safe;
      }
    }
  }

  async function hydrateBalances(rootEl, includeFunders = true, gen = navGen) {
    if (!rootEl || !isGen(gen)) return;
    const balNodes = Array.from(rootEl.querySelectorAll('[data-bal]'));
    const addrs = [...new Set(balNodes.map((n) => n.dataset.bal).filter((a) => CIRCLE_RE.test(a)))];
    const infoMap = new Map();
    const applyChunk = (chunkSet) => {
      if (!isGen(gen)) return;
      for (const el of balNodes) {
        if (!el.isConnected) continue;
        const addr = el.getAttribute('data-bal') || '';
        if (!chunkSet.has(addr)) continue;
        const info = infoMap.get(addr);
        if (!info) continue;
        if (!info.complete && !st.holderCache.has(addr)) continue;
        const pref = el.getAttribute('data-bal-prefix') || '';
        const nextText = `${lowerText(pref)}${fmtUnit(info.totalRaw, true)}`;
        const baseTitle = info.hasFunders && info.mainAddr
          ? `holder weight (forum wallet + linked wallet ${shortAddr(info.mainAddr)})`
          : 'holder weight';
        const rawStr = info.totalRaw.toString();
        const usd = fmtRawUsd(rawStr);
        const nextTitle = usd ? `${baseTitle} | ${usd} (onchain oracle)` : baseTitle;
        el.setAttribute('data-usd-raw', rawStr);
        el.setAttribute('data-usd-mode', 'title');
        el.setAttribute('data-title-base', baseTitle);
        if (el.textContent !== nextText) el.textContent = nextText;
        if (el.title !== nextTitle) el.title = nextTitle;
        el.classList.remove('hidden', 'bal-placeholder');
        el.removeAttribute('aria-hidden');
      }
    };
    for (let i = 0; i < addrs.length; i += 4) {
      if (!isGen(gen)) return;
      const chunk = addrs.slice(i, i + 4);
      await Promise.all(chunk.map(async (addr) => {
        const info = await resolveHolderInfo(addr, false, includeFunders);
        infoMap.set(addr, info);
      }));
      applyChunk(new Set(chunk));
    }
    if (!isGen(gen)) return;
    await hydrateAuthors(rootEl, infoMap, gen);
  }

  const ROLE_STORE_KEY = 'octra_forum_role_v1';
  let roleScope = null;

  function restoreRole() {
    const scope = st.account.signedIn && st.active ? `${st.active.circle}:${st.account.address}` : '';
    if (scope === roleScope) return false;
    roleScope = scope;
    st.userRole = 0;
    try {
      const hit = JSON.parse(sessionStorage.getItem(ROLE_STORE_KEY) || 'null');
      if (scope && hit?.scope === scope && [1, 2].includes(hit.role)) st.userRole = hit.role;
      else sessionStorage.removeItem(ROLE_STORE_KEY);
    } catch (_) {}
    return true;
  }

  async function refreshRole() {
    restoreRole();
    const scope = roleScope;
    if (!scope) return;
    const account = st.account;
    const u = normUser(await view(st.active.circle, 'get_user', [account.address], true).catch(() => null));
    if (scope !== roleScope || account !== st.account) return;
    st.userRole = u?.addr === account.address ? u.role : 0;
    try {
      if (st.userRole) sessionStorage.setItem(ROLE_STORE_KEY, JSON.stringify({ scope, role: st.userRole }));
      else sessionStorage.removeItem(ROLE_STORE_KEY);
    } catch (_) {}
  }

  async function refreshAccountContext(background = false) {
    const role = refreshRole();
    const details = refreshAccountDetails();
    if (background) {
      details.catch(() => {});
      return role;
    }
    await Promise.all([role, details]);
  }

  async function refreshAccountDetails() {
    const account = st.account;
    account.mainAddr = '';
    account.proofTx = '';
    account.verifiedMain = false;
    if (account.signedIn && st.active) {
      const acc = await findAccount(account.address, true).catch(() => null);
      if (account !== st.account) return;
      if (acc && acc.exists) {
        account.handle = str(acc.handle) || account.handle;
        account.mainAddr = str(acc.main_addr);
        account.proofTx = str(acc.proof_tx);
        account.verifiedMain = await verifyFundingProof(acc);
      }
      getRuntimeVersion().then(() => resolveFee('circle_call', 10000)).catch(() => {});
    }
    if (account === st.account) await updateHeaderButton();
  }

  async function updateHeaderButton() {
    const btn = $('wallet-btn');
    if (!st.account.signedIn) {
      btn.textContent = 'sign in / register';
      btn.classList.remove('connected');
      btn.removeAttribute('title');
      return;
    }
    btn.classList.add('connected');
    const account = st.account;
    const bal = await fetchBalance(account.address);
    if (account !== st.account) return;
    const label = st.account.handle ? `@${st.account.handle}` : shortAddr(st.account.address);
    const balStr = fmtUnit(bal ? bal.raw : 0n, true);
    btn.innerHTML = `<span class="acct-btn-name">${esc(label)}</span><span class="acct-btn-sep">|</span><span class="acct-btn-bal">${esc(balStr)}</span>`;
    btn.title = `${label} (${balStr}), forum wallet spendable balance (open account for weight, top-up, and withdrawals)`;
  }

  function flashBanner(id, text, kind = '') {
    const el = $(id);
    if (!el) return;
    const sticky = id === 'tx-banner' ? ' sticky-banner' : '';
    if (!text) { el.className = `banner${sticky} hidden`; el.textContent = ''; return; }
    el.className = `banner${sticky}${kind ? ` ${kind}` : ''}`;
    el.textContent = lowerText(text);
  }

  function getModalFocusables(modal) {
    if (!modal) return [];
    const sel = 'a[href], button:not([disabled]), input:not([disabled]):not([type="hidden"]), select:not([disabled]), textarea:not([disabled]), summary, [tabindex]:not([tabindex="-1"])';
    return Array.from(modal.querySelectorAll(sel)).filter((el) => {
      if (el.hidden || el.closest('[hidden], .hidden')) return false;
      const closedDet = el.closest('details:not([open])');
      if (closedDet && !(el.tagName === 'SUMMARY' && el.parentElement === closedDet)) return false;
      if (el.getClientRects().length === 0) return false;
      const cs = getComputedStyle(el);
      return cs.display !== 'none' && cs.visibility !== 'hidden';
    });
  }

  function focusModalContent(modal, preferBody = true) {
    if (!modal || modal.classList.contains('hidden')) return;
    if (preferBody) {
      const bodyEl = modal.querySelector('.modal-body');
      const bodyFocusables = getModalFocusables(bodyEl);
      if (bodyFocusables.length) {
        const pref = bodyFocusables.find((el) => /^(INPUT|TEXTAREA|SELECT)$/.test(el.tagName)) || bodyFocusables[0];
        pref.focus({ preventScroll: true });
        return;
      }
    }
    const all = getModalFocusables(modal);
    if (all.length) {
      all[0].focus({ preventScroll: true });
      return;
    }
    modal.querySelector('.modal-card')?.focus({ preventScroll: true });
  }

  function bindModalKeys() {
    if (modalKeysBound) return;
    modalKeysBound = true;
    document.addEventListener('keydown', (e) => {
      if (!modalStack.length) return;
      const top = modalStack[modalStack.length - 1];
      if (!top || top.el.classList.contains('hidden')) return;
      if (e.key === 'Escape') {
        e.preventDefault();
        e.stopPropagation();
        top.onClose();
        return;
      }
      if (e.key === 'Tab') {
        e.preventDefault();
        const focusables = getModalFocusables(top.el);
        if (!focusables.length) {
          top.el.querySelector('.modal-card')?.focus({ preventScroll: true });
          return;
        }
        const idx = focusables.indexOf(document.activeElement);
        const nextIdx = idx < 0
          ? (e.shiftKey ? focusables.length - 1 : 0)
          : (idx + (e.shiftKey ? -1 : 1) + focusables.length) % focusables.length;
        focusables[nextIdx].focus({ preventScroll: true });
      }
    }, true);
  }

  function activateModal(modal, onClose, openerEl = null) {
    bindModalKeys();
    const existing = modalStack.findIndex((m) => m.el === modal);
    if (existing >= 0) {
      modalStack[existing].onClose = onClose;
    } else {
      const opener = (openerEl instanceof HTMLElement ? openerEl : null)
        || (document.activeElement instanceof HTMLElement ? document.activeElement : null);
      modalStack.push({ el: modal, opener, onClose });
    }
    modal.classList.remove('hidden');
    document.body.classList.add('modal-open');
    document.querySelector('.wrap')?.setAttribute('inert', '');
    focusModalContent(modal, true);
  }

  function deactivateModal(modal) {
    const idx = modalStack.findIndex((m) => m.el === modal);
    const entry = idx >= 0 ? modalStack.splice(idx, 1)[0] : null;
    modal.classList.add('hidden');
    if (!modalStack.length) {
      document.body.classList.remove('modal-open');
      document.querySelector('.wrap')?.removeAttribute('inert');
    }
    if (entry?.opener && entry.opener.isConnected) {
      entry.opener.focus({ preventScroll: true });
    }
  }

  function openConfirmModal(title, lines, okLabel = 'confirm') {
    return new Promise((resolve) => {
      const modal = $('confirm-modal');
      $('cm-title').textContent = lowerText(title);
      const body = $('cm-body');
      body.innerHTML = `
        <div class="code-box">${lines.map((l) => esc(lowerText(l))).join('\n')}</div>
        <div class="form-row">
          <button type="button" id="cm-ok" class="btn btn-primary">${esc(lowerText(okLabel))}</button>
          <button type="button" id="cm-cancel" class="btn">cancel</button>
        </div>`;
      let done = false;
      const finish = (v) => {
        if (done) return;
        done = true;
        deactivateModal(modal);
        $('cm-close').onclick = null;
        modal.onclick = null;
        resolve(v);
      };
      activateModal(modal, () => finish(false));
      $('cm-ok').onclick = () => finish(true);
      $('cm-cancel').onclick = () => finish(false);
      $('cm-close').onclick = () => finish(false);
      modal.onclick = (e) => { if (e.target === modal) finish(false); };
    });
  }

  function formatTimestamp(ts) {
    const s = String(ts);
    return /[.eE]/.test(s) ? s : `${s}.0`;
  }

  function canonicalTx(tx) {
    let s = `{"from":${JSON.stringify(tx.from)},"to_":${JSON.stringify(tx.to_)},"amount":${JSON.stringify(tx.amount)},"nonce":${tx.nonce},"ou":${JSON.stringify(tx.ou)},"timestamp":${formatTimestamp(tx.timestamp)},"op_type":${JSON.stringify(tx.op_type || 'standard')}`;
    if (tx.encrypted_data) s += `,"encrypted_data":${JSON.stringify(tx.encrypted_data)}`;
    if (tx.message) s += `,"message":${JSON.stringify(tx.message)}`;
    return s + '}';
  }

  function oce1Frame(fields) {
    const enc = new TextEncoder();
    const parts = fields.map((f) => enc.encode(String(f)));
    const total = parts.reduce((a, b) => a + 4 + b.length, 0);
    const out = new Uint8Array(total);
    const dv = new DataView(out.buffer);
    let off = 0;
    for (const p of parts) {
      dv.setUint32(off, p.length, false);
      off += 4;
      out.set(p, off);
      off += p.length;
    }
    return out;
  }

  function txSigningPayload(tx, runtime) {
    const body = canonicalTx(tx);
    if (runtime?.tx_signing?.mode !== 'opening') {
      return new TextEncoder().encode(body);
    }
    const chain = str(runtime.chain_id);
    const domain = str(runtime.tx_signing.domain) || chain;
    if (!chain || !domain) throw new Error('RPC runtimeVersion is missing chain_id or signing domain.');
    const op = tx.op_type || 'standard';
    const isCircle = op === 'deploy_circle' || op.startsWith('circle_');
    if (isCircle) return oce1Frame(['octra:transaction:circle', chain, domain, body]);
    if (chain === domain) return oce1Frame(['octra:transaction:network', chain, body]);
    return oce1Frame(['octra:transaction:scope', chain, domain, body]);
  }

  let runtimeCache = { ts: 0, val: null };
  const feeCache = new Map();
  async function getRuntimeVersion(fresh = false) {
    const now = Date.now();
    if (!fresh && runtimeCache.val && now - runtimeCache.ts < 300000) return runtimeCache.val;
    const rt = await rpcCall('octra_runtimeVersion', []);
    if (!rt || typeof rt !== 'object') throw new Error('Unable to read RPC runtimeVersion.');
    runtimeCache = { ts: now, val: rt };
    return rt;
  }

  function estimateCircleCallWork(method, meta = null, payloadBytes = 0) {
    const m = meta || st.active?.meta || null;
    const e = BigInt(Math.max(0, num(m?.kv_entries)));
    const b = BigInt(Math.max(0, num(m?.kv_bytes)));
    const p = BigInt(Math.max(0, num(payloadBytes)));
    const fn = String(method || '');
    let base;
    let floor;
    if (fn === 'tip') {
      base = 1200000n + e * 8500n + (b * 7n) / 2n + p * 4n;
      floor = 3000000n;
    } else if (fn === 'sweep') {
      base = 1050000n + e * 5500n + (b * 5n) / 2n + p * 4n;
      floor = 2500000n;
    } else if (fn === 'spawn_next') {
      base = 2000000n + e * 3000n + b * 2n + p * 8n;
      floor = 4000000n;
    } else if (fn === 'put_media') {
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

  async function resolveFee(opType, fallbackOu, wireLen = 0, fresh = false, callCtx = null) {
    const rt = await getRuntimeVersion();
    const workNeed = opType === 'circle_call'
      ? estimateCircleCallWork(callCtx?.method, callCtx?.meta, callCtx?.payloadBytes || 0)
      : 0n;
    if (rt?.tx_signing?.mode !== 'opening') {
      if (opType === 'circle_call') {
        const fb = BigInt(bigStr(fallbackOu));
        const floor = (workNeed + 999n) / 1000n;
        return (fb > floor ? fb : floor).toString();
      }
      return String(fallbackOu);
    }
    const sized = opType === 'circle_asset_put' || opType === 'circle_asset_put_encrypted';
    const key = sized ? `${opType}:${Math.max(0, num(wireLen))}` : opType;
    const now = Date.now();
    const hit = feeCache.get(key);
    let q = (!fresh && hit && now - hit.ts < 60000) ? hit.val : null;
    if (!q) {
      const params = sized ? [opType, Math.max(0, num(wireLen))] : [opType];
      q = await rpcCall('octra_recommendedFee', params);
      if (!q || typeof q !== 'object') throw new Error(`Unable to fetch fee quote for ${opType}.`);
      feeCache.set(key, { ts: now, val: q });
    }
    const min = BigInt(bigStr(q.minimum));
    const rec = BigInt(bigStr(q.recommended || q.minimum));
    const lim = q.limit ? BigInt(bigStr(q.limit)) : 0n;
    let want = rec;
    if (opType === 'circle_call') {
      const wpr = q.work_per_raw ? BigInt(bigStr(q.work_per_raw)) : 1000n;
      const cap = q.work_cap ? BigInt(bigStr(q.work_cap)) : 0n;
      const cappedWork = cap > 0n && workNeed > cap ? cap : workNeed;
      const workFloor = wpr > 0n ? ((cappedWork + wpr - 1n) / wpr) : 2000n;
      if (want < workFloor) want = workFloor;
    } else if (opType === 'deploy_circle' || opType === 'circle_program_update') {
      const fb = BigInt(bigStr(fallbackOu));
      if (want < fb) want = fb;
      return (want < min ? min : want).toString();
    }
    if (want < min) want = min;
    if (lim > 0n && want > lim) want = lim;
    return want.toString();
  }

  async function waitTxConfirmed(txHash, opType = 'circle_call', waitBehind = null) {
    let lastTx = null;
    let headElapsed = 0;
    let totalElapsed = 0;
    let polls = 0;
    while (headElapsed < 90000 && totalElapsed < 360000) {
      const behind = typeof waitBehind === 'function' && waitBehind();
      if (behind) {
        await wait(250);
        totalElapsed += 250;
        continue;
      }
      if (polls === 0) {
        await wait(250);
        headElapsed += 250;
        totalElapsed += 250;
      }
      const targetCadence = headElapsed < 12000 ? 300 : (headElapsed < 30000 ? 600 : 1000);
      const t0 = Date.now();
      polls++;
      if (opType === 'circle_call') {
        const rcpt = await rpcCall('contract_receipt', [txHash]).catch(() => null);
        if (rcpt && typeof rcpt === 'object' && typeof rcpt.success === 'boolean') {
          if (rcpt.success === false) throw new Error(formatRpcError(rcpt.error, 'program execution failed'));
          return { tx: lastTx || { status: 'confirmed', epoch: rcpt.epoch }, receipt: rcpt };
        }
        if (headElapsed >= 2000 && polls % 6 === 0) {
          const tx = await rpcCall('octra_transaction', [txHash]).catch(() => null);
          if (tx && tx.status) lastTx = tx;
          if (tx && tx.status && tx.status !== 'pending' && tx.status !== 'confirmed') {
            throw new Error(formatRpcError(tx.error, `tx ${tx.status}`));
          }
        }
      } else {
        const tx = await rpcCall('octra_transaction', [txHash]).catch(() => null);
        if (tx && tx.status) lastTx = tx;
        if (tx && tx.status && tx.status !== 'pending') {
          if (tx.status !== 'confirmed') throw new Error(formatRpcError(tx.error, `tx ${tx.status}`));
          return { tx, receipt: null };
        }
      }
      const reqDur = Date.now() - t0;
      const sleepMs = Math.max(100, targetCadence - reqDur);
      await wait(sleepMs);
      headElapsed += reqDur + sleepMs;
      totalElapsed += reqDur + sleepMs;
    }
    if (opType === 'circle_call' && lastTx?.status === 'confirmed') {
      throw new Error(`Execution receipt unavailable for ${txHash.slice(0, 12)}... (confirmation status unknown, check transaction before retrying).`);
    }
    throw new Error(`Transaction ${txHash.slice(0, 12)}... is still pending confirmation.`);
  }

  function withSubmitLock(fn) {
    const run = st.submitChain.then(fn, fn);
    st.submitChain = run.catch(() => {});
    return run;
  }

  function isNonceError(errOrMsg) {
    const msg = typeof errOrMsg === 'string' ? errOrMsg : (errOrMsg?.message || '');
    return /nonce too low|already used|duplicate nonce|invalid nonce/i.test(msg);
  }

  function nextBaseNonce(addr, rpcBal) {
    const rpcN = rpcBal ? rpcBal.nonce : 0;
    const prev = st.localNonce.get(addr);
    if (prev && (hasActiveStage() || Date.now() - prev.ts < 120000)) return Math.max(rpcN, prev.nonce);
    return rpcN;
  }

  function noteAcceptedNonce(addr, nonce) {
    const n = num(nonce);
    if (n <= 0) return;
    const prev = st.localNonce.get(addr);
    const next = prev ? Math.max(prev.nonce, n) : n;
    st.localNonce.set(addr, { nonce: next, ts: Date.now() });
  }

  function hasActiveStage() {
    return st.stageItems.some((x) => x.status === 'queued' || x.status === 'submitting' || x.status === 'staged');
  }

  function isTxBusy() {
    return st.directTxBusy > 0 || hasActiveStage();
  }

  function pendingStageSpendRaw(addr, excludeIds = null) {
    let sum = 0n;
    for (const x of st.stageItems) {
      if (x.addr !== addr) continue;
      if (excludeIds && excludeIds.has(x.id)) continue;
      if (x.status === 'queued' || x.status === 'submitting' || x.status === 'staged') {
        sum += BigInt(bigStr(x.spendRaw));
      }
    }
    return sum;
  }

  async function buildSignedEnv(signer, spec, nonce, tsMs, rt, useOu) {
    const tx = {
      from: signer.address,
      to_: spec.to,
      amount: String(spec.amountRaw),
      nonce,
      ou: String(useOu),
      timestamp: (tsMs % 1000 === 0 ? tsMs + 1 : tsMs) / 1000,
      op_type: spec.opType
    };
    if (spec.encryptedData) tx.encrypted_data = spec.encryptedData;
    if (spec.message) tx.message = spec.message;
    const sigBuf = new Uint8Array(await crypto.subtle.sign('Ed25519', signer.cryptoKey, txSigningPayload(tx, rt)));
    return { ...tx, signature: bytesToB64(sigBuf), public_key: signer.pubB64 };
  }

  async function submitSignedTx(signer, to, amountRaw, ou, opType, encryptedData = null, message = null, nonceOverride = null) {
    return withSubmitLock(async () => {
      const needNonce = nonceOverride === null || nonceOverride === undefined;
      const targetShard = opType === 'circle_call' ? st.shards.find((s) => s.circle === to) : null;
      const callCtx = opType === 'circle_call'
        ? {
          method: encryptedData || '',
          meta: encryptedData === 'init' ? { kv_entries: 0, kv_bytes: 0 } : (targetShard?.meta || st.active?.meta || null),
          payloadBytes: message ? utf8Len(message) : 0
        }
        : null;
      const [rt, useOu, bal] = await Promise.all([
        getRuntimeVersion(),
        resolveFee(opType, ou, encryptedData ? encryptedData.length : 0, false, callCtx),
        needNonce ? fetchBalance(signer.address, true) : Promise.resolve(null)
      ]);
      const spec = { to, amountRaw, opType, encryptedData, message };
      for (let attempt = 0; attempt < 2; attempt++) {
        let curBal = bal;
        if (attempt > 0 && needNonce) {
          st.localNonce.delete(signer.address);
          curBal = await fetchBalance(signer.address, true);
        }
        let nonce = nonceOverride;
        if (needNonce) {
          if (!curBal) throw new Error('Unable to fetch current account nonce from RPC. Please retry.');
          nonce = nextBaseNonce(signer.address, curBal) + 1;
        }
        const env = await buildSignedEnv(signer, spec, nonce, Date.now(), rt, useOu);
        try {
          const sub = await rpcCall('octra_submit', [env]);
          const txHash = sub?.tx_hash || sub?.hash;
          if (!txHash) throw new Error('transaction submit failed');
          noteAcceptedNonce(signer.address, nonce);
          return txHash;
        } catch (err) {
          if (attempt === 0 && needNonce && isNonceError(err)) continue;
          throw err;
        }
      }
      throw new Error('transaction submit failed');
    });
  }

  async function submitSignedBatch(signer, items) {
    return withSubmitLock(async () => {
      const [rt, bal] = await Promise.all([
        getRuntimeVersion(),
        fetchBalance(signer.address, true)
      ]);
      if (!bal) {
        return items.map((item) => ({ item, ok: false, error: 'Unable to fetch current account nonce from RPC. Please retry.' }));
      }
      const excludeIds = new Set(items.map((x) => x.id));
      let avail = bal.raw - pendingStageSpendRaw(signer.address, excludeIds);
      if (avail < 0n) avail = 0n;
      const preResults = new Map();
      const ready = [];
      let cumEntries = 0;
      let cumBytes = 0;
      let estJsonBytes = 32;
      for (const item of items) {
        const msg = JSON.stringify(item.params);
        const pBytes = utf8Len(msg);
        const shard = st.shards.find((s) => s.circle === item.circle);
        const baseMeta = shard?.meta || st.active?.meta || { kv_entries: 0, kv_bytes: 0 };
        const adjMeta = {
          kv_entries: Math.max(0, num(baseMeta.kv_entries)) + cumEntries,
          kv_bytes: Math.max(0, num(baseMeta.kv_bytes)) + cumBytes
        };
        let useOu;
        try {
          useOu = await resolveFee('circle_call', item.ou, item.method.length, false, {
            method: item.method,
            meta: adjMeta,
            payloadBytes: pBytes
          });
        } catch (err) {
          preResults.set(item.id, { item, ok: false, error: err?.message || 'Unable to fetch fee quote.' });
          continue;
        }
        const need = BigInt(bigStr(item.amountRaw)) + BigInt(bigStr(useOu));
        if (need > avail) {
          preResults.set(item.id, {
            item,
            ok: false,
            error: `Insufficient forum balance (${fmtUnit(avail)} available after staged actions).`
          });
          continue;
        }
        const approxSize = pBytes + 420;
        if (ready.length > 0 && estJsonBytes + approxSize > 96000) {
          preResults.set(item.id, { item, requeue: true });
          continue;
        }
        avail -= need;
        cumEntries += 2;
        cumBytes += pBytes + 128;
        estJsonBytes += approxSize;
        ready.push({
          item,
          useOu,
          spendRaw: need.toString(),
          spec: {
            to: item.circle,
            amountRaw: item.amountRaw,
            opType: 'circle_call',
            encryptedData: item.method,
            message: msg
          }
        });
      }

      if (!ready.length) {
        return items.map((item) => preResults.get(item.id) || { item, ok: false, error: 'Nothing to submit.' });
      }

      const sendEntries = async (curBal) => {
        const base = nextBaseNonce(signer.address, curBal);
        const nowMs = Date.now();
        const envs = await Promise.all(ready.map((r, i) => {
          const ts = nowMs + i * 2;
          return buildSignedEnv(signer, r.spec, base + i + 1, ts, rt, r.useOu);
        }));
        if (envs.length === 1) {
          try {
            const sub = await rpcCall('octra_submit', [envs[0]]);
            const txHash = sub?.tx_hash || sub?.hash;
            if (!txHash) return [{ status: 'rejected', reason: 'transaction submit failed', nonce: envs[0].nonce }];
            return [{ status: 'accepted', tx_hash: txHash, nonce: envs[0].nonce }];
          } catch (err) {
            return [{ status: 'rejected', reason: err?.message || 'transaction submit failed', nonce: envs[0].nonce }];
          }
        }
        try {
          const res = await rpcCall('octra_submitBatch', [envs]);
          if (res && Array.isArray(res.results) && res.results.length === envs.length) {
            return res.results;
          }
          throw Object.assign(new Error('unexpected batch response'), { rpcCode: -32601 });
        } catch (err) {
          if (err?.rpcCode === -32601 || /method not (found|allowed)/i.test(err?.message || '')) {
            const seqOut = [];
            let blocked = false;
            for (let i = 0; i < envs.length; i++) {
              if (blocked) {
                seqOut.push({ status: 'rejected', reason: 'skipped after previous action failed', nonce: envs[i].nonce });
                continue;
              }
              try {
                const sub = await rpcCall('octra_submit', [envs[i]]);
                const txHash = sub?.tx_hash || sub?.hash;
                if (!txHash) {
                  blocked = true;
                  seqOut.push({ status: 'rejected', reason: 'transaction submit failed', nonce: envs[i].nonce });
                } else {
                  seqOut.push({ status: 'accepted', tx_hash: txHash, nonce: envs[i].nonce });
                }
              } catch (sErr) {
                blocked = true;
                seqOut.push({ status: 'rejected', reason: sErr?.message || 'transaction submit failed', nonce: envs[i].nonce });
              }
            }
            return seqOut;
          }
          return envs.map((e) => ({ status: 'rejected', reason: err?.message || 'batch submit failed', nonce: e.nonce }));
        }
      };

      let rows = await sendEntries(bal);
      const anyAccepted = rows.some((r) => r?.status === 'accepted' && r?.tx_hash);
      if (!anyAccepted && rows[0] && isNonceError(rows[0].reason)) {
        st.localNonce.delete(signer.address);
        const freshBal = await fetchBalance(signer.address, true);
        if (freshBal) rows = await sendEntries(freshBal);
      }

      const byId = new Map(preResults);
      for (let i = 0; i < ready.length; i++) {
        const r = ready[i];
        const row = rows[i] || {};
        if (row.status === 'accepted' && row.tx_hash) {
          noteAcceptedNonce(signer.address, row.nonce);
          byId.set(r.item.id, { item: r.item, ok: true, txHash: row.tx_hash, nonce: num(row.nonce), spendRaw: r.spendRaw });
        } else {
          byId.set(r.item.id, { item: r.item, ok: false, error: str(row.reason) || 'transaction rejected' });
        }
      }
      return items.map((item) => byId.get(item.id) || { item, ok: false, error: 'transaction rejected' });
    });
  }

  function metaFingerprint(m) {
    if (!m) return '';
    return `${m.version}:${m.thread_count}:${m.post_count}:${m.flag_count}:${m.mod_count}:${m.user_count}:${m.kv_entries}:${m.kv_bytes}:${m.next_circle}:${m.read_only ? 1 : 0}:${m.reg_paused ? 1 : 0}:${(m.categories || []).join(',')}`;
  }

  function applyStagedMarkers(root = $('app')) {
    if (!root) return;
    const activeBySel = new Map();
    for (const item of st.stageItems) {
      if (!item.markerSel) continue;
      if (item.status === 'queued' || item.status === 'submitting' || item.status === 'staged' || item.status === 'refreshing') {
        activeBySel.set(item.markerSel, item);
      }
    }
    root.querySelectorAll('.btn-staged').forEach((el) => {
      const sel = el.getAttribute('data-stage-sel') || '';
      if (!sel || !activeBySel.has(sel)) {
        el.classList.remove('btn-staged', 'is-refreshing');
        const orig = el.getAttribute('data-orig-label');
        if (orig !== null) {
          el.textContent = orig;
          el.removeAttribute('data-orig-label');
        }
        el.removeAttribute('data-stage-sel');
        el.removeAttribute('title');
        el.disabled = false;
      }
    });
    for (const [sel, item] of activeBySel.entries()) {
      let els = [];
      try { els = Array.from(root.querySelectorAll(sel)); } catch (_) {}
      for (const el of els) {
        if (el.getAttribute('data-orig-label') === null) {
          el.setAttribute('data-orig-label', el.textContent);
        }
        el.setAttribute('data-stage-sel', sel);
        el.classList.add('btn-staged');
        el.classList.toggle('is-refreshing', item.status === 'refreshing');
        el.disabled = true;
        if (item.status === 'refreshing') {
          el.textContent = item.markerRefreshing || 'updating';
          el.title = 'confirmed onchain, updating view...';
        } else if (item.status === 'staged') {
          el.textContent = item.markerPending || item.markerText || 'pending';
          el.title = 'submitted, waiting for onchain receipt...';
        } else {
          el.textContent = item.markerSigning || 'signing';
          el.title = 'signing and submitting transaction...';
        }
      }
    }
  }

  function clearStageBar(onlySettled = false) {
    if (st.stageClearTimer) { clearTimeout(st.stageClearTimer); st.stageClearTimer = null; }
    if (onlySettled) {
      st.stageItems = st.stageItems.filter((x) => x.status === 'queued' || x.status === 'submitting' || x.status === 'staged' || x.status === 'refreshing');
    } else {
      st.stageItems = [];
      st.stageRefreshPendingUi = false;
    }
    renderStageBar();
    applyStagedMarkers($('app'));
  }

  function renderStageBar() {
    const bar = $('stage-bar');
    if (!bar) return;
    if (st.stageClearTimer) { clearTimeout(st.stageClearTimer); st.stageClearTimer = null; }
    if (!st.stageItems.length && !st.stageRefreshPendingUi) {
      bar.className = 'stage-bar sticky-banner hidden';
      bar.replaceChildren();
      return;
    }
    let queued = 0;
    let staged = 0;
    let refreshing = 0;
    let confirmed = 0;
    let failed = 0;
    for (const x of st.stageItems) {
      if (x.status === 'queued' || x.status === 'submitting') queued++;
      else if (x.status === 'staged') staged++;
      else if (x.status === 'refreshing') refreshing++;
      else if (x.status === 'confirmed') confirmed++;
      else if (x.status === 'failed') failed++;
    }
    const active = queued + staged;
    const inFlight = active + refreshing;
    let cls = 'stage-bar sticky-banner';
    let summary = '';
    if (active > 0) {
      const parts = [];
      if (staged > 0) parts.push(`${staged} pending onchain`);
      if (queued > 0) parts.push(`${queued} signing`);
      if (refreshing > 0) parts.push(`${refreshing} updating`);
      if (confirmed > 0) parts.push(`${confirmed} updated`);
      if (failed > 0) parts.push(`${failed} failed`);
      summary = `actions: ${parts.join(', ')} (confirming onchain...)`;
    } else if (refreshing > 0) {
      summary = `${refreshing} ${refreshing === 1 ? 'action' : 'actions'} confirmed onchain, updating view...`;
    } else if (failed > 0) {
      cls += ' err';
      summary = confirmed > 0 ? `${confirmed} updated, ${failed} failed` : `${failed} ${failed === 1 ? 'action' : 'actions'} failed`;
    } else if (confirmed > 0) {
      cls += ' ok';
      summary = `${confirmed} ${confirmed === 1 ? 'action' : 'actions'} confirmed onchain`;
    } else if (st.stageRefreshPendingUi) {
      cls += ' ok';
      summary = 'updates confirmed onchain';
    }

    const chipsHtml = st.stageItems.slice(-16).map((x) => {
      const tag = x.status === 'queued' || x.status === 'submitting'
        ? 'signing'
        : (x.status === 'staged'
          ? 'pending'
          : (x.status === 'refreshing'
            ? 'confirmed · updating'
            : (x.status === 'confirmed'
              ? 'confirmed'
              : `failed: ${(x.error || 'error').slice(0, 64)}`)));
      const tip = x.txHash ? `tx ${x.txHash.slice(0, 12)}... (nonce #${x.nonce})` : (x.error || x.label);
      return `<span class="stage-chip ${esc(x.status)}" title="${esc(tip)}">${esc(lowerText(x.label))} · ${esc(lowerText(tag))}</span>`;
    }).join('');

    const actionsHtml = [
      st.stageRefreshPendingUi ? '<button type="button" id="stage-refresh-btn" class="btn btn-sm btn-primary">refresh view</button>' : '',
      inFlight === 0 ? '<button type="button" id="stage-clear-btn" class="btn btn-sm">dismiss</button>' : ''
    ].filter(Boolean).join('');

    bar.className = cls;
    bar.innerHTML = `
      <div class="stage-head">
        <span>${esc(lowerText(summary))}</span>
        ${actionsHtml ? `<div class="stage-head-actions">${actionsHtml}</div>` : ''}
      </div>
      ${chipsHtml ? `<div class="stage-chips">${chipsHtml}</div>` : ''}`;
    normalizeCase(bar);

    const clr = $('stage-clear-btn');
    if (clr) clr.onclick = () => clearStageBar(false);
    const refBtn = $('stage-refresh-btn');
    if (refBtn) {
      refBtn.onclick = async () => {
        st.stageRefreshPendingUi = false;
        await walkShards(true).catch(() => {});
        await render({ preserveScroll: true });
        renderStageBar();
      };
    }

    if (inFlight === 0 && failed === 0 && !st.stageRefreshPendingUi && confirmed > 0) {
      st.stageClearTimer = setTimeout(() => clearStageBar(true), 2500);
    }
  }

  function hasBlockingDraft(skipReplyBox = false) {
    const app = $('app');
    if (!app) return false;
    if (app.querySelector('[data-edit-box]:not([hidden])')) return true;
    const cp = $('compose-panel');
    if (cp && !cp.hidden) {
      const ntT = $('nt-title')?.value.trim() || '';
      const ntB = $('nt-body')?.value.trim() || '';
      const ntImg = $('nt-attach-img');
      if (ntT || ntB || (ntImg && !ntImg.hidden)) return true;
    }
    const rpImg = $('rp-attach-img');
    if (rpImg && !rpImg.hidden) return true;
    if (!skipReplyBox) {
      const rp = $('rp-body');
      if (rp && rp.value.trim()) return true;
    }
    return false;
  }

  function scheduleStageRefresh() {
    if (st.stageRefreshTimer) {
      clearTimeout(st.stageRefreshTimer);
      st.stageRefreshTimer = null;
    }
    if (!hasActiveStage()) {
      flushStageRefresh().catch(() => {});
      return;
    }
    st.stageRefreshTimer = setTimeout(() => {
      st.stageRefreshTimer = null;
      flushStageRefresh().catch(() => {});
    }, 200);
  }

  async function flushStageRefresh() {
    if (st.stageRefreshing) return;
    st.stageRefreshing = true;
    try {
      while (st.stageNeedRefresh) {
        st.stageNeedRefresh = false;
        const settling = st.stageItems.filter((x) => x.status === 'refreshing');
        const circles = Array.from(st.stageCircles);
        st.stageCircles.clear();
        const targetEpoch = st.stageRefreshEpoch;
        st.stageRefreshEpoch = 0;
        const needAcct = st.stageNeedAcctRefresh;
        st.stageNeedAcctRefresh = false;
        const skipScroll = st.stageSkipScroll;
        st.stageSkipScroll = false;

        const prevFp = metaFingerprint(st.active?.meta);
        const curRoute = parseRoute();
        const mThr = curRoute?.p?.match(/^\/t\/(\d+)$/);
        const canPrefetchThread = Boolean(mThr && curRoute?.active?.circle && circles.includes(curRoute.active.circle));
        for (let attempt = 0; attempt < 4; attempt++) {
          for (const c of circles) evictCircleViews(c);
          let prefTh = null;
          let prefRp = null;
          let prefCircle = '';
          let prefTid = 0;
          let prefOff = 0;
          if (attempt === 0 && canPrefetchThread) {
            prefCircle = curRoute.active.circle;
            prefTid = num(mThr[1]);
            prefOff = curRoute.offset > 0 ? curRoute.offset : (curRoute.page - 1) * 50;
            const [, thRes, rpRes] = await Promise.all([
              walkShards(true).catch(() => null),
              view(prefCircle, 'get_thread', [prefTid], true).catch(() => null),
              view(prefCircle, 'get_replies', [prefTid, prefOff, 50], true).catch(() => null)
            ]);
            prefTh = thRes;
            prefRp = rpRes;
          } else {
            await walkShards(true).catch(() => {});
          }
          const cur = st.shards.find((s) => s.circle === st.active?.circle) || st.shards[st.shards.length - 1];
          const caughtUp = Boolean(cur && (targetEpoch > 0 && cur.meta.epoch > 0 ? cur.meta.epoch >= targetEpoch : (metaFingerprint(cur.meta) !== prevFp || attempt === 0)));
          if (caughtUp) {
            if (prefCircle && prefTh) {
              const fp = st.circleFp.get(prefCircle) || '';
              const now = Date.now();
              st.viewCache.set(`${prefCircle}:get_thread:${JSON.stringify([prefTid])}`, { ts: now, fp, val: prefTh });
              if (prefRp) {
                st.viewCache.set(`${prefCircle}:get_replies:${JSON.stringify([prefTid, prefOff, 50])}`, { ts: now, fp, val: prefRp });
              }
            }
            break;
          }
          if (attempt < 3) await wait(200);
        }
        if (st.account.signedIn) {
          st.balCache.delete(st.account.address);
          const acctTask = needAcct ? refreshAccountContext() : updateHeaderButton();
          acctTask.catch(() => {});
        }

        if (hasBlockingDraft(true)) {
          st.stageRefreshPendingUi = true;
          st.liveFp = metaFingerprint(st.active?.meta);
          for (const x of settling) if (x.status === 'refreshing') x.status = 'confirmed';
          renderStageBar();
          applyStagedMarkers($('app'));
          continue;
        }

        let replySnap = null;
        const rpEl = $('rp-body');
        if (rpEl && rpEl.value) {
          replySnap = {
            val: rpEl.value,
            selStart: rpEl.selectionStart,
            selEnd: rpEl.selectionEnd,
            focused: document.activeElement === rpEl,
            parent: st.replyParent || 0
          };
        }

        const scrollY = window.scrollY;
        await render({ preserveScroll: true });
        st.liveFp = metaFingerprint(st.active?.meta);
        if (replySnap) {
          const nextRp = $('rp-body');
          if (nextRp) {
            nextRp.value = replySnap.val;
            if (replySnap.parent > 0) {
              st.replyParent = replySnap.parent;
              const tag = $('reply-parent-tag');
              const clr = $('reply-parent-clear');
              if (tag) { tag.textContent = `replying to #${replySnap.parent}`; tag.hidden = false; }
              if (clr) clr.hidden = false;
            }
            if (replySnap.focused) {
              nextRp.focus();
              try { nextRp.setSelectionRange(replySnap.selStart, replySnap.selEnd); } catch (_) {}
            }
          }
        }
        if (!skipScroll) window.scrollTo(0, scrollY);
        for (const x of settling) if (x.status === 'refreshing') x.status = 'confirmed';
        renderStageBar();
        applyStagedMarkers($('app'));
      }
    } finally {
      st.stageRefreshing = false;
    }
  }

  async function watchStagedItem(item) {
    try {
      const waitBehind = () => st.stageItems.some((x) => x.addr === item.addr && x.status === 'staged' && x.nonce > 0 && x.nonce < item.nonce);
      const res = await waitTxConfirmed(item.txHash, 'circle_call', waitBehind);
      item.status = 'refreshing';
      item.targetEpoch = num(res?.receipt?.epoch);
      evictCircleViews(item.circle);
      st.balCache.delete(item.addr);
      if (item.evictAddr) st.balCache.delete(item.evictAddr);
      if (item.method === 'register_account') st.acctCache.clear();
      st.stageNeedRefresh = true;
      st.stageCircles.add(item.circle);
      st.stageRefreshEpoch = Math.max(st.stageRefreshEpoch, item.targetEpoch);
      if (item.method === 'register_account' || item.method === 'mod_action' || item.method === 'set_profile' || item.method === 'set_role' || item.method === 'set_ban') {
        st.stageNeedAcctRefresh = true;
      }
      if (item.method === 'create_thread') st.stageSkipScroll = true;
      item.resolve(res);
      renderStageBar();
      applyStagedMarkers($('app'));
      scheduleStageRefresh();
    } catch (err) {
      item.status = 'failed';
      item.error = err?.message || String(err);
      item.reject(err);
      renderStageBar();
      applyStagedMarkers($('app'));
    }
  }

  async function pumpStageSubmit() {
    if (st.stagePumping) return;
    st.stagePumping = true;
    try {
      while (true) {
        const queued = st.stageItems.filter((x) => x.status === 'queued');
        if (!queued.length) break;
        const signer = st.account;
        if (!signer.signedIn) {
          for (const q of queued) {
            q.status = 'failed';
            q.error = 'signed out';
            q.stagedReject(new Error('signed out'));
            q.reject(new Error('signed out'));
          }
          renderStageBar();
          applyStagedMarkers($('app'));
          break;
        }
        const batch = queued.slice(0, 16);
        for (const x of batch) x.status = 'submitting';
        renderStageBar();
        const outcomes = await submitSignedBatch(signer, batch);
        for (const out of outcomes) {
          const item = out.item;
          if (out.requeue) {
            item.status = 'queued';
            continue;
          }
          if (out.ok) {
            item.status = 'staged';
            item.txHash = out.txHash;
            item.nonce = out.nonce;
            item.spendRaw = out.spendRaw;
            item.stagedResolve(item);
            watchStagedItem(item);
          } else {
            item.status = 'failed';
            item.error = out.error || 'transaction rejected';
            const err = new Error(item.error);
            item.stagedReject(err);
            item.reject(err);
          }
        }
        renderStageBar();
        applyStagedMarkers($('app'));
      }
    } finally {
      st.stagePumping = false;
      if (st.stageItems.some((x) => x.status === 'queued')) pumpStageSubmit();
    }
  }

  function stageCircleCall(method, params, opts = {}) {
    const cid = opts.targetCircle || st.active?.circle;
    if (!cid) {
      const err = new Error('no active circle');
      flashBanner('tx-banner', err.message, 'err');
      return null;
    }
    if (!st.account.signedIn) {
      openAccountModal('signin');
      return null;
    }
    const actionKey = str(opts.actionKey);
    if (actionKey) {
      const dup = st.stageItems.find((x) => x.actionKey === actionKey && x.circle === cid && (x.status === 'queued' || x.status === 'submitting' || x.status === 'staged' || x.status === 'refreshing'));
      if (dup) return dup;
    }
    if (!hasActiveStage() && !st.stageItems.some((x) => x.status === 'refreshing') && st.stageItems.length) {
      st.stageItems = [];
    }
    let resolve;
    let reject;
    const promise = new Promise((res, rej) => { resolve = res; reject = rej; });
    promise.catch(() => {});
    let stagedResolve;
    let stagedReject;
    const stagedPromise = new Promise((res, rej) => { stagedResolve = res; stagedReject = rej; });
    stagedPromise.catch(() => {});
    const item = {
      id: st.stageNextId++,
      addr: st.account.address,
      circle: cid,
      method,
      params,
      amountRaw: String(opts.amountRaw || '0'),
      ou: String(opts.ou || '10000'),
      spendRaw: String(opts.amountRaw || '0'),
      evictAddr: str(opts.evictAddr),
      label: str(opts.label) || method.replace(/_/g, ' '),
      actionKey,
      markerSel: str(opts.markerSel),
      markerText: str(opts.markerText),
      markerSigning: str(opts.markerSigning),
      markerPending: str(opts.markerPending),
      markerRefreshing: str(opts.markerRefreshing),
      status: 'queued',
      txHash: '',
      nonce: 0,
      targetEpoch: 0,
      error: '',
      promise,
      resolve,
      reject,
      stagedPromise,
      stagedResolve,
      stagedReject
    };
    st.stageItems.push(item);
    if (st.stageItems.length > 32) {
      const trimIdx = st.stageItems.findIndex((x) => x.status === 'confirmed' || x.status === 'failed');
      if (trimIdx >= 0) st.stageItems.splice(trimIdx, 1);
    }
    renderStageBar();
    applyStagedMarkers($('app'));
    pumpStageSubmit();
    return item;
  }

  async function executeCircleCall(method, params, amountRaw = '0', ou = '10000', targetCircle = null, evictAddr = '', extraOpts = {}) {
    const item = stageCircleCall(method, params, { ...extraOpts, amountRaw, ou, targetCircle, evictAddr });
    if (!item) throw new Error('sign in or register first');
    return item.promise;
  }

  async function compressImageFile(file, maxMediaKb = 60, isE2e = false) {
    if (!file || !file.type || !file.type.startsWith('image/')) throw new Error('select an image file');
    const kb = Math.min(60, Math.max(8, num(maxMediaKb, 60)));
    const maxRawBytes = Math.max(4000, Math.min(44000, Math.floor((kb * 1000 * 3) / 4) - (isE2e ? 48 : 16)));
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
    const scales = [1024, 800, 640, 480, 360, 240];
    const mimes = ['image/webp', 'image/jpeg'];
    const quals = [0.82, 0.7, 0.56, 0.42, 0.3];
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
          if (bytes.length <= maxRawBytes) {
            return { contentType: mime, bytes, b64: bytesToB64(bytes), previewUrl: URL.createObjectURL(blob) };
          }
        }
      }
    }
    throw new Error(`image too large to compress under ${Math.round(maxRawBytes / 1024)} KB limit`);
  }

  async function uploadNativeMedia(item, circle, privacyMode) {
    let ct = item.contentType;
    let b64 = item.b64;
    if (privacyMode === 1) {
      if (!st.e2eKey) throw new Error('unlock forum passphrase before uploading encrypted media');
      const nonce = crypto.getRandomValues(new Uint8Array(12));
      const encCt = new Uint8Array(await crypto.subtle.encrypt({ name: 'AES-GCM', iv: nonce }, st.e2eKey, item.bytes));
      const merged = new Uint8Array(12 + encCt.length);
      merged.set(nonce, 0); merged.set(encCt, 12);
      ct = 'application/octet-stream';
      b64 = bytesToB64(merged);
    }
    flashBanner('tx-banner', `Uploading image onchain (${Math.round(item.bytes.length / 1024)} KB)...`);
    st.directTxBusy++;
    try {
      const txHash = await submitSignedTx(st.account, circle, '0', 10000, 'circle_call', 'put_media', JSON.stringify([ct, b64]));
      flashBanner('tx-banner', `Confirming onchain image (${txHash.slice(0, 12)}...)...`);
      const { receipt } = await waitTxConfirmed(txHash, 'circle_call');
      const evPath = Array.isArray(receipt?.events)
        ? receipt.events.find((e) => e?.event === 'MediaAdded')?.values?.[0]
        : '';
      const mediaPath = typeof evPath === 'string' && /^\/kv\/\d+$/.test(evPath)
        ? evPath
        : (typeof receipt?.return_value === 'string' && /^\/kv\/\d+$/.test(receipt.return_value) ? receipt.return_value : '');
      if (mediaPath) {
        flashBanner('tx-banner', '');
        return mediaPath;
      }
      throw new Error('Image uploaded but receipt did not include a MediaAdded /kv/<id> event.');
    } finally {
      st.directTxBusy = Math.max(0, st.directTxBusy - 1);
    }
  }

  function wireImagePicker(ids, textareaId, maxMediaKb = 60, isE2e = false) {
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
        info.textContent = `markdown, code blocks, and pasted images supported (max ${maxMediaKb} KB, metadata stripped)`;
        if (fileIn) fileIn.value = '';
      }
    };

    const handleFile = async (f) => {
      if (!f) return;
      try {
        info.textContent = 'Compressing image...';
        const item = await compressImageFile(f, maxMediaKb, isE2e);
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
      const ct = str(a.content_type);
      const sameCircle = cid === circle;
      const allowed = /^image\/(png|jpeg|webp|gif)$/i.test(ct) || (sameCircle && /^image\/svg\+xml$/i.test(ct));
      if (!allowed) return '';
      const bytes = b64ToBytes(b64);
      const url = URL.createObjectURL(new Blob([bytes], { type: ct }));
      st.assetCache.set(key, url);
      return url;
    } catch (_) {
      return '';
    }
  }

  async function hydrateMedia(rootEl, circle, gen = navGen) {
    if (!rootEl || !isGen(gen)) return;
    const slots = rootEl.querySelectorAll('[data-media]');
    await Promise.all(Array.from(slots).map(async (el) => {
      const path = el.getAttribute('data-media');
      const url = await fetchAssetUrl(circle, path);
      if (!isGen(gen) || !el.isConnected) return;
      if (!url) {
        el.classList.add('is-error');
        el.innerHTML = `<span class="muted">${esc(`[media unavailable: ${path}]`)}</span>`;
        return;
      }
      const img = document.createElement('img');
      img.className = 'post-media';
      img.src = url;
      img.alt = path;
      el.classList.add('is-loaded');
      el.replaceChildren(img);
    }));
  }

  async function walkShards(fresh = false) {
    const out = [];
    const seen = new Set();
    let cur = st.rootCircle;
    const maxHops = num(st.cfg.max_shards_walk, 64);
    for (let i = 0; i < maxHops && cur && !seen.has(cur); i++) {
      seen.add(cur);
      const meta = normMeta(await view(cur, 'get_meta', [], fresh));
      st.circleFp.set(cur, metaFingerprint(meta));
      out.push({ index: meta.shard_index || (i + 1), circle: cur, meta });
      cur = CIRCLE_RE.test(meta.next_circle) ? meta.next_circle : '';
    }
    st.chainTruncated = Boolean(cur && !seen.has(cur));
    st.shards = out;
    st.usingSnapshot = false;
    scheduleSnapSave();
  }

  const darkSchemeMq = typeof window !== 'undefined' && window.matchMedia ? window.matchMedia('(prefers-color-scheme: dark)') : null;

  function applyTheme() {
    const isDark = Boolean(darkSchemeMq && darkSchemeMq.matches);
    const t = (isDark ? st.cfg?.theme_dark : st.cfg?.theme) || {};
    const root = document.documentElement.style;
    const setOrClear = (prop, val) => {
      if (val) root.setProperty(prop, val);
      else root.removeProperty(prop);
    };
    setOrClear('--header-bg', t.header_bg);
    setOrClear('--header-border', t.header_border);
    setOrClear('--accent', t.accent);
    setOrClear('--link', t.link || (!isDark ? t.accent : ''));
    setOrClear('--page-bg', t.page_bg);
  }
  if (darkSchemeMq && typeof darkSchemeMq.addEventListener === 'function') {
    darkSchemeMq.addEventListener('change', () => { if (st.cfg) applyTheme(); });
  }

  function parseRoute() {
    if (!st.shards.length) return null;
    let p = location.pathname || '/';
    const sp = new URLSearchParams(location.search);
    const page = Math.max(1, num(sp.get('page'), 1));
    const offset = Math.max(0, num(sp.get('offset'), 0));
    let shardIdx = st.shards[st.shards.length - 1].index;
    const sm = p.match(/^\/s\/(\d+)(\/.*)?$/);
    if (sm) { shardIdx = num(sm[1], 1); p = sm[2] || '/'; }
    const tip = st.shards[st.shards.length - 1];
    const active = st.shards.find((s) => s.index === shardIdx) || tip;
    st.active = active;
    const prefix = active.index === tip.index ? '' : `/s/${active.index}`;
    return { p, sp, page, offset, active, tip, prefix };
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
      st.e2eWarn = '';
      st.e2eCircle = route.active.circle;
    }
    el.className = st.e2eKey ? (st.e2eWarn ? 'banner err' : 'banner ok') : 'banner';
    el.innerHTML = st.e2eKey
      ? `<span>${esc(st.e2eWarn || 'Passphrase-encrypted private forum unlocked in memory.')}</span><button type="button" id="e2e-lock-btn" class="btn btn-sm">Lock</button>`
      : `<span>This is a passphrase-encrypted private forum. Enter the shared passphrase to read and post (stays in memory only).</span>
         <span class="form-row"><input id="e2e-pass-in" class="input input-inline input-sm" type="password" placeholder="shared passphrase"><button type="button" id="e2e-unlock-btn" class="btn btn-primary btn-sm">Unlock</button></span>`;
    const uBtn = $('e2e-unlock-btn');
    if (uBtn) {
      const unlock = async () => {
        const pw = $('e2e-pass-in').value;
        if (!pw || !m.salt) return;
        st.e2eKey = await deriveE2eKey(pw, m.salt);
        st.e2eWarn = 'Verifying passphrase against existing topics...';
        try {
          const sample = await view(route.active.circle, 'get_threads', [-1, 1, 5], true);
          const list = Array.isArray(sample?.threads) ? sample.threads.map(normThread).filter(Boolean) : [];
          const e2eTopics = list.filter((t) => t.title.startsWith('E2E1:') || t.title.startsWith('E2E2:'));
          if (!e2eTopics.length) {
            st.e2eWarn = '';
          } else {
            let anyOk = false;
            for (const t of e2eTopics) {
              const chk = await e2eDecrypt(t.title, route.active.circle, t.author, 'title');
              if (chk.ok) { anyOk = true; break; }
            }
            st.e2eWarn = anyOk ? '' : 'Warning: passphrase did not decrypt existing topics. Verify before posting.';
          }
        } catch (_) {
          st.e2eWarn = 'Warning: could not verify passphrase against existing topics (RPC error). Retry unlock before posting.';
        }
        render();
      };
      uBtn.onclick = unlock;
      $('e2e-pass-in').onkeydown = (e) => { if (e.key === 'Enter') unlock(); };
    }
    const lBtn = $('e2e-lock-btn');
    if (lBtn) lBtn.onclick = () => { st.e2eKey = null; st.e2eWarn = ''; render(); };
  }

  function renderChrome(route) {
    const m = route.active.meta;
    const title = lowerText(m.title || st.cfg.title || 'forum');
    document.title = title;
    $('site-title').textContent = title;
    $('site-title').href = routeHref('/');
    $('site-subtitle').textContent = lowerText(m.description || st.cfg.subtitle || '');

    const nav = $('forum-nav');
    const effNav = effectiveAddr();
    const isAdmin = st.userRole >= 2 || (effNav && effNav === m.owner);
    const navUnread = st.account.signedIn && st.feedCache && st.feedCache.circle === route.active.circle && st.feedCache.addr === st.account.address
      ? st.feedCache.unreadCount : 0;
    let navHtml = '<div class="nav-links">';
    navHtml += `<a href="${esc(routeHref(`${route.prefix}/`))}" class="${route.p === '/' || route.p.startsWith('/c/') ? 'active' : ''}">Board Index</a>`;
    if (st.account.signedIn || route.p === '/feed') {
      navHtml += `<a href="${esc(routeHref(`${route.prefix}/feed`))}" class="${route.p === '/feed' ? 'active' : ''}">my feed<span id="nav-feed-badge" class="nav-badge${navUnread > 0 ? '' : ' hidden'}">${navUnread > 0 ? navUnread : ''}</span></a>`;
    }
    navHtml += `<a href="${esc(routeHref(`${route.prefix}/users`))}" class="${route.p === '/users' ? 'active' : ''}">Users</a>`;
    navHtml += `<a href="${esc(routeHref(`${route.prefix}/mod`))}" class="${route.p === '/mod' ? 'active' : ''}">Moderation</a>`;
    navHtml += `<a href="${esc(routeHref('/circles'))}" class="${route.p === '/circles' || route.p === '/shards' ? 'active' : ''}">Circles</a>`;
    navHtml += `<a href="${esc(routeHref('/faq'))}" class="${route.p === '/faq' ? 'active' : ''}">FAQ</a>`;
    if (isAdmin || route.p === '/admin') {
      navHtml += `<a href="${esc(routeHref(`${route.prefix}/admin`))}" class="${route.p === '/admin' ? 'active' : ''}">Admin</a>`;
    }
    navHtml += '</div>';
    if (effNav || st.shards.length > 1) {
      navHtml += '<div class="nav-right">';
      if (effNav) {
        navHtml += `<a href="${esc(routeHref(`/u/${effNav}`))}" class="${route.p === `/u/${effNav}` ? 'active' : ''}">${renderAvatarHtml(effNav, 'xs')}my profile</a>`;
      }
      if (st.shards.length > 1) {
        navHtml += '<select id="shard-picker" class="shard-select" aria-label="Select circle">';
        for (const s of st.shards) {
          const sel = s.index === route.active.index ? ' selected' : '';
          navHtml += `<option value="${s.index}"${sel}>Circle #${s.index}${s.meta.archived ? ' (archive)' : ' (active)'}</option>`;
        }
        navHtml += '</select>';
      }
      navHtml += '</div>';
    }
    nav.innerHTML = navHtml;
    const picker = $('shard-picker');
    if (picker) {
      picker.onchange = () => {
        const idx = num(picker.value, 1);
        navTo(idx === route.tip.index ? routeHref('/') : routeHref(`/s/${idx}/`));
      };
    }

    const totalThreads = st.shards.reduce((a, s) => a + s.meta.thread_count, 0);
    const totalPosts = st.shards.reduce((a, s) => a + s.meta.post_count, 0);
    const modeBadge = m.privacy_mode === 1 ? '<span class="stats-sep">|</span><span class="nowrap">Private E2E</span>' : (m.privacy_mode === 2 ? '<span class="stats-sep">|</span><span class="nowrap">Sealed</span>' : '');
    $('stats-strip').innerHTML =
      `<span class="stats-left"><span class="nowrap">Circle #${route.active.index}/${st.shards.length}</span><span class="stats-sep">|</span><span class="nowrap">${totalThreads} topics</span><span class="stats-sep">|</span><span class="nowrap">${totalPosts} replies</span><span class="stats-sep">|</span><span class="nowrap">${m.user_count} users</span><span class="stats-sep">|</span><span class="nowrap">epoch ${m.epoch}</span>${modeBadge}</span>` +
      `<span class="stats-right"><span class="mono nowrap">${esc(st.cfg.network || 'network')} | ${esc(shortAddr(route.active.circle))}</span><span id="oracle-price" class="stats-right hidden"></span></span>`;

    updateOracleDom();
    renderE2eBanner(route);

    if (st.chainTruncated) {
      flashBanner('shard-banner', `Linked circle chain reached hop limit (${st.shards.length}). Some newer circles may not be displayed.`, 'err');
    } else if (m.archived && m.next_circle) {
      flashBanner('shard-banner', `Viewing archived circle #${route.active.index}. New posts go to active circle #${route.tip.index} (${route.tip.circle}).`);
    } else if (st.customCircle) {
      flashBanner('shard-banner', `Viewing external custom circle ${st.customCircle}. Sessions are isolated per circle. Verify circle ID before signing transactions.`);
    } else {
      flashBanner('shard-banner', '');
    }

    const disc = st.cfg.disclaimer || 'Independent open-source interface provided as is with no warranty or operator liability.';
    const repoLabel = (st.cfg.source_url || '').replace(/\/+$/, '').split('/').pop() || 'forum-engine';
    const src = st.cfg.source_url ? `<a href="${esc(st.cfg.source_url)}" target="_blank" rel="noopener noreferrer">${esc(repoLabel)} (MIT)</a>` : `${esc(repoLabel)} (MIT)`;
    const verTag = st.ver?.version ? ` <span class="mono">v${esc(st.ver.version)}${st.ver.commit ? ` (${esc(st.ver.commit)})` : ''}</span>` : '';
    $('forum-footer').innerHTML = `
      <div class="footer-links">
        <span>Powered by ${src}${verTag}</span>
        <span>|</span>
        <a href="${esc(routeHref('/docs'))}">Docs</a>
        <span>|</span>
        <a href="${esc(routeHref('/launch'))}">Launch your own</a>
        <span>|</span>
        <a href="/llms.txt">llms.txt</a>
        <span>|</span>
        <a href="/agent.json">agent.json</a>
      </div>
      <div class="footer-disc">reading <span class="mono nowrap" title="${esc(route.active.circle)}"><span class="full-only">${esc(route.active.circle)}</span><span class="short-only">${esc(shortAddr(route.active.circle))}</span></span> directly via JSON-RPC | ${esc(lowerText(disc))}</div>`;
    normalizeCase($('forum-nav'));
    normalizeCase($('stats-strip'));
    normalizeCase($('forum-footer'));
    normalizeCase($('e2e-banner'));
  }

  function activityOrder(a, b) {
    const aTime = a?.last_activity?.created ?? a?.created ?? -1;
    const bTime = b?.last_activity?.created ?? b?.created ?? -1;
    return bTime - aTime || num(b?.tid) - num(a?.tid);
  }

  let activityVisit = null;

  function saveActivity(batch, cached = false) {
    const { ready } = batch;
    batch.visit.known = new Map(batch.keys.map((key, i) => [key, ready[i]]));
    if (cached) return;
    st.viewCache.set(batch.key, { ts: Date.now(), fp: batch.fp, val: ready });
    scheduleSnapSave();
  }

  function prepareActivity(route, threads, boards = []) {
    const { circle, meta } = route.active;
    const all = new Map(threads.map((t) => [t.tid, t]));
    for (const b of boards) {
      const t = b.latest;
      if (!t) continue;
      if (all.has(t.tid)) {
        b.latest = all.get(t.tid);
        b.latest.last_activity ||= t.last_activity;
      } else {
        all.set(t.tid, t);
      }
    }
    const missing = Array.from(all.values()).filter((t) => !t.last_activity && t.replies !== 0);
    if (!missing.length) {
      activityVisit = null;
      sortActivity(threads, boards);
      return null;
    }
    const fp = metaFingerprint(meta);
    const keys = missing.map((t) => t.tid + '/' + (t.replies < 0 ? 'p' + meta.post_count : t.replies));
    const key = `${circle}:activity:${route.page}:${keys.join(',')}`;
    const scope = JSON.stringify([circle, meta.version, meta.privacy_mode, route.p, route.page,
      threads.map((t) => [t.tid, t.cat, t.pinned]), boards.map((b) => [b.cat, b.latest?.tid])]);
    const previous = activityVisit?.scope === scope ? activityVisit : null;
    const visit = { scope, mods: meta.mod_count };
    const known = previous?.mods === visit.mods && /^forum-wasm\/2\.[78]$/.test(meta.version) ? previous.known : null;
    const hit = st.viewCache.get(key);
    const cached = hit?.fp === fp && Array.isArray(hit.val) && hit.val.length === keys.length;
    const ready = cached ? hit.val : keys.map((k) => known?.get(k));
    const batch = { circle, key, keys, fp, missing, visit, ready };
    const pending = ready.includes(undefined);
    missing.forEach((t, i) => { t.last_activity = normReply(ready[i]); });
    if (!pending) saveActivity(batch, cached);
    if (previous) {
      previous.ids.forEach((id, i) => { threads[i] = all.get(id); });
      const byCat = new Map(boards.map((b) => [b.cat, b]));
      previous.boards.forEach(([cat, id, last], i) => {
        const b = byCat.get(cat);
        boards[i] = b;
        if (!id) return;
        b.latest = all.get(id);
        if (pending && known) b.latest.last_activity = last;
      });
    } else if (!pending) {
      sortActivity(threads, boards);
    }
    visit.ids = threads.map((t) => t.tid);
    visit.boards = boards.map((b) => [b.cat, b.latest?.tid, b.latest?.last_activity]);
    activityVisit = visit;
    return pending ? batch : null;
  }

  function sortActivity(threads, boards) {
    threads.sort((a, b) => a.pinned && b.pinned ? 0 : Number(b.pinned) - Number(a.pinned) || activityOrder(a, b));
    for (const b of boards) {
      for (const t of threads) {
        if (t.cat === b.cat && activityOrder(t, b.latest) < 0) b.latest = t;
      }
    }
    boards.sort((a, b) => activityOrder(a.latest, b.latest) || a.cat - b.cat);
  }

  async function fetchLastReply(circle, t, gen) {
    let total = t.replies;
    if (total < 0) {
      const th = await view(circle, 'get_thread', [t.tid]);
      if (num(th?.tid) !== t.tid) throw new Error('missing topic');
      total = num(th.replies);
    }
    let end = total;
    let size = 1;
    while (end > 0 && isGen(gen)) {
      const args = [t.tid, end - size, size];
      const page = await view(circle, 'get_replies', args);
      const list = page?.replies;
      if (num(page?.total) !== total || !Array.isArray(list) || !list.length || list.length > size ||
          list.some((r, i) => num(r?.seq) !== end - size + i + 1)) {
        st.viewCache.delete(`${circle}:get_replies:${JSON.stringify(args)}`);
        throw new Error('incomplete replies');
      }
      if (list.length < size) {
        size = 1;
        continue;
      }
      for (let i = list.length - 1; i >= 0; i--) {
        const r = normReply(list[i]);
        if (!r.hidden) return { seq: r.seq, created: r.created, author: r.author, author_name: r.author_name };
      }
      end -= size;
      size = Math.min(8, end);
    }
    return null;
  }

  async function hydrateLastReplies(root, batch, gen) {
    const { circle, fp, missing, ready } = batch;
    let next = 0;
    const load = async () => {
      while (next < missing.length && isGen(gen) && st.circleFp.get(circle) === fp) {
        const i = next++;
        if (ready[i] === undefined) ready[i] = await fetchLastReply(circle, missing[i], gen);
      }
    };
    try {
      await Promise.all(Array.from({ length: Math.min(missing.length, MAX_CIRCLE_VIEW_CONC) }, load));
    } finally {
      next = missing.length;
    }
    if (!isGen(gen) || st.circleFp.get(circle) !== fp) return;
    saveActivity(batch);
    missing.forEach((t, i) => {
      const cell = root.querySelector(`[data-topic-last="${t.tid}"]`);
      if (cell && ready[i]) cell.innerHTML = formatTopicLastCell(t, ready[i]);
    });
    hydrateAuthors(root, null, gen).catch(() => {});
  }

  function formatTopicLastCell(t, lastReply) {
    if (lastReply) {
      const rName = renderAuthorLabelSync(lastReply.author, lastReply.author_name, false);
      return `<div class="last-act has-replies"><a class="author-link" href="${esc(routeHref(`/u/${lastReply.author}`))}" data-author-id="${esc(lastReply.author)}" data-author-raw="${esc(lastReply.author_name)}">${rName}</a><div class="muted">epoch ${lastReply.created}</div></div>`;
    }
    const cls = t.replies > 0 ? 'last-act has-replies muted' : 'last-act muted';
    return `<div class="${cls}">epoch ${t.created}</div>`;
  }

  function formatBoardLatestHtml(prefix, topic, titleText, lastReply) {
    const tLink = `<a href="${esc(routeHref(`${prefix}/t/${topic.tid}`))}">${esc(lowerText(titleText))}</a>`;
    if (lastReply) {
      const rAuthor = `<a class="author-link" href="${esc(routeHref(`/u/${lastReply.author}`))}" data-author-id="${esc(lastReply.author)}" data-author-raw="${esc(lastReply.author_name)}" data-author-short="1">${renderAuthorLabelSync(lastReply.author, lastReply.author_name, true)}</a>`;
      return `${tLink} <span class="muted">last reply by ${rAuthor} | <span class="nowrap">epoch ${lastReply.created}</span></span>`;
    }
    const oAuthor = `<a class="author-link" href="${esc(routeHref(`/u/${topic.author}`))}" data-author-id="${esc(topic.author)}" data-author-raw="${esc(topic.author_name)}" data-author-short="1">${renderAuthorLabelSync(topic.author, topic.author_name, true)}</a>`;
    return `${tLink} <span class="muted">by ${oAuthor} | <span class="nowrap">epoch ${topic.created}</span></span>`;
  }

  async function ensureUserDir(circle, force = false) {
    if (!CIRCLE_RE.test(circle || '')) return { circle: '', ts: 0, list: [], byHandle: new Map() };
    const now = Date.now();
    if (!force && st.userDir && st.userDir.circle === circle && now - st.userDir.ts < 60000) {
      return st.userDir;
    }
    const list = [];
    const byHandle = new Map();
    const seen = new Set();
    try {
      for (let pg = 1; pg <= 4; pg++) {
        const res = await view(circle, 'get_users', [pg, 50]);
        const batch = Array.isArray(res?.users) ? res.users.map(normUser).filter(Boolean) : [];
        if (!batch.length) break;
        for (const u of batch) {
          if (!u.addr || seen.has(u.addr)) continue;
          seen.add(u.addr);
          const bio = str(u.bio).trim();
          list.push({ addr: u.addr, handle: u.handle, name: u.name, bio });
          if (u.handle) {
            byHandle.set(u.handle.toLowerCase(), u.addr);
            st.handleCache.set(u.addr, u.handle);
          }
          st.bioCache.set(u.addr, bio);
        }
        if (batch.length < 50 || list.length >= num(res?.total)) break;
      }
      if (list.length) scheduleSnapSave();
    } catch (_) {}
    st.userDir = { circle, ts: now, list, byHandle };
    return st.userDir;
  }

  function stripCodeForMentions(text) {
    return String(text || '')
      .replace(/```[\s\S]*?```/g, ' ')
      .replace(/`[^`\n]+`/g, ' ');
  }

  function hasMention(text, handle) {
    if (!handle || !text) return false;
    const escH = handle.replace(/[.*+?^${}()|[\]\\]/g, '\\$&');
    const re = new RegExp(`(^|[^A-Za-z0-9_-])@${escH}(?=$|[^A-Za-z0-9_-])`, 'i');
    return re.test(stripCodeForMentions(text));
  }

  function feedSeenKey(circle, addr) {
    return `octra_forum_seen_v1:${circle}:${addr}`;
  }

  function loadFeedSeen(circle, addr) {
    try {
      const o = JSON.parse(localStorage.getItem(feedSeenKey(circle, addr)) || 'null');
      if (o && typeof o === 'object') {
        return {
          allEpoch: Math.max(0, num(o.allEpoch)),
          topics: o.topics && typeof o.topics === 'object' ? o.topics : {}
        };
      }
    } catch (_) {}
    return { allEpoch: 0, topics: {} };
  }

  function saveFeedSeen(circle, addr, data) {
    try {
      const entries = Object.entries(data.topics || {}).slice(-300);
      localStorage.setItem(feedSeenKey(circle, addr), JSON.stringify({
        allEpoch: Math.max(0, num(data.allEpoch)),
        topics: Object.fromEntries(entries)
      }));
    } catch (_) {}
  }

  function getTopicSeenEpoch(seen, tid) {
    return Math.max(num(seen?.allEpoch), num(seen?.topics?.[String(tid)]));
  }

  function recomputeFeedUnread(cache) {
    if (!cache || !cache.circle || !cache.addr) return cache;
    const seen = loadFeedSeen(cache.circle, cache.addr);
    const byTid = new Map();
    let unreadCount = 0;
    for (const it of cache.items) {
      const seenEp = getTopicSeenEpoch(seen, it.tid);
      it.unread = Boolean((it.isMention || it.isReply) && it.created > seenEp);
      if (!it.isMention && !it.isReply) continue;
      let rec = byTid.get(it.tid);
      if (!rec) {
        rec = { unreadMentions: 0, unreadReplies: 0, totalMentions: 0, totalReplies: 0, latestEpoch: 0 };
        byTid.set(it.tid, rec);
      }
      if (it.isMention) rec.totalMentions++;
      if (it.isReply) rec.totalReplies++;
      if (it.created > rec.latestEpoch) rec.latestEpoch = it.created;
      if (it.unread) {
        unreadCount++;
        if (it.isMention) rec.unreadMentions++;
        if (it.isReply) rec.unreadReplies++;
      }
    }
    cache.byTid = byTid;
    cache.unreadCount = unreadCount;
    return cache;
  }

  function refreshFeedIndicators(circle, addr) {
    if (st.feedCache && st.feedCache.circle === circle && st.feedCache.addr === addr) {
      recomputeFeedUnread(st.feedCache);
      applyFeedIndicators($('app'));
    }
  }

  function markTopicSeen(circle, addr, tid, epoch) {
    if (!CIRCLE_RE.test(circle || '') || !CIRCLE_RE.test(addr || '') || !tid) return;
    const seen = loadFeedSeen(circle, addr);
    const k = String(tid);
    const nextEp = Math.max(num(seen.topics[k]), num(epoch));
    if (nextEp > num(seen.topics[k])) {
      seen.topics[k] = nextEp;
      saveFeedSeen(circle, addr, seen);
    }
    refreshFeedIndicators(circle, addr);
  }

  function markAllFeedSeen(circle, addr, maxEpoch) {
    if (!CIRCLE_RE.test(circle || '') || !CIRCLE_RE.test(addr || '')) return;
    const seen = loadFeedSeen(circle, addr);
    seen.allEpoch = Math.max(num(seen.allEpoch), num(maxEpoch));
    saveFeedSeen(circle, addr, seen);
    refreshFeedIndicators(circle, addr);
  }

  function renderTopicNotifHtml(circle, tid) {
    if (!st.account.signedIn || !st.feedCache || st.feedCache.circle !== circle || st.feedCache.addr !== st.account.address) {
      return '';
    }
    const rec = st.feedCache.byTid?.get(tid);
    if (!rec) return '';
    const parts = [];
    if (rec.unreadMentions > 0) {
      const lbl = rec.unreadMentions === 1 ? '@mentioned' : `${rec.unreadMentions} mentions`;
      parts.push(`<span class="badge notif-mention" title="you were tagged in this topic">${lbl}</span>`);
    }
    if (rec.unreadReplies > 0) {
      const lbl = rec.unreadReplies === 1 ? 'replied' : `${rec.unreadReplies} replies`;
      parts.push(`<span class="badge notif-reply" title="new reply to your topic or post">${lbl}</span>`);
    }
    return parts.join('');
  }

  function applyFeedIndicators(rootEl = $('app')) {
    const badge = $('nav-feed-badge');
    const active = st.active?.circle || '';
    const okCache = Boolean(st.account.signedIn && st.feedCache && st.feedCache.circle === active && st.feedCache.addr === st.account.address);
    const cnt = okCache ? st.feedCache.unreadCount : 0;
    if (badge) {
      if (cnt > 0) {
        badge.textContent = cnt > 99 ? '99+' : String(cnt);
        badge.classList.remove('hidden');
      } else {
        badge.textContent = '';
        badge.classList.add('hidden');
      }
    }
    if (!rootEl) return;
    const slots = rootEl.querySelectorAll('[data-topic-notif]');
    for (const slot of slots) {
      const tid = num(slot.getAttribute('data-topic-notif'));
      const html = renderTopicNotifHtml(active, tid);
      if (slot.innerHTML !== html) slot.innerHTML = html;
    }
  }

  let feedScanInflight = null;
  async function scanPersonalFeed(circle, m, force = false) {
    if (!st.account.signedIn || !CIRCLE_RE.test(circle || '') || !m) return null;
    if (m.privacy_mode === 1 && !st.e2eKey) return null;
    const myAddr = st.account.address;
    const myHandle = str(st.account.handle);
    const key = `${circle}:${myAddr}:${myHandle.toLowerCase()}:${metaFingerprint(m)}`;
    if (!force && st.feedCache && st.feedCache.key === key) {
      return recomputeFeedUnread(st.feedCache);
    }
    if (feedScanInflight && feedScanInflight.key === key) return feedScanInflight.promise;
    const promise = (async () => {
      const data = await view(circle, 'get_threads', [-1, 1, 25]).catch(() => null);
      const threads = Array.isArray(data?.threads) ? data.threads.map(normThread).filter(Boolean) : [];
      const items = [];
      let maxEpoch = num(m.epoch);
      await Promise.all(threads.map(async (t) => {
        if (t.hidden) return;
        if (t.created > maxEpoch) maxEpoch = t.created;
        const decTitle = (await e2eDecrypt(t.title, circle, t.author, 'title')).text;
        const decBody = (await e2eDecrypt(t.body, circle, t.author, 'body')).text;
        const isMyTopic = t.author === myAddr;
        const opMention = !isMyTopic && myHandle && (hasMention(decTitle, myHandle) || hasMention(decBody, myHandle));
        if (isMyTopic || opMention) {
          items.push({
            tid: t.tid,
            seq: 0,
            cat: t.cat,
            title: decTitle,
            author: t.author,
            author_name: t.author_name,
            created: t.created,
            body: decBody,
            replies: t.replies,
            score: t.score,
            isMention: Boolean(opMention),
            isReply: false,
            isMyTopic: Boolean(isMyTopic)
          });
        }
        if (t.replies <= 0) return;
        const off = Math.max(0, t.replies - 50);
        const rpRaw = await view(circle, 'get_replies', [t.tid, off, 50]).catch(() => null);
        const replies = Array.isArray(rpRaw?.replies) ? rpRaw.replies.map(normReply).filter(Boolean) : [];
        const mySeqs = new Set();
        for (const r of replies) {
          if (!r.hidden && r.author === myAddr) mySeqs.add(r.seq);
        }
        for (const r of replies) {
          if (r.hidden) continue;
          if (r.created > maxEpoch) maxEpoch = r.created;
          if (r.author === myAddr) continue;
          const rBody = (await e2eDecrypt(r.body, circle, r.author, 'body')).text;
          const isMention = Boolean(myHandle && hasMention(rBody, myHandle));
          const isDirectReply = r.parent > 0 && mySeqs.has(r.parent);
          const isTopicReply = isMyTopic;
          if (isMention || isDirectReply || isTopicReply) {
            items.push({
              tid: t.tid,
              seq: r.seq,
              cat: t.cat,
              title: decTitle,
              author: r.author,
              author_name: r.author_name,
              created: r.created,
              body: rBody,
              replies: t.replies,
              score: r.score,
              isMention,
              isReply: Boolean(isDirectReply || isTopicReply),
              isMyTopic: false
            });
          }
        }
      }));
      items.sort((a, b) => (b.created - a.created) || (b.tid - a.tid) || (b.seq - a.seq));
      const cache = recomputeFeedUnread({ key, circle, addr: myAddr, items, byTid: new Map(), unreadCount: 0, maxEpoch });
      st.feedCache = cache;
      return cache;
    })().finally(() => {
      if (feedScanInflight && feedScanInflight.key === key) feedScanInflight = null;
    });
    feedScanInflight = { key, promise };
    return promise;
  }

  function attachMentionAutocomplete(ta, circle) {
    if (!ta || ta.dataset.mentionBound === '1') return;
    ta.dataset.mentionBound = '1';
    const wrap = document.createElement('div');
    wrap.className = 'mention-wrap';
    ta.parentNode.insertBefore(wrap, ta);
    wrap.appendChild(ta);
    const menu = document.createElement('div');
    menu.className = 'mention-menu hidden';
    wrap.appendChild(menu);

    let matches = [];
    let activeIdx = 0;
    let triggerStart = -1;

    const closeMenu = () => {
      matches = [];
      activeIdx = 0;
      triggerStart = -1;
      menu.classList.add('hidden');
      menu.replaceChildren();
    };

    const insertHandle = (handle) => {
      if (triggerStart < 0) return;
      const end = ta.selectionStart || 0;
      const before = ta.value.slice(0, triggerStart);
      const after = ta.value.slice(end);
      const ins = `@${handle} `;
      ta.value = `${before}${ins}${after}`;
      const pos = before.length + ins.length;
      ta.focus();
      try { ta.setSelectionRange(pos, pos); } catch (_) {}
      closeMenu();
    };

    const renderMenu = () => {
      if (!matches.length) { closeMenu(); return; }
      menu.innerHTML = matches.map((u, i) => `
        <button type="button" class="mention-item${i === activeIdx ? ' active' : ''}" data-mi="${i}">
          ${renderAvatarHtml(u.addr, 'xs')}
          <strong>@${esc(u.handle)}</strong>
          <span class="mono">${esc(shortAddr(u.addr))}</span>
        </button>`).join('');
      menu.classList.remove('hidden');
    };

    menu.addEventListener('mousedown', (e) => {
      const btn = e.target.closest('[data-mi]');
      if (!btn) return;
      e.preventDefault();
      const idx = num(btn.getAttribute('data-mi'), -1);
      if (idx >= 0 && matches[idx]) insertHandle(matches[idx].handle);
    });

    const updateSuggestions = async () => {
      const pos = ta.selectionStart || 0;
      const prefix = ta.value.slice(0, pos);
      const m = prefix.match(/(^|[\s(])@([A-Za-z0-9_-]{0,32})$/);
      if (!m) { closeMenu(); return; }
      triggerStart = pos - m[2].length - 1;
      const q = m[2].toLowerCase();
      const dir = await ensureUserDir(circle);
      const curPos = ta.selectionStart || 0;
      if (curPos !== pos) return;
      const myLow = (st.account.signedIn && st.account.handle) ? st.account.handle.toLowerCase() : '';
      const withHandles = dir.list.filter((u) => u.handle);
      const scored = [];
      for (const u of withHandles) {
        const hl = u.handle.toLowerCase();
        const nl = str(u.name).toLowerCase();
        if (!q) {
          if (myLow && hl === myLow) continue;
          scored.push({ u, rank: 1 });
        } else if (hl.startsWith(q)) {
          scored.push({ u, rank: 0 });
        } else if (hl.includes(q) || nl.includes(q)) {
          scored.push({ u, rank: 1 });
        }
      }
      scored.sort((a, b) => (a.rank - b.rank) || a.u.handle.localeCompare(b.u.handle));
      matches = scored.slice(0, 8).map((x) => x.u);
      activeIdx = 0;
      renderMenu();
    };

    ta.addEventListener('input', () => { updateSuggestions().catch(() => {}); });
    ta.addEventListener('click', () => { updateSuggestions().catch(() => {}); });
    ta.addEventListener('blur', () => { setTimeout(closeMenu, 150); });
    ta.addEventListener('keydown', (e) => {
      if (menu.classList.contains('hidden') || !matches.length) return;
      if (e.key === 'ArrowDown') {
        e.preventDefault();
        activeIdx = (activeIdx + 1) % matches.length;
        renderMenu();
      } else if (e.key === 'ArrowUp') {
        e.preventDefault();
        activeIdx = (activeIdx - 1 + matches.length) % matches.length;
        renderMenu();
      } else if (e.key === 'Enter' || e.key === 'Tab') {
        e.preventDefault();
        insertHandle(matches[activeIdx].handle);
      } else if (e.key === 'Escape') {
        e.preventDefault();
        closeMenu();
      }
    });
  }

  async function renderPersonalFeed(route, gen = navGen) {
    const app = $('app');
    const m = route.active.meta;
    const cats = m.categories || ['general'];
    if (!st.account.signedIn) {
      if (!isGen(gen)) return;
      app.innerHTML = `
        <div class="cat-bar"><span>my feed</span></div>
        <div class="box form-grid">
          <div class="muted">sign in to view topics you started, replies to your posts, and @mentions across this circle.</div>
          <div class="form-row"><button type="button" id="feed-signin-btn" class="btn btn-primary">sign in / register</button></div>
        </div>`;
      const btn = $('feed-signin-btn');
      if (btn) btn.onclick = () => openAccountModal('signin', btn);
      return;
    }
    if (m.privacy_mode === 1 && !st.e2eKey) {
      if (!isGen(gen)) return;
      app.innerHTML = `
        <div class="cat-bar"><span>my feed</span></div>
        <div class="box muted">unlock the forum passphrase above to scan encrypted mentions and replies.</div>`;
      return;
    }
    if (!isGen(gen)) return;
    app.innerHTML = '<div class="cat-bar"><span>my feed</span></div><div class="box muted pending-box">scanning recent topics for mentions and replies...</div>';
    const feed = await scanPersonalFeed(route.active.circle, m, false);
    if (!isGen(gen)) return;
    const items = feed?.items || [];
    applyFeedIndicators(app);
    let tab = route.sp.get('tab') || 'all';
    if (!['all', 'mentions', 'replies', 'mine'].includes(tab)) tab = 'all';

    const drawFeed = () => {
      if (!isGen(gen)) return;
      const cntAll = items.length;
      const cntMentions = items.filter((x) => x.isMention).length;
      const cntReplies = items.filter((x) => x.isReply).length;
      const cntMine = items.filter((x) => x.isMyTopic).length;
      const unread = feed?.unreadCount || 0;
      const filtered = items.filter((x) => {
        if (tab === 'mentions') return x.isMention;
        if (tab === 'replies') return x.isReply;
        if (tab === 'mine') return x.isMyTopic;
        return true;
      });
      const rows = filtered.length
        ? filtered.map((it) => {
          const href = `${routeHref(`${route.prefix}/t/${it.tid}`)}${it.seq > 0 ? `#r-${it.seq}` : ''}`;
          const pills = [
            it.isMention ? '<span class="badge notif-mention">@mentioned</span>' : '',
            it.isReply ? '<span class="badge notif-reply">replied</span>' : '',
            it.isMyTopic ? '<span class="badge">your topic</span>' : ''
          ].join('');
          const cleanExcerpt = stripCodeForMentions(it.body).replace(/\s+/g, ' ').trim();
          const excerpt = cleanExcerpt.length > 180 ? `${cleanExcerpt.slice(0, 180)}...` : cleanExcerpt;
          const byLabel = renderAuthorLabelSync(it.author, it.author_name, false);
          return `<tr class="${it.unread ? 'feed-row-unread' : ''}">
            <td class="num muted col-hide-sm">#${it.tid}${it.seq > 0 ? `:${it.seq}` : ''}</td>
            <td>
              <div class="topic-title"><a href="${esc(href)}">${esc(it.title)}</a>${pills}</div>
              <div class="topic-sub"><a href="${esc(routeHref(`${route.prefix}/c/${it.cat}`))}">${esc(cats[it.cat] || 'general')}</a> | by ${renderAvatarHtml(it.author, 'xs')}<a class="author-link" href="${esc(routeHref(`/u/${it.author}`))}" data-author-id="${esc(it.author)}" data-author-raw="${esc(it.author_name)}">${byLabel}</a></div>
              <div class="feed-mobile-meta">#${it.tid}${it.seq > 0 ? `:${it.seq}` : ''} | epoch ${it.created}</div>
              ${excerpt ? `<div class="feed-excerpt">${esc(excerpt)}</div>` : ''}
            </td>
            <td class="num muted nowrap col-hide-sm">epoch ${it.created}</td>
          </tr>`;
        }).join('')
        : `<tr><td colspan="3" class="muted">no ${tab === 'all' ? 'activity' : tab} yet in the latest 25 topics.</td></tr>`;

      app.innerHTML = `
        <div class="cat-bar">
          <span>my feed${st.account.handle ? ` (@${esc(st.account.handle)})` : ''}</span>
          <div class="cat-bar-right">
            ${unread > 0 ? '<button type="button" id="feed-mark-read" class="btn btn-sm">mark all read</button>' : ''}
          </div>
        </div>
        <div class="filter-bar">
          <button type="button" class="filter-pill${tab === 'all' ? ' active' : ''}" data-feed-tab="all">all (${cntAll})</button>
          <button type="button" class="filter-pill${tab === 'mentions' ? ' active' : ''}" data-feed-tab="mentions">mentions (${cntMentions})</button>
          <button type="button" class="filter-pill${tab === 'replies' ? ' active' : ''}" data-feed-tab="replies">replies (${cntReplies})</button>
          <button type="button" class="filter-pill${tab === 'mine' ? ' active' : ''}" data-feed-tab="mine">my topics (${cntMine})</button>
        </div>
        <div class="table-wrap"><table class="board feed-table">
          <thead><tr><th class="num col-hide-sm">ID</th><th>Activity</th><th class="num col-hide-sm">Epoch</th></tr></thead>
          <tbody>${rows}</tbody>
        </table></div>`;
      normalizeCase(app);
      hydrateAuthors(app, null, gen).catch(() => {});

      const markBtn = $('feed-mark-read');
      if (markBtn) {
        markBtn.onclick = () => {
          markAllFeedSeen(route.active.circle, st.account.address, Math.max(num(feed?.maxEpoch), num(m.epoch)));
          drawFeed();
        };
      }
      app.onclick = (e) => {
        const tb = e.target.closest('[data-feed-tab]');
        if (!tb) return;
        tab = tb.getAttribute('data-feed-tab') || 'all';
        drawFeed();
      };
    };

    drawFeed();
  }

  function renderTopicsTable(threads, rowsHtml) {
    return `<div class="table-wrap"><table class="board topics-table${threads.length ? '' : ' is-empty'}">
        <thead><tr><th class="num">ID</th><th>Topic</th><th class="num">Replies</th><th class="num">Score</th><th class="num">Last Activity</th></tr></thead>
        <tbody id="topics-tbody">${rowsHtml}</tbody>
      </table></div>`;
  }

  async function renderThreadRows(threads, cats, prefix, circle, pmode, showModPin = false) {
    if (!threads.length) return '<tr><td colspan="5" class="muted">No topics found.</td></tr>';
    const items = [];
    for (const t of threads) {
      const dec = t.hidden ? { text: '[hidden]', ok: true, plaintext: false } : await e2eDecrypt(t.title, circle, t.author, 'title');
      const unencBadge = pmode === 1 && !t.hidden && dec.plaintext ? '<span class="badge err">UNENCRYPTED</span>' : '';
      const badges = [
        t.pinned ? '<span class="badge ok">pinned</span>' : '',
        t.locked ? '<span class="badge arch">LOCKED</span>' : '',
        t.hidden ? '<span class="badge err">HIDDEN</span>' : '',
        unencBadge,
        t.media ? '<span class="badge img">IMG</span>' : '',
        BigInt(t.tips) > 0n ? `<span class="badge tip" data-usd-raw="${esc(t.tips)}" data-usd-mode="title" data-title-base="total tips received">${esc(fmtUnit(t.tips, true))}</span>` : ''
      ].join('');
      const authorLabel = renderAuthorLabelSync(t.author, t.author_name, true);
      const pinBtn = showModPin ? `<button type="button" class="btn btn-pin-quick" data-quick-pin="${t.tid}" data-pinned="${t.pinned ? '1' : '0'}">${t.pinned ? 'unpin' : 'pin'}</button>` : '';
      const last = t.last_activity?.seq ? t.last_activity : null;
      items.push(`<tr data-topic-row="${t.tid}" data-pinned="${t.pinned ? '1' : '0'}">
        <td class="num muted">#${t.tid}</td>
        <td>
          <div class="topic-title"><a href="${esc(routeHref(`${prefix}/t/${t.tid}`))}">${esc(dec.text)}</a><span data-topic-notif="${t.tid}">${renderTopicNotifHtml(circle, t.tid)}</span>${badges}${pinBtn}</div>
          <div class="topic-sub"><a href="${esc(routeHref(`${prefix}/c/${t.cat}`))}">${esc(cats[t.cat] || 'general')}</a> | by ${renderAvatarHtml(t.author, 'xs')}<a class="author-link" href="${esc(routeHref(`/u/${t.author}`))}" data-author-id="${esc(t.author)}" data-author-raw="${esc(t.author_name)}" data-author-short="1">${authorLabel}</a></div>
          <div class="topic-mobile-meta">#${t.tid} | ${t.replies} ${t.replies === 1 ? 'reply' : 'replies'} | score ${t.score}</div>
        </td>
        <td class="num">${t.replies}</td>
        <td class="num">${t.score}</td>
        <td class="num" data-topic-last="${t.tid}">${formatTopicLastCell(t, last)}</td>
      </tr>`);
    }
    return items.join('');
  }

  function renderBoardFilterBar(cats, activeCat, prefix) {
    let html = `<div class="filter-bar board-filters" role="group" aria-label="Filter topics by board"><span class="muted">Board:</span>`;
    html += `<a class="filter-pill${activeCat < 0 ? ' active' : ''}" href="${esc(routeHref(`${prefix}/`))}">Recent Topics</a>`;
    cats.forEach((c, i) => {
      html += `<a class="filter-pill${activeCat === i ? ' active' : ''}" href="${esc(routeHref(`${prefix}/c/${i}`))}">${esc(c)}</a>`;
    });
    html += '</div>';
    return html;
  }

  function wireFeedComposer(route) {
    const m = route.active.meta;
    const ntPicker = wireImagePicker(
      { file: 'nt-file', btn: 'nt-attach', clr: 'nt-attach-clr', info: 'nt-attach-info', img: 'nt-attach-img' },
      'nt-body', m.max_media_kb, m.privacy_mode === 1
    );
    attachMentionAutocomplete($('nt-body'), route.active.circle);
    const tBtn = $('toggle-compose');
    if (tBtn) {
      tBtn.onclick = () => {
        if (!effectiveAddr()) return openAccountModal('register', tBtn);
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
        if (m.privacy_mode !== 1 && (utf8Len(rawTitle) > 140 || utf8Len(rawBody) > 4096)) {
          return flashBanner('tx-banner', 'Title (max 140 UTF-8 bytes) or body (max 4096 UTF-8 bytes) is too long.', 'err');
        }
        if (m.privacy_mode === 1 && (!st.e2eKey || st.e2eWarn)) {
          return flashBanner('tx-banner', st.e2eWarn || 'Unlock the forum passphrase first.', 'err');
        }
        try {
          sBtn.disabled = true;
          let media = '';
          const att = ntPicker.get();
          if (att) media = await uploadNativeMedia(att, route.active.circle, m.privacy_mode);
          const title = m.privacy_mode === 1 ? await e2eEncrypt(rawTitle, route.active.circle, st.account.address, 'title') : rawTitle;
          const body = m.privacy_mode === 1 ? await e2eEncrypt(rawBody, route.active.circle, st.account.address, 'body') : rawBody;
          const item = stageCircleCall('create_thread', [num($('nt-cat').value), title, body, media], {
            label: `new topic: ${rawTitle.slice(0, 28)}`
          });
          if (!item) { sBtn.disabled = false; return; }
          await item.stagedPromise;
          $('nt-title').value = '';
          $('nt-body').value = '';
          ntPicker.clear();
          $('compose-panel').hidden = true;
          sBtn.disabled = false;
        } catch (err) {
          flashBanner('tx-banner', err.message || String(err), 'err');
          sBtn.disabled = false;
        }
      };
    }
    const app = $('app');
    app.onclick = (e) => {
      const b = e.target.closest('[data-quick-pin]');
      if (!b) return;
      const tid = num(b.getAttribute('data-quick-pin'));
      const act = b.getAttribute('data-pinned') === '1' ? 'unpin' : 'pin';
      stageCircleCall('mod_action', [act, tid, 0, ''], {
        label: `${act} topic #${tid}`,
        actionKey: `mod:${act}:${tid}:0`,
        markerSel: `[data-quick-pin="${tid}"]`,
        markerText: 'staged'
      });
    };
  }

  async function renderFeed(route, cat = -1, gen = navGen) {
    const app = $('app');
    const m = route.active.meta;
    const cats = m.categories || ['General'];
    const whole = cat >= 0 && route.page === 1 && m.thread_count <= 20 && /^forum-wasm\/2\.[78]$/.test(m.version);
    const listing = Promise.all([
      view(route.active.circle, 'get_threads', [whole ? -1 : cat, route.page, 20]),
      view(route.active.circle, 'get_boards', []).catch(() => null)
    ]);
    const directory = ensureUserDir(route.active.circle);
    const [data, boardsRes] = await listing;
    if (!isGen(gen)) return;
    const all = Array.isArray(data?.threads) ? data.threads.map(normThread).filter(Boolean) : [];
    let rawBoards = boardsRes?.boards;
    if (!Array.isArray(rawBoards)) {
      rawBoards = [];
      for (let i = 0; i < cats.length; i++) {
        if (!isGen(gen)) return;
        const p = await view(route.active.circle, 'get_threads', [i, 1, 1]).catch(() => null);
        rawBoards.push({ cat: i, count: num(p?.total), latest: p?.threads?.[0] || null });
      }
      if (!isGen(gen)) return;
    }
    const byCat = new Map(rawBoards.map((b) => [num(b.cat), b]));
    const boards = cats.map((_, i) => {
      const b = byCat.get(i);
      const latest = normThread(b?.latest);
      if (latest) {
        latest.cat = i;
        if (b.latest.replies == null) latest.replies = -1;
      }
      return { cat: i, count: Math.max(0, num(b?.count)), latest };
    });
    const batch = prepareActivity(route, all, boards);
    const threads = whole ? all.filter((t) => t.cat === cat) : all;
    const total = whole ? threads.length : Math.max(0, num(data?.total));
    const heading = cat < 0 ? 'Recent Topics' : (cats[cat] || `Board #${cat}`);
    const totalPages = Math.max(1, Math.ceil(total / 20));
    const base = cat < 0 ? `${route.prefix}/` : `${route.prefix}/c/${cat}`;
    const eff = effectiveAddr();
    const isMod = st.userRole >= 1 || (eff && eff === m.owner);
    const canPost = !m.archived && (!m.read_only || st.userRole >= 2);
    const mediaAllowed = m.media_enabled !== false || isMod;
    const rowsHtml = await renderThreadRows(threads, cats, route.prefix, route.active.circle, m.privacy_mode, isMod && !m.archived);
    if (!isGen(gen)) return;
    const catOpts = cats.map((c, i) => `<option value="${i}"${cat === i ? ' selected' : ''}>${esc(c)}</option>`).join('');

    const bItems = [];
    for (const { cat: i, count: cnt, latest: best } of boards) {
      let lastHtml = '<span class="muted">no topics yet</span>';
      let bestTid = 0;
      if (best) {
        bestTid = best.tid;
        const bestReply = best.last_activity?.seq ? best.last_activity : null;
        const dec = best.hidden ? { text: '[hidden]' } : await e2eDecrypt(str(best.title), route.active.circle, best.author, 'title');
        if (!isGen(gen)) return;
        lastHtml = formatBoardLatestHtml(route.prefix, best, dec.text, bestReply);
      }
      bItems.push(`<tr class="${cat === i ? 'active-board' : ''}" data-board-row="${i}">
        <td class="board-name"><a href="${esc(routeHref(`${route.prefix}/c/${i}`))}">${esc(cats[i])}</a><div class="board-mobile-count">${cnt} ${cnt === 1 ? 'topic' : 'topics'}</div></td>
        <td class="num col-hide-sm">${cnt}</td>
        <td data-board-latest="${i}"${bestTid ? ` data-board-tid="${bestTid}"` : ''}>${lastHtml}</td>
      </tr>`);
    }
    const boardsBlock = `
      <div class="cat-bar">
        <span>Boards</span>
        <div class="cat-bar-right">
          <button type="button" class="btn btn-sm mobile-jump-btn">topics &darr;</button>
          ${st.userRole >= 2 || (eff && eff === m.owner) ? `<a class="btn btn-sm" href="${esc(routeHref(`${route.prefix}/admin`))}">Manage Boards</a>` : ''}
        </div>
      </div>
      <div class="table-wrap"><table class="board boards-table">
        <thead><tr><th>Board</th><th class="num col-hide-sm">Topics</th><th>Latest Activity</th></tr></thead>
        <tbody id="boards-tbody">${bItems.join('')}</tbody>
      </table></div>`;

    const crumbs = cat >= 0
      ? `<div class="crumbs"><a href="${esc(routeHref(`${route.prefix}/`))}">Board Index</a> <span>&rsaquo;</span> <span>${esc(heading)}</span></div>`
      : '';
    const noticeRo = m.read_only ? '<div class="banner">This forum is currently in read-only mode (admin lock active).</div>' : '';

    if (!isGen(gen)) return;
    app.innerHTML = `
      ${noticeRo}
      ${crumbs}
      ${boardsBlock}
      <div id="recent-topics" class="cat-bar" tabindex="-1">
        <span>${esc(heading)} (${total})</span>
        <div class="cat-bar-right">
          ${canPost ? `<button type="button" id="toggle-compose" class="btn btn-accent btn-sm">+ New Topic</button>` : ''}
        </div>
      </div>
      ${renderBoardFilterBar(cats, cat, route.prefix)}
      <div id="compose-panel" class="box form-grid" hidden>
        <div class="form-row">
          <select id="nt-cat" class="input input-inline">${catOpts}</select>
          <input id="nt-title" class="input flex-1" type="text" maxlength="140" placeholder="topic title">
        </div>
        <textarea id="nt-body" class="input" rows="5" maxlength="4096" placeholder="write your post..."></textarea>
        ${mediaAllowed ? `
        <div class="attach-bar">
          <input id="nt-file" type="file" accept="image/*" hidden>
          <button type="button" id="nt-attach" class="btn">attach image</button>
          <button type="button" id="nt-attach-clr" class="btn btn-danger" hidden>remove</button>
          <span id="nt-attach-info" class="muted">markdown, code blocks, and pasted images supported (max ${m.max_media_kb} KB, metadata stripped)</span>
        </div>
        <img id="nt-attach-img" class="attach-preview" alt="attachment preview" hidden>` : '<div class="muted">image uploads are currently disabled by forum settings.</div>'}
        <div class="form-row">
          <button type="button" id="nt-submit" class="btn btn-primary">publish topic</button>
          <button type="button" id="nt-cancel" class="btn">cancel</button>
          <span class="muted">${eff ? `posting as ${st.account.handle ? '@' + esc(st.account.handle) : esc(shortAddr(eff))}` : 'sign in or register to publish'}</span>
        </div>
      </div>
      ${renderTopicsTable(threads, rowsHtml)}
      <div class="pager">
        <span>Page ${route.page} of ${totalPages}</span>
        <div>
          ${route.page > 1 ? `<a class="btn" href="${esc(routeHref(base, { page: route.page - 1 }))}">Prev</a>` : ''}
          ${route.page < totalPages ? `<a class="btn" href="${esc(routeHref(base, { page: route.page + 1 }))}">Next</a>` : ''}
        </div>
      </div>`;

    app.querySelector('.mobile-jump-btn').onclick = () => {
      const topics = $('recent-topics');
      topics.focus({ preventScroll: true });
      topics.scrollIntoView();
    };
    wireFeedComposer(route);
    hydrateListing(app, directory, batch, gen);
  }

  async function renderThread(route, tid, gen = navGen) {
    const app = $('app');
    const m = route.active.meta;
    const offset = route.offset > 0 ? route.offset : (route.page - 1) * 50;
    const [thRaw, rpRaw] = await Promise.all([
      view(route.active.circle, 'get_thread', [tid]),
      view(route.active.circle, 'get_replies', [tid, offset, 50]).catch(() => null)
    ]);
    if (!isGen(gen)) return;
    const th = normThread(thRaw);
    if (!th) { app.innerHTML = '<div class="box">Topic not found in this circle.</div>'; return; }
    const rpTotal = Math.max(0, num(rpRaw?.total));
    const rpNext = Math.max(0, num(rpRaw?.next_offset));
    const replies = Array.isArray(rpRaw?.replies) ? rpRaw.replies.map(normReply).filter(Boolean) : [];
    const cats = m.categories || [];
    const eff = effectiveAddr();
    const isMod = st.userRole >= 1 || (eff && eff === m.owner);
    const writable = !m.archived;
    const unit = unitLabel();
    const decThTitle = th.hidden ? { text: '[hidden]', ok: false, plaintext: false } : await e2eDecrypt(th.title, route.active.circle, th.author, 'title');
    const decThBody = th.hidden ? { text: '[hidden by moderator]', ok: false, plaintext: false } : await e2eDecrypt(th.body, route.active.circle, th.author, 'body');
    if (!isGen(gen)) return;

    const postMap = new Map();
    const buildPost = (opts) => {
      const isOwn = Boolean(eff && eff === opts.author);
      const canEdit = writable && isOwn && (!th.locked || isMod) && !opts.hidden && opts.decryptOk;
      const canHide = isMod;
      const pKey = `${opts.tt}:${opts.tid}:${opts.seq}`;
      postMap.set(pKey, opts);
      const unenc = m.privacy_mode === 1 && !opts.hidden && opts.plaintext ? ' <span class="badge err">UNENCRYPTED</span>' : '';
      const postAnchor = opts.tt === 0 ? `op-${opts.tid}` : `r-${opts.seq}`;
      const tipHeadHtml = BigInt(opts.tips) > 0n
        ? `<span class="tip-pill" data-usd-raw="${esc(opts.tips)}" data-usd-mode="title" data-title-base="total tips received" title="total tips received">tips: ${esc(fmtUnit(opts.tips, true))}</span>`
        : '';
      const headRightParts = [tipHeadHtml, opts.headRight ? `<span>${esc(opts.headRight)}</span>` : ''].filter(Boolean).join('');
      const modBtnsHtml = [
        canEdit ? `<button type="button" class="btn btn-sm" data-act="edit-toggle" data-tt="${opts.tt}" data-tid="${opts.tid}" data-seq="${opts.seq}">edit</button>` : '',
        writable ? `<button type="button" class="btn btn-sm" data-act="flag" data-tt="${opts.tt}" data-tid="${opts.tid}" data-seq="${opts.seq}">flag</button>` : '',
        writable && isMod && opts.tt === 0 ? `<button type="button" class="btn btn-sm" data-act="mod" data-mact="${th.pinned ? 'unpin' : 'pin'}" data-a1="${th.tid}" data-a2="0">${th.pinned ? 'unpin' : 'pin'}</button>` : '',
        writable && isMod && opts.tt === 0 ? `<button type="button" class="btn btn-sm" data-act="mod" data-mact="${th.locked ? 'unlock' : 'lock'}" data-a1="${th.tid}" data-a2="0">${th.locked ? 'unlock' : 'lock'}</button>` : '',
        canHide ? `<button type="button" class="btn btn-sm btn-danger" data-act="mod" data-mact="${opts.hidden ? 'unhide' : 'hide'}" data-a1="${opts.tid}" data-a2="${opts.seq}">${opts.hidden ? 'unhide' : 'hide'}</button>` : ''
      ].filter(Boolean).join('');
      return `
      <table id="${postAnchor}" class="post-table${opts.nested ? ' nested-reply' : ''}" data-post-key="${pKey}">
        <colgroup><col class="col-author"><col></colgroup>
        <tr class="post-head"><td colspan="2"><div class="post-head-flex"><span><a class="post-num" href="#${postAnchor}">${esc(opts.headLabel)}</a> | ${esc(opts.headMeta)}${unenc}</span>${headRightParts ? `<span class="post-head-right">${headRightParts}</span>` : ''}</div></td></tr>
        <tr>
          <td class="post-author">
            <div class="post-author-wrap">
              <div class="post-author-id">
                <a href="${esc(routeHref(`/u/${opts.author}`))}" aria-label="${esc(opts.name || shortAddr(opts.author))}">${renderAvatarHtml(opts.author, 'md')}</a>
                <div class="post-author-meta">
                  <a class="uname" href="${esc(routeHref(`/u/${opts.author}`))}" data-author-id="${esc(opts.author)}" data-author-raw="${esc(opts.name)}">${renderAuthorLabelSync(opts.author, opts.name, false)}</a>
                  <div class="rank">${esc(ROLE[opts.role] || 'member')}</div>
                </div>
              </div>
              ${renderAuthorBioHtml(opts.author)}
              <div class="post-author-side">
                <div class="stat weight-stat">${renderWeightBadgeHtml(opts.author, 'weight: ')}</div>
                <div class="addr" title="${esc(opts.author)}"><span class="full-only">${esc(opts.author)}</span><span class="short-only">${esc(shortAddr(opts.author))}</span></div>
              </div>
            </div>
          </td>
          <td class="post-body-cell">
            <div class="post-text">${opts.hidden ? esc(opts.body) : renderPostBody(opts.body)}</div>
            ${!opts.hidden && opts.media ? `<div class="post-media-slot" data-media="${esc(opts.media)}"><span class="muted">loading onchain media...</span></div>` : ''}
            <div class="post-actions">
              <div class="post-actions-main">
                <span class="vote-pill${opts.score > 0 ? ' pos' : opts.score < 0 ? ' neg' : ''}" title="net upvotes">${opts.score >= 0 ? '▲' : '▼'} ${opts.score}</span>
                ${writable && !isOwn ? `<button type="button" class="btn btn-sm" data-act="vote" data-tt="${opts.tt}" data-tid="${opts.tid}" data-seq="${opts.seq}" data-delta="1">upvote</button>` : ''}
                ${writable && !isOwn ? `<button type="button" class="btn btn-sm" data-act="vote" data-tt="${opts.tt}" data-tid="${opts.tid}" data-seq="${opts.seq}" data-delta="-1">downvote</button>` : ''}
                ${writable && !isOwn ? `<button type="button" class="btn btn-sm" data-act="tip-toggle" data-tt="${opts.tt}" data-tid="${opts.tid}" data-seq="${opts.seq}">tip ${esc(unit)}</button>` : ''}
                ${writable && opts.tt === 1 && !th.locked ? `<button type="button" class="btn btn-sm" data-act="reply-to" data-seq="${opts.seq}">reply</button>` : ''}
              </div>
              ${modBtnsHtml ? `<div class="post-actions-mod">${modBtnsHtml}</div>` : ''}
            </div>
            ${writable && !isOwn ? `
            <div class="inline-edit" data-tip-box="${pKey}" hidden>
              <div class="form-row">
                <button type="button" class="btn btn-sm" data-tip-send="0.05" data-tip-key="${pKey}" data-tt="${opts.tt}" data-tid="${opts.tid}" data-seq="${opts.seq}" data-usd-raw="${esc(parseUnitRaw('0.05') || '0')}" data-usd-mode="title" data-title-base="send 0.05 ${esc(unit)}">0.05 ${esc(unit)}</button>
                <button type="button" class="btn btn-sm" data-tip-send="0.1" data-tip-key="${pKey}" data-tt="${opts.tt}" data-tid="${opts.tid}" data-seq="${opts.seq}" data-usd-raw="${esc(parseUnitRaw('0.1') || '0')}" data-usd-mode="title" data-title-base="send 0.1 ${esc(unit)}">0.1 ${esc(unit)}</button>
                <button type="button" class="btn btn-sm" data-tip-send="0.5" data-tip-key="${pKey}" data-tt="${opts.tt}" data-tid="${opts.tid}" data-seq="${opts.seq}" data-usd-raw="${esc(parseUnitRaw('0.5') || '0')}" data-usd-mode="title" data-title-base="send 0.5 ${esc(unit)}">0.5 ${esc(unit)}</button>
                <input type="text" class="input input-inline input-sm" placeholder="custom ${esc(unit)}" data-tip-custom="${pKey}">
                <button type="button" class="btn btn-primary btn-sm" data-tip-custom-go="${pKey}" data-tip-key="${pKey}" data-tt="${opts.tt}" data-tid="${opts.tid}" data-seq="${opts.seq}">send tip</button>
              </div>
              <div class="tip-msg muted hidden" data-tip-usd-hint></div>
              <div class="tip-msg muted" data-tip-msg="${pKey}"></div>
            </div>` : ''}
            ${canEdit ? `
            <div class="inline-edit form-grid" data-edit-box="${pKey}" hidden>
              ${opts.tt === 0 ? `<input type="text" class="input" data-edit-title value="${esc(opts.rawTitle || '')}">` : ''}
              <textarea class="input" rows="4" data-edit-body>${esc(opts.rawBody || '')}</textarea>
              <input type="text" class="input" data-edit-media value="${esc(opts.media || '')}" placeholder="optional media path">
              <div class="form-row">
                <button type="button" class="btn btn-primary" data-edit-save="${pKey}" data-tt="${opts.tt}" data-tid="${opts.tid}" data-seq="${opts.seq}">save edit</button>
              </div>
            </div>` : ''}
          </td>
        </tr>
      </table>`;
    };

    const catLabel = cats[th.cat] || 'General';
    let html = `<div class="crumbs"><a href="${esc(routeHref(`${route.prefix}/`))}">Board Index</a> <span>&rsaquo;</span> <a href="${esc(routeHref(`${route.prefix}/c/${th.cat}`))}">${esc(catLabel)}</a> <span>&rsaquo;</span> <span>#${th.tid} ${esc(decThTitle.text)}</span></div>`;
    html += `<div class="cat-bar"><span>#${th.tid} ${esc(decThTitle.text)}</span><span>${esc(catLabel)}</span></div>`;
    html += buildPost({
      tt: 0, tid: th.tid, seq: 0, nested: false,
      headLabel: `OP #${th.tid}`,
      headMeta: `epoch ${th.created}${th.edited ? ` (edited ${th.edited})` : ''}`,
      headRight: `${th.pinned ? '[pinned] ' : ''}${th.locked ? '[LOCKED]' : ''}`.trim(),
      author: th.author, name: th.author_name, role: th.author_role,
      score: th.score, tips: th.tips, body: decThBody.text, rawTitle: decThTitle.text, rawBody: decThBody.text,
      decryptOk: decThTitle.ok && decThBody.ok, plaintext: decThTitle.plaintext || decThBody.plaintext,
      hidden: th.hidden, media: th.media
    });

    for (const r of replies) {
      if (r.hidden) {
        if (isMod) {
          html += `<div class="hidden-post-bar"><span>Reply #${r.seq} hidden by moderator (epoch ${r.created})</span>${writable ? `<button type="button" class="btn btn-sm" data-act="mod" data-mact="unhide" data-a1="${th.tid}" data-a2="${r.seq}">Unhide</button>` : ''}</div>`;
        }
        continue;
      }
      const decBody = await e2eDecrypt(r.body, route.active.circle, r.author, 'body');
      if (!isGen(gen)) return;
      html += buildPost({
        tt: 1, tid: th.tid, seq: r.seq, nested: r.parent > 0,
        headLabel: `Reply #${r.seq}${r.parent ? ` -> #${r.parent}` : ''}`,
        headMeta: `epoch ${r.created}${r.edited ? ` (edited ${r.edited})` : ''}`,
        headRight: '',
        author: r.author, name: r.author_name, role: r.author_role,
        score: r.score, tips: r.tips, body: decBody.text, rawBody: decBody.text,
        decryptOk: decBody.ok, plaintext: decBody.plaintext,
        hidden: r.hidden, media: r.media
      });
    }

    if (offset > 0 || rpNext > 0) {
      const base = `${route.prefix}/t/${tid}`;
      const rawStack = (route.sp.get('stack') || '').split(',').map((x) => num(x, -1)).filter((x) => x >= 0);
      const prevOff = rawStack.length ? rawStack[rawStack.length - 1] : Math.max(0, offset - 50);
      const prevStack = rawStack.length > 1 ? rawStack.slice(0, -1).join(',') : '';
      const nextStack = [...rawStack, offset].slice(-64).join(',');
      html += `<div class="pager"><span>Showing replies ${offset + 1}-${offset + replies.length} of ${rpTotal}</span><div>
        ${offset > 0 ? `<a class="btn" href="${esc(routeHref(base, prevOff > 0 ? { offset: prevOff, stack: prevStack } : {}))}">Prev</a>` : ''}
        ${rpNext > 0 ? `<a class="btn" href="${esc(routeHref(base, { offset: rpNext, stack: nextStack }))}">Next</a>` : ''}
      </div></div>`;
    }

    if (writable && !th.locked) {
      const mediaAllowed = m.media_enabled !== false || isMod;
      html += `
        <div class="box form-grid" id="reply-box">
          <div class="form-row">
            <strong>post a reply</strong>
            <span id="reply-parent-tag" class="badge ok" hidden></span>
            <button type="button" id="reply-parent-clear" class="btn btn-sm" hidden>clear parent</button>
          </div>
          <textarea id="rp-body" class="input" rows="4" maxlength="2048" placeholder="write a reply..."></textarea>
          ${mediaAllowed ? `
          <div class="attach-bar">
            <input id="rp-file" type="file" accept="image/*" hidden>
            <button type="button" id="rp-attach" class="btn">attach image</button>
            <button type="button" id="rp-attach-clr" class="btn btn-danger" hidden>remove</button>
            <span id="rp-attach-info" class="muted">markdown, code blocks, and pasted images supported (max ${m.max_media_kb} KB, metadata stripped)</span>
          </div>
          <img id="rp-attach-img" class="attach-preview" alt="attachment preview" hidden>` : ''}
          <div class="form-row">
            <button type="button" id="rp-submit" class="btn btn-primary">${eff ? 'post reply' : 'sign in / register to reply'}</button>
            <span class="muted">${eff ? `replying as ${st.account.handle ? '@' + esc(st.account.handle) : esc(shortAddr(eff))}` : 'persistent onchain forum account, works across devices with zero downloads.'}</span>
          </div>
        </div>`;
    }
    if (!isGen(gen)) return;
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

    app.oninput = (e) => {
      const inp = e.target.closest('[data-tip-custom]');
      if (!inp) return;
      const hint = inp.closest('[data-tip-box]')?.querySelector('[data-tip-usd-hint]');
      if (!hint) return;
      updateTipHint(hint, inp.value.trim(), unit);
    };

    app.onclick = async (e) => {
      const btn = e.target.closest('button');
      if (!btn) return;
      if (btn.hasAttribute('data-copy-code')) {
        const codeText = btn.closest('.code-wrap')?.querySelector('code')?.textContent || '';
        try { await navigator.clipboard.writeText(codeText); } catch (_) {}
        btn.textContent = 'copied';
        setTimeout(() => { btn.textContent = 'copy'; }, 1500);
        return;
      }
      const act = btn.getAttribute('data-act');
      const tipVal = btn.getAttribute('data-tip-send');
      const tipCustomGo = btn.getAttribute('data-tip-custom-go');
      const editSave = btn.getAttribute('data-edit-save');
      try {
        if (act === 'vote') {
          const tt = num(btn.getAttribute('data-tt'));
          const vTid = num(btn.getAttribute('data-tid'));
          const seq = num(btn.getAttribute('data-seq'));
          const delta = num(btn.getAttribute('data-delta'));
          stageCircleCall('vote', [tt, vTid, seq, delta], {
            label: `${delta > 0 ? 'upvote' : 'downvote'} ${tt === 0 ? `topic #${vTid}` : `reply #${seq}`}`,
            actionKey: `vote:${tt}:${vTid}:${seq}:${delta}`,
            markerSel: `button[data-act="vote"][data-tt="${tt}"][data-tid="${vTid}"][data-seq="${seq}"][data-delta="${delta}"]`,
            markerSigning: 'signing',
            markerPending: 'pending',
            markerRefreshing: 'updating'
          });
        } else if (act === 'tip-toggle') {
          const k = `${btn.getAttribute('data-tt')}:${btn.getAttribute('data-tid')}:${btn.getAttribute('data-seq')}`;
          const box = app.querySelector(`[data-tip-box="${k}"]`);
          if (box) box.hidden = !box.hidden;
        } else if (tipVal || tipCustomGo) {
          if (!st.account.signedIn) return openAccountModal('signin', btn);
          const pKey = btn.getAttribute('data-tip-key');
          const postMeta = postMap.get(pKey);
          const msgEl = pKey ? app.querySelector(`[data-tip-msg="${pKey}"]`) : null;
          const boxEl = pKey ? app.querySelector(`[data-tip-box="${pKey}"]`) : null;
          const rawVal = tipVal || app.querySelector(`[data-tip-custom="${tipCustomGo}"]`)?.value;
          const micro = parseUnitRaw(rawVal);
          if (!micro || BigInt(micro) <= 0n) {
            if (msgEl) msgEl.textContent = `Enter a valid ${unit} tip amount.`;
            return flashBanner('tx-banner', `Enter a valid ${unit} tip amount.`, 'err');
          }
          const [bal, tipFee] = await Promise.all([
            fetchBalance(st.account.address, true),
            resolveFee('circle_call', 10000, 0, false, { method: 'tip', meta: route.active.meta, payloadBytes: 16 })
          ]);
          const availRaw = bal ? (bal.raw - pendingStageSpendRaw(st.account.address)) : 0n;
          if (!bal || availRaw < BigInt(micro) + BigInt(tipFee)) {
            const errTxt = `Insufficient forum account balance (${fmtUnit(availRaw > 0n ? availRaw : 0n)} available). Open your Account menu to Add ${unit}.`;
            if (msgEl) msgEl.textContent = errTxt;
            return flashBanner('tx-banner', errTxt, 'err');
          }
          const tTt = num(btn.getAttribute('data-tt'));
          const tTid = num(btn.getAttribute('data-tid'));
          const tSeq = num(btn.getAttribute('data-seq'));
          const tipUsd = fmtRawUsd(micro);
          const okConfirm = await openConfirmModal(`Confirm ${unit} Tip`, [
            `Amount: ${fmtUnit(micro)}${tipUsd ? ` (${tipUsd})` : ''}`,
            `Recipient: ${postMeta?.name || shortAddr(postMeta?.author || '')} (${postMeta?.author || 'unknown'})`,
            `Target: ${tTt === 0 ? `Topic #${tTid}` : `Reply #${tSeq} in Topic #${tTid}`}`,
            `Circle: ${route.active.circle}`,
            `Network fee: ${fmtUnit(tipFee)} (${tipFee} ou)`
          ], `Send ${fmtUnit(micro)}`);
          if (!okConfirm) return;
          if (msgEl) msgEl.textContent = '';
          if (boxEl) boxEl.hidden = true;
          stageCircleCall('tip', [tTt, tTid, tSeq], {
            amountRaw: micro,
            ou: tipFee,
            evictAddr: postMeta?.author || '',
            label: `tip ${fmtUnit(micro, true)} to ${tTt === 0 ? `topic #${tTid}` : `reply #${tSeq}`}`
          });
        } else if (act === 'reply-to') {
          setReplyParent(num(btn.getAttribute('data-seq')));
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
          const tt = num(btn.getAttribute('data-tt'));
          const eTid = num(btn.getAttribute('data-tid'));
          const eSeq = num(btn.getAttribute('data-seq'));
          if (!rawBody) return flashBanner('tx-banner', 'Body cannot be empty.', 'err');
          if (m.privacy_mode !== 1) {
            const maxB = tt === 0 ? 4096 : 2048;
            if (utf8Len(rawBody) > maxB || (tt === 0 && rawTitle && utf8Len(rawTitle) > 140)) {
              return flashBanner('tx-banner', `Edited text exceeds maximum UTF-8 byte length (${maxB} bytes).`, 'err');
            }
          }
          if (m.privacy_mode === 1 && (!st.e2eKey || st.e2eWarn)) {
            return flashBanner('tx-banner', st.e2eWarn || 'Unlock passphrase first.', 'err');
          }
          const postMeta = postMap.get(editSave);
          if (!postMeta || postMeta.author !== st.account.address) {
            return flashBanner('tx-banner', 'Only the original author can edit a post.', 'err');
          }
          const aadAuthor = postMeta.author;
          const title = rawTitle && m.privacy_mode === 1 ? await e2eEncrypt(rawTitle, route.active.circle, aadAuthor, 'title') : rawTitle;
          const body = m.privacy_mode === 1 ? await e2eEncrypt(rawBody, route.active.circle, aadAuthor, 'body') : rawBody;
          btn.disabled = true;
          try {
            const item = stageCircleCall('edit_post', [tt, eTid, eSeq, title, body, media], {
              label: `edit ${tt === 0 ? `topic #${eTid}` : `reply #${eSeq}`}`,
              actionKey: `edit:${tt}:${eTid}:${eSeq}`
            });
            if (!item) { btn.disabled = false; return; }
            await item.stagedPromise;
            if (box) box.hidden = true;
            btn.disabled = false;
          } catch (err) {
            btn.disabled = false;
            throw err;
          }
        } else if (act === 'flag') {
          const reason = prompt('Reason for flagging this post:');
          if (!reason || !reason.trim()) return;
          const fTt = num(btn.getAttribute('data-tt'));
          const fTid = num(btn.getAttribute('data-tid'));
          const fSeq = num(btn.getAttribute('data-seq'));
          stageCircleCall('flag', [fTt, fTid, fSeq, reason.trim()], {
            label: `flag ${fTt === 0 ? `topic #${fTid}` : `reply #${fSeq}`}`,
            actionKey: `flag:${fTt}:${fTid}:${fSeq}`,
            markerSel: `button[data-act="flag"][data-tt="${fTt}"][data-tid="${fTid}"][data-seq="${fSeq}"]`,
            markerText: 'staged'
          });
        } else if (act === 'mod') {
          const mact = btn.getAttribute('data-mact');
          const a1 = num(btn.getAttribute('data-a1'));
          const a2 = num(btn.getAttribute('data-a2'));
          stageCircleCall('mod_action', [mact, a1, a2, ''], {
            label: `${mact} ${a2 ? `reply #${a2}` : `topic #${a1}`}`,
            actionKey: `mod:${mact}:${a1}:${a2}`,
            markerSel: `button[data-act="mod"][data-mact="${mact}"][data-a1="${a1}"][data-a2="${a2}"]`,
            markerText: 'staged'
          });
        }
      } catch (err) {
        flashBanner('tx-banner', err.message || String(err), 'err');
      }
    };

    const rpPicker = wireImagePicker(
      { file: 'rp-file', btn: 'rp-attach', clr: 'rp-attach-clr', info: 'rp-attach-info', img: 'rp-attach-img' },
      'rp-body', m.max_media_kb, m.privacy_mode === 1
    );
    attachMentionAutocomplete($('rp-body'), route.active.circle);
    for (const eb of app.querySelectorAll('[data-edit-body]')) {
      attachMentionAutocomplete(eb, route.active.circle);
    }
    if (st.account.signedIn) {
      let maxEp = Math.max(th.created, th.edited);
      for (const r of replies) maxEp = Math.max(maxEp, r.created, r.edited);
      markTopicSeen(route.active.circle, st.account.address, th.tid, maxEp);
    }
    if (location.hash && /^#r-\d+$/.test(location.hash)) {
      const targetEl = $(location.hash.slice(1));
      if (targetEl) {
        targetEl.classList.add('post-highlight');
        setTimeout(() => targetEl.scrollIntoView({ behavior: 'smooth', block: 'center' }), 60);
      }
    }
    const rpSubmit = $('rp-submit');
    if (rpSubmit) {
      rpSubmit.onclick = async () => {
        if (!effectiveAddr()) return openAccountModal('register', rpSubmit);
        const rawBody = $('rp-body').value.trim();
        if (!rawBody) return flashBanner('tx-banner', 'Reply text is required.', 'err');
        if (m.privacy_mode !== 1 && utf8Len(rawBody) > 2048) {
          return flashBanner('tx-banner', 'Reply exceeds 2048 UTF-8 byte limit.', 'err');
        }
        if (m.privacy_mode === 1 && (!st.e2eKey || st.e2eWarn)) {
          return flashBanner('tx-banner', st.e2eWarn || 'Unlock passphrase first.', 'err');
        }
        try {
          rpSubmit.disabled = true;
          let media = '';
          const att = rpPicker.get();
          if (att) media = await uploadNativeMedia(att, route.active.circle, m.privacy_mode);
          const body = m.privacy_mode === 1 ? await e2eEncrypt(rawBody, route.active.circle, st.account.address, 'body') : rawBody;
          const parent = st.replyParent || 0;
          const item = stageCircleCall('create_reply', [th.tid, parent, body, media], {
            label: parent > 0 ? `reply to #${parent}` : `reply in topic #${th.tid}`
          });
          if (!item) { rpSubmit.disabled = false; return; }
          await item.stagedPromise;
          $('rp-body').value = '';
          rpPicker.clear();
          setReplyParent(0);
          rpSubmit.disabled = false;
        } catch (err) {
          flashBanner('tx-banner', err.message || String(err), 'err');
          rpSubmit.disabled = false;
        }
      };
    }

    hydrateMedia(app, route.active.circle, gen).catch(() => {});
    hydratePostAuthors(app, route.active.circle, gen);
    hydrateBalances(app, true, gen).catch(() => {});
  }

  async function renderUser(addr, gen = navGen) {
    const app = $('app');
    const [results, holder] = await Promise.all([
      Promise.all(st.shards.map((s) => view(s.circle, 'get_user', [addr]).then(normUser).catch(() => null))),
      resolveHolderInfo(addr, false, true)
    ]);
    if (!isGen(gen)) return;
    const newestOk = Boolean(results.length && results[results.length - 1] !== null);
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
      name = u.name;
      bio = u.bio;
      role = u.role;
      banned = u.banned;
      rep = u.rep;
      posts = u.posts;
      tipsIn += BigInt(u.tips_in);
      tipsOut += BigInt(u.tips_out);
    }
    if (newestOk) {
      st.bioCache.set(addr, str(bio).trim());
      scheduleSnapSave();
    }
    const nameCollision = name ? await checkHandleCollision(name, addr) : null;
    if (!isGen(gen)) return;
    const shownName = nameCollision ? `(suppressed: matches @${nameCollision})` : (name || '(unset)');
    const isSelf = newestOk && effectiveAddr() === addr && !st.active.meta.archived;
    app.innerHTML = `
      ${!newestOk ? '<div class="banner err">Unable to read profile from the active circle (RPC error), so profile editing is disabled to prevent overwriting newer data.</div>' : ''}
      <div class="cat-bar"><span>Profile${holder.handle ? ` (@${esc(holder.handle)})` : ''}</span><span>${esc(ROLE[role] || 'Member')}${banned ? ' [BANNED]' : ''}</span></div>
      <div class="table-wrap"><table class="board kv-table">
        <tr><th class="th-label">Username</th><td><div class="profile-id-row">${renderAvatarHtml(addr, 'md')}<div>${holder.handle ? `<strong class="uname">@${esc(holder.handle)}</strong>` : '<span class="muted">(unregistered address)</span>'}</div></div></td></tr>
        <tr><th>Display Name</th><td>${esc(shownName)}</td></tr>
        <tr><th>Forum Account Address</th><td class="mono">${esc(addr)}</td></tr>
        <tr><th>Weight</th><td id="u-weight-cell"><strong>${esc(fmtUnit(holder.totalRaw))}</strong><span class="muted hidden" data-usd-raw="${esc(holder.totalRaw.toString())}" data-usd-mode="parens"></span>${holder.hasFunders ? ' <span class="badge">linked wallet (informational)</span>' : ''}</td></tr>
        <tr id="u-funders-row"${holder.funders.length ? '' : ' hidden'}><th>Linked Wallet</th><td><div id="u-funders-list" class="funder-list">${holder.funders.map((f) => `<div>${esc(f.addr)}</div>`).join('')}</div></td></tr>
        <tr><th>Bio</th><td>${esc(bio || '(none)')}</td></tr>
        <tr><th>Lifetime Posts</th><td>${posts}</td></tr>
        <tr><th>Lifetime Reputation</th><td>${rep}</td></tr>
        <tr><th>Tips Received</th><td>${esc(fmtUnit(tipsIn))}<span class="muted hidden" data-usd-raw="${esc(tipsIn.toString())}" data-usd-mode="parens"></span></td></tr>
        <tr><th>Tips Sent</th><td>${esc(fmtUnit(tipsOut))}<span class="muted hidden" data-usd-raw="${esc(tipsOut.toString())}" data-usd-mode="parens"></span></td></tr>
      </table></div>
      ${isSelf ? `
      <div class="box form-grid">
        <strong>Edit Profile</strong>
        <input id="pr-name" class="input" type="text" maxlength="48" value="${esc(name)}" placeholder="display name">
        <input id="pr-bio" class="input" type="text" maxlength="200" value="${esc(bio)}" placeholder="short bio">
        <div class="form-row"><button type="button" id="pr-save" class="btn btn-primary">Save Profile Onchain</button></div>
      </div>` : ''}`;
    const sv = $('pr-save');
    if (sv) {
      sv.onclick = async () => {
        const newName = $('pr-name').value.trim();
        const newBio = $('pr-bio').value.trim();
        if (utf8Len(newName) > 48 || utf8Len(newBio) > 200) {
          return flashBanner('tx-banner', 'Display name (max 48 bytes) or bio (max 200 bytes) is too long.', 'err');
        }
        if (isReservedName(newName)) return flashBanner('tx-banner', 'This display name is reserved and cannot be used.', 'err');
        const col = await checkHandleCollision(newName, st.account.address);
        if (col) return flashBanner('tx-banner', `This display name matches another user's registered @${col} username.`, 'err');
        try {
          sv.disabled = true;
          const ok = await executeCircleCall('set_profile', [newName, newBio]);
          if (ok) {
            st.bioCache.set(st.account.address, newBio);
            st.userDir = null;
            scheduleSnapSave();
          }
        } catch (err) {
          flashBanner('tx-banner', err.message || String(err), 'err');
          sv.disabled = false;
        }
      };
    }
  }

  async function renderMod(route, gen = navGen) {
    const app = $('app');
    const [fl, ml] = await Promise.all([
      view(route.active.circle, 'get_flags', [0, 30]),
      view(route.active.circle, 'get_mod_log', [0, 30])
    ]);
    if (!isGen(gen)) return;
    const eff = effectiveAddr();
    const isAdmin = st.userRole >= 2 || (eff && eff === route.active.meta.owner);
    const isMod = st.userRole >= 1 || isAdmin;
    const flags = Array.isArray(fl?.flags) ? fl.flags : [];
    const logs = Array.isArray(ml?.logs) ? ml.logs : [];
    const flagRows = flags.length
      ? flags.map((f) => {
        const fid = num(f.fid);
        const fst = num(f.status);
        const ftt = num(f.tt);
        const ftid = num(f.tid);
        const fseq = num(f.seq);
        return `<tr>
          <td class="col-hide-sm">#${fid}</td>
          <td class="col-hide-sm">${esc(FLAG_ST[fst] || fst)}</td>
          <td>${ftt === 0 ? 'Topic' : 'Reply'} #${ftid}${fseq ? `:${fseq}` : ''}<div class="mod-mobile-meta">#${fid} | ${esc(FLAG_ST[fst] || fst)} | by <span class="mono nowrap">${esc(shortAddr(str(f.reporter)))}</span></div></td>
          <td>${esc(str(f.reason))}</td>
          <td class="mono nowrap col-hide-sm">${esc(shortAddr(str(f.reporter)))}</td>
          ${isMod ? `<td>${fst === 0 ? `<button type="button" class="btn btn-sm" data-res-flag="${fid}">Resolve</button>` : ''}</td>` : ''}
        </tr>`;
      }).join('')
      : `<tr><td colspan="${isMod ? 6 : 5}" class="muted">No flags.</td></tr>`;
    const logRows = logs.length
      ? logs.map((l) => {
        const tgt = str(l.target);
        const note = str(l.note);
        const isAddr = CIRCLE_RE.test(tgt);
        const tgtMob = isAddr ? shortAddr(tgt) : tgt;
        return `<tr>
          <td class="col-hide-sm">#${num(l.mid)}</td>
          <td>${esc(str(l.action))}<div class="mod-mobile-meta">#${num(l.mid)}${tgtMob ? ` | <span class="mono${isAddr ? ' nowrap' : ''}">${esc(tgtMob)}</span>` : ''}${note ? ` | ${esc(note)}` : ''} | by <span class="mono nowrap">${esc(shortAddr(str(l.actor)))}</span></div></td>
          <td class="mono col-hide-sm">${esc(tgt)}</td>
          <td class="col-hide-sm">${esc(note)}</td>
          <td class="mono nowrap col-hide-sm">${esc(shortAddr(str(l.actor)))}</td>
          <td class="num col-ep">${num(l.epoch)}</td>
        </tr>`;
      }).join('')
      : '<tr><td colspan="6" class="muted">No moderation actions recorded.</td></tr>';
    app.innerHTML = `
      ${isAdmin && !route.active.meta.archived ? `
      <div class="box form-grid">
        <strong>Member Allowlist (Gated Forums)</strong>
        <div class="form-row">
          <input id="mod-mem-addr" class="input flex-1" placeholder="member wallet address (oct...)">
          <button type="button" id="mod-mem-add" class="btn btn-primary">Allow Member</button>
          <button type="button" id="mod-mem-del" class="btn btn-danger">Revoke</button>
        </div>
      </div>` : ''}
      <div class="cat-bar"><span>Flags (Circle #${route.active.index})</span><span>${num(fl?.total)} total</span></div>
      <div class="table-wrap"><table class="board flags-table"><thead><tr><th class="col-hide-sm">ID</th><th class="col-hide-sm">Status</th><th>Target</th><th>Reason</th><th class="col-hide-sm">Reporter</th>${isMod ? '<th>Action</th>' : ''}</tr></thead><tbody>${flagRows}</tbody></table></div>
      <div class="cat-bar"><span>Moderation Log</span><span>${num(ml?.total)} total</span></div>
      <div class="table-wrap"><table class="board mod-table"><thead><tr><th class="col-hide-sm">ID</th><th>Action</th><th class="col-hide-sm">Target</th><th class="col-hide-sm">Note</th><th class="col-hide-sm">Actor</th><th class="num col-ep">Epoch</th></tr></thead><tbody>${logRows}</tbody></table></div>`;

    app.onclick = (e) => {
      const b = e.target.closest('[data-res-flag]');
      if (!b) return;
      const fid = num(b.getAttribute('data-res-flag'));
      stageCircleCall('mod_action', ['resolve', fid, 0, 'resolved'], {
        label: `resolve flag #${fid}`,
        actionKey: `mod:resolve:${fid}:0`,
        markerSel: `[data-res-flag="${fid}"]`,
        markerText: 'staged'
      });
    };
    const addM = $('mod-mem-add');
    const delM = $('mod-mem-del');
    if (addM) addM.onclick = () => stageCircleCall('set_member', [$('mod-mem-addr').value.trim(), 1], { label: 'allow member' });
    if (delM) delM.onclick = () => stageCircleCall('set_member', [$('mod-mem-addr').value.trim(), 0], { label: 'revoke member' });
  }

  function renderCircles() {
    const rows = st.shards.map((s) => {
      const pct = Math.min(100, Math.round((s.meta.kv_bytes / 33554432) * 1000) / 10);
      return `<tr>
        <td class="num col-hide-sm">#${s.index}</td>
        <td>
          <a href="${esc(routeHref(s.index === st.shards[st.shards.length - 1].index ? '/' : `/s/${s.index}/`))}" class="mono nowrap" title="${esc(s.circle)}"><span class="full-only">${esc(s.circle)}</span><span class="short-only">${esc(shortAddr(s.circle))}</span></a>
          <div class="circle-mobile-meta">#${s.index} | ${s.meta.thread_count} ${s.meta.thread_count === 1 ? 'topic' : 'topics'} | ${s.meta.post_count} ${s.meta.post_count === 1 ? 'reply' : 'replies'} | ${s.meta.kv_entries} (${pct}%)</div>
        </td>
        <td>${s.meta.archived ? '<span class="badge arch">ARCHIVED</span>' : '<span class="badge ok">ACTIVE</span>'}</td>
        <td class="num col-hide-sm">${s.meta.thread_count}</td>
        <td class="num col-hide-sm">${s.meta.post_count}</td>
        <td class="num col-hide-sm">${s.meta.kv_entries} (${pct}%)</td>
      </tr>`;
    }).join('');
    $('app').innerHTML = `
      <div class="cat-bar"><span>Linked Circles</span><span>${st.shards.length} ${st.shards.length === 1 ? 'circle' : 'circles'}</span></div>
      <div class="table-wrap"><table class="board circles-table"><thead><tr><th class="num col-hide-sm">#</th><th>Circle ID</th><th>Status</th><th class="num col-hide-sm">Topics</th><th class="num col-hide-sm">Replies</th><th class="num col-hide-sm">Storage</th></tr></thead><tbody>${rows}</tbody></table></div>`;
  }

  async function renderSearch(route, q, gen = navGen) {
    const query = (q || '').trim().toLowerCase();
    const list = [];
    const seen = new Set();
    let total = 0;
    const pageSize = 25;
    const maxPages = 20;
    for (let pg = 1; pg <= maxPages; pg++) {
      if (!isGen(gen)) return;
      const data = await view(route.active.circle, 'get_threads', [-1, pg, pageSize]);
      if (!isGen(gen)) return;
      if (pg === 1) total = Math.max(0, num(data?.total));
      const batch = Array.isArray(data?.threads) ? data.threads.map(normThread).filter(Boolean) : [];
      if (!batch.length) break;
      for (const t of batch) {
        if (!seen.has(t.tid)) {
          seen.add(t.tid);
          list.push(t);
        }
      }
      if (batch.length < pageSize || list.length >= total) break;
    }
    const hits = [];
    for (const t of list) {
      if (!isGen(gen)) return;
      const title = (await e2eDecrypt(t.title, route.active.circle, t.author, 'title')).text;
      const body = (await e2eDecrypt(t.body, route.active.circle, t.author, 'body')).text;
      if (!query || `${title} ${body} ${t.author_name} ${t.author}`.toLowerCase().includes(query)) hits.push(t);
    }
    if (!isGen(gen)) return;
    const cats = route.active.meta.categories || [];
    const scope = total > list.length ? `scanned ${list.length} of ${total} topics` : `scanned all ${list.length} topics`;
    const batch = prepareActivity(route, hits);
    const rowsHtml = await renderThreadRows(hits, cats, route.prefix, route.active.circle, route.active.meta.privacy_mode);
    if (!isGen(gen)) return;
    $('app').innerHTML = `
      <div class="cat-bar"><span>Search: ${esc(q)}</span><span>${hits.length} matches (${scope} in Circle #${route.active.index})</span></div>
      ${renderTopicsTable(hits, rowsHtml)}`;
    hydrateListing($('app'), ensureUserDir(route.active.circle), batch, gen);
  }

  async function renderUsers(route, gen = navGen) {
    const app = $('app');
    const m = route.active.meta;
    const eff = effectiveAddr();
    const isAdmin = st.userRole >= 2 || (eff && eff === m.owner);
    const isMod = st.userRole >= 1 || isAdmin;
    const data = await view(route.active.circle, 'get_users', [route.page, 50]);
    if (!isGen(gen)) return;
    const total = Math.max(0, num(data?.total));
    const totalPages = Math.max(1, Math.ceil(total / 50));
    const users = Array.isArray(data?.users) ? data.users.map(normUser).filter(Boolean) : [];
    for (const u of users) {
      if (CIRCLE_RE.test(u.addr)) {
        st.bioCache.set(u.addr, str(u.bio).trim());
        if (u.handle) st.handleCache.set(u.addr, u.handle);
      }
    }
    if (users.length) scheduleSnapSave();

    const drawTable = (q, roleF) => {
      const ql = (q || '').trim().toLowerCase();
      const filtered = users.filter((u) => {
        if (roleF === 'admin' && u.role < 2 && u.addr !== m.owner) return false;
        if (roleF === 'mod' && u.role !== 1) return false;
        if (roleF === 'banned' && !u.banned) return false;
        if (!ql) return true;
        return `${u.handle} ${u.name} ${u.bio} ${u.addr}`.toLowerCase().includes(ql);
      });
      const tbody = $('users-tbody');
      if (!tbody) return;
      if (!filtered.length) {
        tbody.innerHTML = `<tr><td colspan="${isMod ? 7 : 6}" class="muted">No matching users.</td></tr>`;
        return;
      }
      tbody.innerHTML = filtered.map((u) => {
        const isOwner = u.addr === m.owner;
        const roleLabel = isOwner ? 'Owner' : (ROLE[u.role] || 'Member');
        const roleCls = isOwner || u.role >= 2 ? 'ok' : (u.role === 1 ? 'img' : '');
        const label = u.handle ? `@${u.handle}` : (u.name || shortAddr(u.addr));
        const sub = u.name && u.handle && u.name.toLowerCase() !== u.handle.toLowerCase() ? `${u.name} | ` : '';
        const myEffectiveRole = eff === m.owner ? 3 : st.userRole;
        const canBan = isMod && !isOwner && myEffectiveRole > u.role;
        const canRole = isAdmin && !isOwner && !m.archived && (eff === m.owner || u.role < 2);
        let actHtml = '';
        if (isMod) {
          actHtml = `<div class="form-row">`;
          if (canRole) {
            actHtml += `<select class="input inline-select" data-role-sel="${esc(u.addr)}">
              <option value="0"${u.role === 0 ? ' selected' : ''}>Member</option>
              <option value="1"${u.role === 1 ? ' selected' : ''}>Moderator</option>
              ${eff === m.owner ? `<option value="2"${u.role === 2 ? ' selected' : ''}>Admin</option>` : ''}
            </select><button type="button" class="btn btn-sm" data-role-save="${esc(u.addr)}">Set Role</button>`;
          }
          if (canBan) {
            actHtml += `<button type="button" class="btn btn-sm${u.banned ? '' : ' btn-danger'}" data-ban-addr="${esc(u.addr)}" data-ban-val="${u.banned ? '0' : '1'}">${u.banned ? 'Unban' : 'Ban'}</button>`;
          }
          if (!canRole && !canBan) actHtml += '<span class="muted">-</span>';
          actHtml += '</div>';
        }
        return `<tr>
          <td>
            <div class="user-row-id">
              <a href="${esc(routeHref(`/u/${u.addr}`))}" aria-label="${esc(label)}">${renderAvatarHtml(u.addr, 'sm')}</a>
              <div class="user-row-meta">
                <div class="topic-title"><a class="author-link" href="${esc(routeHref(`/u/${u.addr}`))}">${esc(label)}</a><span class="user-mobile-role"><span class="badge ${roleCls}">${esc(roleLabel)}</span>${u.banned ? '<span class="badge err">banned</span>' : ''}</span></div>
                ${u.bio ? `<div class="user-bio">${esc(u.bio)}</div>` : ''}
                <div class="topic-sub">${esc(sub)}<span class="mono nowrap">${esc(shortAddr(u.addr))}</span></div>
                <div class="user-mobile-meta">rep ${u.rep} | ${u.posts} ${u.posts === 1 ? 'post' : 'posts'} | epoch ${u.joined}</div>
              </div>
            </div>
          </td>
          <td class="col-hide-sm"><span class="badge ${roleCls}">${esc(roleLabel)}</span>${u.banned ? '<span class="badge err">banned</span>' : ''}</td>
          <td class="col-weight">${renderWeightBadgeHtml(u.addr, '')}</td>
          <td class="num col-hide-sm">${u.rep}</td>
          <td class="num col-hide-sm">${u.posts}</td>
          <td class="num muted col-hide-sm">${u.joined}</td>
          ${isMod ? `<td>${actHtml}</td>` : ''}
        </tr>`;
      }).join('');
      normalizeCase(tbody);
      hydrateBalances(tbody, true, gen);
    };

    app.innerHTML = `
      <div class="cat-bar"><span>Registered Users (Circle #${route.active.index})</span><span>${total} total</span></div>
      <div class="filter-bar">
        <input id="usr-q" class="input input-inline flex-1" type="search" placeholder="filter users..." aria-label="Filter by username, display name, bio or address">
        <select id="usr-rf" class="input input-inline" aria-label="Filter by role">
          <option value="all">All roles</option>
          <option value="admin">Admins &amp; Owner</option>
          <option value="mod">Moderators</option>
          <option value="banned">Banned</option>
        </select>
      </div>
      <div class="table-wrap"><table class="board users-table${isMod ? ' users-table-mod' : ''}">
        <thead><tr><th>User</th><th class="col-hide-sm">Role</th><th class="col-weight">Weight</th><th class="num col-hide-sm">Rep</th><th class="num col-hide-sm">Posts</th><th class="num col-hide-sm">Joined</th>${isMod ? '<th>Actions</th>' : ''}</tr></thead>
        <tbody id="users-tbody"></tbody>
      </table></div>
      ${totalPages > 1 ? `<div class="pager"><span>Page ${route.page} of ${totalPages}</span><div>
        ${route.page > 1 ? `<a class="btn" href="${esc(routeHref(`${route.prefix}/users`, { page: route.page - 1 }))}">Prev</a>` : ''}
        ${route.page < totalPages ? `<a class="btn" href="${esc(routeHref(`${route.prefix}/users`, { page: route.page + 1 }))}">Next</a>` : ''}
      </div></div>` : ''}`;

    drawTable('', 'all');
    $('usr-q').oninput = () => drawTable($('usr-q').value, $('usr-rf').value);
    $('usr-rf').onchange = () => drawTable($('usr-q').value, $('usr-rf').value);

    app.onclick = (e) => {
      const rBtn = e.target.closest('[data-role-save]');
      if (rBtn) {
        const addr = rBtn.getAttribute('data-role-save');
        const sel = app.querySelector(`[data-role-sel="${addr}"]`);
        if (!sel) return;
        const nextRole = num(sel.value);
        stageCircleCall('set_role', [addr, nextRole], {
          label: `set role ${shortAddr(addr)}`,
          actionKey: `role:${addr}`,
          markerSel: `[data-role-save="${addr}"]`,
          markerText: 'staged'
        });
        return;
      }
      const bBtn = e.target.closest('[data-ban-addr]');
      if (bBtn) {
        const addr = bBtn.getAttribute('data-ban-addr');
        const banVal = num(bBtn.getAttribute('data-ban-val'));
        const note = prompt(banVal ? 'Optional reason for banning this user:' : 'Optional reason for unbanning this user:');
        if (note === null) return;
        stageCircleCall('set_ban', [addr, banVal, note.trim()], {
          label: `${banVal ? 'ban' : 'unban'} ${shortAddr(addr)}`,
          actionKey: `ban:${addr}:${banVal}`,
          markerSel: `[data-ban-addr="${addr}"]`,
          markerText: 'staged'
        });
      }
    };
  }

  async function renderAdmin(route, gen = navGen) {
    const app = $('app');
    const m = route.active.meta;
    const eff = effectiveAddr();
    const isAdmin = (st.userRole >= 2 || (eff && eff === m.owner)) && !m.archived;
    const [cad, recent] = await Promise.all([
      fetchEpochCadence(),
      view(route.active.circle, 'get_threads', [-1, 1, 25]).catch(() => ({ threads: [] }))
    ]);
    if (!isGen(gen)) return;
    const secPerEp = cad.sec || 10;
    const cats = [...(m.categories || ['General'])];
    const threads = Array.isArray(recent?.threads) ? recent.threads.map(normThread).filter(Boolean) : [];
    const pinned = threads.filter((t) => t.pinned);
    const unpinned = threads.filter((t) => !t.pinned);
    const dis = isAdmin ? '' : ' disabled';

    const cadText = cad.sec
      ? `Recent cadence: <strong>${cad.sec.toFixed(1)} s / epoch</strong> (median of last ${cad.sample} finalized epochs around #${cad.head})`
      : 'Recent cadence unavailable from RPC (using 10.0 s / epoch estimate)';

    const origBoardCount = cats.length;
    const boardRowsHtml = cats.map((c, i) => `
      <div class="board-edit-row" data-board-row="${i}">
        <span class="board-idx">#${i}</span>
        <input class="input flex-1" type="text" maxlength="32" data-board-in="${i}" data-board-existing="1" value="${esc(c)}"${dis}>
      </div>`).join('');

    const pinRowsHtml = pinned.length
      ? pinned.map((t) => `<tr>
          <td class="num col-hide-sm">#${t.tid}</td>
          <td><a href="${esc(routeHref(`${route.prefix}/t/${t.tid}`))}">${esc(t.title)}</a></td>
          <td class="col-hide-sm">${esc(cats[t.cat] || 'General')}</td>
          <td>${isAdmin ? `<button type="button" class="btn btn-sm" data-adm-pin="${t.tid}" data-act="unpin">Unpin</button>` : ''}</td>
        </tr>`).join('')
      : '<tr><td colspan="4" class="muted">No pinned topics.</td></tr>';

    const pinOpts = unpinned.map((t) => `<option value="${t.tid}">#${t.tid}: ${esc(t.title.slice(0, 72))}</option>`).join('');

    app.innerHTML = `
      ${!isAdmin ? '<div class="banner">Read-only view: sign in with an Admin or Owner account on the active circle to change onchain settings.</div>' : ''}
      <div class="cat-bar"><span>Admin Settings &amp; Anti-Spam Policy</span><span>Enforced Onchain</span></div>
      <div class="box form-grid">
        <div class="cadence-box">
          <span id="cad-summary">${cadText}</span>
        </div>

        <div class="admin-grid">
          <div class="setting-field">
            <label class="field-label" for="pol-reg">New-Account Cooldown (epochs)</label>
            <input id="pol-reg" class="input" type="number" min="0" max="1000000" value="${m.reg_cooldown}"${dis}>
            <span id="pol-reg-est" class="muted"></span>
          </div>
          <div class="setting-field">
            <label class="field-label" for="pol-post">Cooldown Between Posts (epochs)</label>
            <input id="pol-post" class="input" type="number" min="0" max="1000000" value="${m.post_cooldown}"${dis}>
            <span id="pol-post-est" class="muted"></span>
          </div>
          <div class="setting-field">
            <label class="field-label" for="pol-rep-topic">Min Reputation to Create Topics</label>
            <input id="pol-rep-topic" class="input" type="number" min="-1000" max="100000" value="${m.min_rep_topic}"${dis}>
            <span class="muted">Mods and Admins are exempt.</span>
          </div>
          <div class="setting-field">
            <label class="field-label" for="pol-rep-media">Min Reputation to Post Images</label>
            <input id="pol-rep-media" class="input" type="number" min="-1000" max="100000" value="${m.min_rep_media}"${dis}>
            <span class="muted">Applies to uploads and media attachments.</span>
          </div>
          <div class="setting-field">
            <label class="field-label" for="pol-rep-vote">Min Reputation to Vote</label>
            <input id="pol-rep-vote" class="input" type="number" min="-1000" max="100000" value="${m.min_rep_vote}"${dis}>
            <span class="muted">Protects against fresh-account vote brigading.</span>
          </div>
          <div class="setting-field">
            <label class="field-label" for="pol-media-kb">Max Onchain Image Payload (KB, 8-60)</label>
            <input id="pol-media-kb" class="input" type="number" min="8" max="60" value="${m.max_media_kb}"${dis}>
            <span class="muted">Base64 ceiling per uploaded image.</span>
          </div>
        </div>

        <div class="form-grid">
          <label class="check-row"><input id="pol-media-on" type="checkbox"${m.media_enabled !== false ? ' checked' : ''}${dis}> Allow user image uploads</label>
          <label class="check-row"><input id="pol-reg-paused" type="checkbox"${m.reg_paused ? ' checked' : ''}${dis}> Pause new account registrations (existing members stay active)</label>
          <label class="check-row"><input id="pol-ro" type="checkbox"${m.read_only ? ' checked' : ''}${dis}> Emergency read-only mode (blocks all non-admin writes)</label>
        </div>

        ${isAdmin ? `<div class="form-row">
          <button type="button" id="pol-save" class="btn btn-primary">Save Onchain Policy</button>
          <span class="muted">Enforced directly by the WASM Circle program for web, CLI, and RPC callers.</span>
        </div>` : ''}
      </div>

      <div class="cat-bar"><span>Forum Identity &amp; Boards</span><span>${cats.length} / 16 boards</span></div>
      <div class="box form-grid">
        <div class="admin-grid">
          <div class="setting-field">
            <label class="field-label" for="cfg-title">Forum Title</label>
            <input id="cfg-title" class="input" type="text" maxlength="80" value="${esc(m.title)}"${dis}>
          </div>
          <div class="setting-field">
            <label class="field-label" for="cfg-desc">Subtitle / Description</label>
            <input id="cfg-desc" class="input" type="text" maxlength="280" value="${esc(m.description)}"${dis}>
          </div>
        </div>
        <div class="field-label">Boards (existing board indices stay stable so topic links never break)</div>
        <div id="boards-edit-list" class="form-grid">${boardRowsHtml}</div>
        ${isAdmin ? `
        <div class="form-row">
          <input id="new-board-name" class="input flex-1" type="text" maxlength="32" placeholder="new board name (e.g. governance, releases)...">
          <button type="button" id="add-board-btn" class="btn">+ Add Board</button>
        </div>
        <div class="form-row">
          <button type="button" id="cfg-save" class="btn btn-primary">Save Title &amp; Boards</button>
        </div>` : ''}
      </div>

      <div class="cat-bar"><span>Pinned Topics</span><span>${pinned.length} / 16 pinned</span></div>
      <div class="table-wrap"><table class="board">
        <thead><tr><th class="num col-hide-sm">ID</th><th>Topic</th><th class="col-hide-sm">Board</th><th>Action</th></tr></thead>
        <tbody>${pinRowsHtml}</tbody>
      </table></div>
      ${isAdmin && unpinned.length ? `
      <div class="box form-row">
        <select id="adm-pin-sel" class="input flex-1">${pinOpts}</select>
        <button type="button" id="adm-pin-go" class="btn btn-primary">Pin Topic</button>
      </div>` : ''}`;

    const syncEst = () => {
      const rVal = Math.max(0, num($('pol-reg').value));
      const pVal = Math.max(0, num($('pol-post').value));
      $('pol-reg-est').textContent = rVal > 0 ? `≈ ${fmtDuration(rVal * secPerEp)} at ${secPerEp.toFixed(1)}s/epoch` : 'No wait after registering';
      $('pol-post-est').textContent = pVal > 0 ? `≈ ${fmtDuration(pVal * secPerEp)} at ${secPerEp.toFixed(1)}s/epoch` : 'No wait between posts';
    };
    syncEst();
    $('pol-reg').oninput = syncEst;
    $('pol-post').oninput = syncEst;

    app.onclick = (e) => {
      const pBtn = e.target.closest('[data-adm-pin]');
      if (pBtn) {
        const tid = num(pBtn.getAttribute('data-adm-pin'));
        const act = pBtn.getAttribute('data-act');
        stageCircleCall('mod_action', [act, tid, 0, ''], {
          label: `${act} topic #${tid}`,
          actionKey: `mod:${act}:${tid}:0`,
          markerSel: `[data-adm-pin="${tid}"]`,
          markerText: 'staged'
        });
      }
    };

    const polSave = $('pol-save');
    if (polSave) {
      polSave.onclick = async () => {
        const flags = ($('pol-media-on').checked ? 0 : 1) | ($('pol-reg-paused').checked ? 2 : 0) | ($('pol-ro').checked ? 4 : 0);
        try {
          polSave.disabled = true;
          const item = stageCircleCall('set_policy', [
            Math.max(0, num($('pol-reg').value)),
            Math.max(0, num($('pol-post').value)),
            num($('pol-rep-topic').value),
            num($('pol-rep-media').value),
            num($('pol-rep-vote').value),
            flags,
            Math.min(60, Math.max(8, num($('pol-media-kb').value, 60)))
          ], { label: 'save policy', actionKey: 'set_policy' });
          if (item) await item.stagedPromise;
          polSave.disabled = false;
        } catch (err) {
          polSave.disabled = false;
          flashBanner('tx-banner', err.message || String(err), 'err');
        }
      };
    }

    const addB = $('add-board-btn');
    if (addB) {
      addB.onclick = () => {
        const name = $('new-board-name').value.trim();
        if (!name) return;
        if (utf8Len(name) > 32) return flashBanner('tx-banner', 'Board name must be at most 32 UTF-8 bytes.', 'err');
        const list = $('boards-edit-list');
        const idx = list.querySelectorAll('[data-board-in]').length;
        if (idx >= 16) return flashBanner('tx-banner', 'Maximum of 16 boards supported per circle.', 'err');
        const row = document.createElement('div');
        row.className = 'board-edit-row';
        row.setAttribute('data-board-draft', '1');
        row.innerHTML = `<span class="board-idx">#${idx}</span><input class="input flex-1" type="text" maxlength="32" data-board-in="${idx}" value="${esc(name)}"><button type="button" class="btn btn-danger" data-board-rm>remove</button>`;
        list.appendChild(row);
        row.querySelector('[data-board-rm]').onclick = () => {
          row.remove();
          list.querySelectorAll('.board-edit-row').forEach((r, k) => {
            const idxEl = r.querySelector('.board-idx');
            const inp = r.querySelector('[data-board-in]');
            if (idxEl) idxEl.textContent = `#${k}`;
            if (inp) inp.setAttribute('data-board-in', String(k));
          });
        };
        $('new-board-name').value = '';
      };
    }

    const cfgSave = $('cfg-save');
    if (cfgSave) {
      cfgSave.onclick = async () => {
        const title = $('cfg-title').value.trim();
        const desc = $('cfg-desc').value.trim();
        const inputs = Array.from($('boards-edit-list').querySelectorAll('[data-board-in]'));
        const names = [];
        const seenNames = new Set();
        for (let i = 0; i < inputs.length; i++) {
          const val = inputs[i].value.trim();
          const isExisting = i < origBoardCount || inputs[i].getAttribute('data-board-existing') === '1';
          if (!val) {
            if (isExisting) {
              return flashBanner('tx-banner', `Existing board #${i} cannot be left blank because removing a board shifts indices on older topics. Rename it instead.`, 'err');
            }
            continue;
          }
          if (utf8Len(val) > 32) {
            return flashBanner('tx-banner', `Board #${i} exceeds 32 UTF-8 bytes.`, 'err');
          }
          const low = val.toLowerCase();
          if (seenNames.has(low)) {
            return flashBanner('tx-banner', `Duplicate board name "${val}" is not allowed.`, 'err');
          }
          seenNames.add(low);
          names.push(val);
        }
        if (!title || !names.length) return flashBanner('tx-banner', 'Title and at least one board are required.', 'err');
        try {
          cfgSave.disabled = true;
          const item = stageCircleCall('set_config', [title, desc, names.join('\n')], { label: 'save boards', actionKey: 'set_config' });
          if (item) await item.stagedPromise;
          cfgSave.disabled = false;
        } catch (err) {
          cfgSave.disabled = false;
          flashBanner('tx-banner', err.message || String(err), 'err');
        }
      };
    }

    const pinGo = $('adm-pin-go');
    if (pinGo) {
      pinGo.onclick = () => {
        const tid = num($('adm-pin-sel').value);
        if (!tid) return;
        stageCircleCall('mod_action', ['pin', tid, 0, ''], {
          label: `pin topic #${tid}`,
          actionKey: `mod:pin:${tid}:0`
        });
      };
    }
  }

  function renderFaq(route, gen = navGen) {
    const m = route.active.meta;
    const title = m.title || st.cfg.title || 'This Forum';
    const unit = unitLabel();
    const fmtCd = (ep, sec) => ep > 0 ? `${ep} epochs (≈ ${fmtDuration(ep * sec)})` : 'None';
    const initSec = cadenceCache.sec || 10;
    const customFaq = !st.customCircle && Array.isArray(st.cfg.faq) && st.cfg.faq.length ? st.cfg.faq : null;
    const items = customFaq || [
      {
        q: `What is ${title}?`,
        a: `${title} is an onchain community board running directly on the octra network. Every topic, reply, vote, tip, uploaded image, moderation log entry, and encrypted account vault is stored inside linked WASM Circles with no central backend or database.`
      },
      {
        q: `How do I register an account, and why does it ask for 1 ${unit}?`,
        a: `1. Click Sign In / Register and open Register New Account.\n2. Pick a username (3-32 characters) and a strong unique passphrase (click Generate for a 24-character random passphrase and save it in a password manager). Your browser generates a dedicated forum wallet and encrypts it locally before storing it onchain.\n3. Send at least 1 ${unit} from a self-custody wallet you control (never an exchange) to the generated forum address. Once confirmed onchain, registration finishes automatically.\n4. The 1 ${unit} is not a fee paid to anyone: it stays 100% yours inside your forum wallet for tiny network fees and tips, and can be withdrawn anytime.`
      },
      {
        q: `How does Weight work, and how do I link a wallet?`,
        a: `Weight signals public ${unit} holdings across the forum without ever connecting or sharing your main wallet's private key. Your Weight equals your forum wallet balance plus the live public balance of your primary linked self-custody wallet. The wallet you send your initial 1 ${unit} registration transfer from is recorded permanently onchain so it never drops off as you post, and random transfers from other users cannot inject balances onto your profile. You can update or unlink your primary wallet anytime from your top-right Account menu. Never send from or withdraw to an exchange hot wallet.`
      },
      {
        q: 'What is the difference between Balance in the top right and Weight in the forum?',
        a: `The top-right account button shows only your spendable forum wallet balance (used for posting fees and tips). Everywhere inside the forum (topic lists, posts, users directory, and author profiles), your combined Weight is shown instead.`
      },
      {
        q: 'Can I sign in from another device, and how should I keep my forum wallet safe?',
        a: `Yes. Your account key is encrypted locally in your browser (PBKDF2-SHA256 600k iterations + AES-256-GCM) and stored publicly onchain inside the forum Circle, so you can sign in from any browser with your username and passphrase. Because encrypted vaults are public forever onchain, always use a strong unique passphrase (such as the built-in 24-character generator) and keep only small spending amounts in your forum wallet for fees and tips, storing larger ${unit} balances in your linked self-custody wallet. Changing your passphrase does not erase older vault ciphertexts from chain history. If a passphrase is ever leaked, withdraw your funds to a brand-new account.`
      },
      {
        q: `How do upvotes, reputation, and ${unit} tips work?`,
        a: `Upvoting or downvoting another member updates the post score directly underneath the post and adjusts that author's onchain reputation. Tipping opens a confirmation dialog and sends ${unit} atomically to the post author through the Circle program (you cannot vote on or tip your own posts).`
      },
      {
        q: 'How are images handled and what happens to my photo metadata?',
        a: 'You can attach or paste images directly into topics and replies. Before uploading onchain, your browser re-encodes the image via HTML5 Canvas, automatically stripping EXIF, GPS, camera, and timestamp metadata.'
      },
      {
        q: 'How do roles, moderation, and linked circles work?',
        a: 'Forum owners and admins can configure onchain posting limits, create boards, pin topics, promote moderators or admins, and ban abusive accounts. Only the original author can edit a post. Every moderation action is recorded permanently in the public Moderation Log. Note that hiding a post is cosmetic in the UI, as historical chain data remains on the ledger. When a circle approaches its storage budget, the circle owner rolls over via two-phase spawn/migrate/seal so older history stays readable in the Circles tab.'
      }
    ];

    const renderFaqAnswer = (text) => {
      const lines = String(text || '').split(/\r?\n/).map((l) => l.trim()).filter(Boolean);
      return lines.map((line) => {
        const cls = /^\d+[.)]\s+/.test(line) ? ' class="faq-step"' : '';
        return `<div${cls}>${formatInlineMd(line)}</div>`;
      }).join('');
    };

    const faqHtml = items.map((it) => `
      <div class="faq-item">
        <div class="faq-q">${esc(it.q)}</div>
        <div class="faq-a">${renderFaqAnswer(it.a)}</div>
      </div>`).join('');

    $('app').innerHTML = `
      <div class="cat-bar"><span>${esc(title)} FAQ</span><span>${esc(st.cfg.network || 'network')}</span></div>
      <div class="box docs-box">${faqHtml}</div>
      <div class="cat-bar"><span>Current Onchain Rules &amp; Posting Limits</span><span>Live Policy</span></div>
      <div class="table-wrap"><table class="board kv-table">
        <tbody>
          <tr><th class="th-label">Status</th><td>${m.read_only ? '<span class="badge err">Read-Only</span>' : '<span class="badge ok">Open</span>'}${m.reg_paused ? ' <span class="badge arch">Registrations Paused</span>' : ''}</td></tr>
          <tr><th>New-Account Cooldown</th><td data-faq-cd="reg">${esc(fmtCd(m.reg_cooldown, initSec))}</td></tr>
          <tr><th>Post Cooldown</th><td data-faq-cd="post">${esc(fmtCd(m.post_cooldown, initSec))}</td></tr>
          <tr><th>Min Reputation (Topics)</th><td>${m.min_rep_topic}</td></tr>
          <tr><th>Min Reputation (Images)</th><td>${m.min_rep_media}</td></tr>
          <tr><th>Min Reputation (Voting)</th><td>${m.min_rep_vote}</td></tr>
          <tr><th>Image Uploads</th><td>${m.media_enabled !== false ? `enabled (max ${m.max_media_kb} KB, metadata stripped)` : 'disabled'}</td></tr>
          <tr><th>Active Circle</th><td class="mono">${esc(route.active.circle)}</td></tr>
        </tbody>
      </table></div>`;
    if (m.reg_cooldown > 0 || m.post_cooldown > 0) {
      fetchEpochCadence().then((cad) => {
        if (!isGen(gen) || !cad?.sec) return;
        const rEl = $('app')?.querySelector('[data-faq-cd="reg"]');
        const pEl = $('app')?.querySelector('[data-faq-cd="post"]');
        if (rEl) rEl.textContent = lowerText(fmtCd(m.reg_cooldown, cad.sec));
        if (pEl) pEl.textContent = lowerText(fmtCd(m.post_cooldown, cad.sec));
      }).catch(() => {});
    }
  }

  function renderDocs() {
    const src = st.cfg.source_url || '';
    const srcLink = src ? `<a href="${esc(src)}" target="_blank" rel="noopener noreferrer">${esc(src)}</a>` : 'the open-source repository';
    const wasmSha = st.ver?.wasm_sha256 ? `<code>${esc(st.ver.wasm_sha256.slice(0, 16))}...</code>` : '';
    $('app').innerHTML = `
      <div class="cat-bar"><span>Forum Engine Documentation</span><span>Open Source (MIT)</span></div>
      <div class="box docs-box">
        <h3>Overview</h3>
        <p>This discussion board runs on a general-purpose, MIT-licensed onchain forum engine. It requires no backend server, no external database, and no browser wallet extension: all program state, boards, topics, replies, votes, tips, moderation logs, encrypted user vaults, and uploaded images live inside linked WebAssembly Circles queried directly via JSON-RPC.</p>

        <h3>Technologies Used</h3>
        <div class="table-wrap"><table class="board docs-table">
          <thead><tr><th>Layer</th><th>Technology</th><th>Role</th></tr></thead>
          <tbody>
            <tr><td><strong>Onchain Program</strong></td><td><code>wasm_v1</code> WebAssembly (<code>#![no_std]</code> Rust -> <code>wasm32-unknown-unknown</code>, Binaryen <code>wasm-opt -Oz</code>, zero crates)</td><td>Enforces board rules, indexed boards, anti-spam cooldowns, reputation gates, roles, hash-sharded voting, encrypted account vaults, native tipping, media storage, and staged linked-circle rollover (binary under 28 KB ${wasmSha}).</td></tr>
            <tr><td><strong>Linked Circles</strong></td><td>Owner-triggered staged rollover (<code>spawn_next</code> -> <code>init</code> -> <code>read_only</code> -> <code>import_user</code> -> <code>seal_next</code> -> reconcile -> <code>set_policy</code>)</td><td>Freezes the child during migration, seals parent before lifting read-only, and reconciles final state so roles, bans, allowlists, handles, and vaults carry over cleanly.</td></tr>
            <tr><td><strong>Account Vaults &amp; Signing</strong></td><td>Browser WebCrypto API (<code>Ed25519</code>, <code>PBKDF2-SHA256</code> 600k iterations <code>V2:</code>, <code>AES-256-GCM</code>)</td><td>Encrypts per-user signing keys client-side and persists ciphertext onchain so accounts work across devices without downloads.</td></tr>
            <tr><td><strong>Native Media &amp; Privacy</strong></td><td>In-Circle KV (<code>put_media</code> / <code>get_media</code>), HTML5 <code>&lt;canvas&gt;</code> WebP/JPEG encoder, Blob URLs</td><td>Compresses uploaded or pasted images to the configured onchain ceiling and strips EXIF, GPS, and camera metadata client-side.</td></tr>
            <tr><td><strong>Privacy Modes</strong></td><td>Public (<code>0</code>), Passphrase-Encrypted E2E (<code>1</code>, <code>E2E2:</code> AES-256-GCM with AAD), Passphrase-Sealed (<code>2</code>, native <code>sealed_read</code> <code>OCRS1</code> assets)</td><td>Note: Mode 1 enforces ciphertext onchain for posts and media, while Mode 2 encrypts Circle assets via <code>OCRS1</code> and leaves transaction call parameters visible onchain unless encrypted client-side.</td></tr>
            <tr><td><strong>Static Web Client</strong></td><td>Zero-dependency HTML/CSS/JS SPA with strict CSP (<code>_headers</code> + <code>&lt;meta&gt;</code>)</td><td>Hostable on any root-path static CDN or Pages host and fully customizable via <code>forum.config.json</code>.</td></tr>
            <tr><td><strong>CLI &amp; Automation</strong></td><td>Zero-dependency Node 20+ ESM CLI (<code>cli/forum.mjs</code>), <a href="/llms.txt">/llms.txt</a>, <a href="/agent.json">/agent.json</a></td><td>Supports deployment, upgrades, administration, moderation, staged rollover, and machine-readable agent discovery.</td></tr>
          </tbody>
        </table></div>

        <h3>Deploy &amp; Customize Your Own Instance</h3>
        <ul>
          <li><strong>Launch a Circle:</strong> Deploy a new Public, Encrypted, or Sealed forum directly from the <a href="${esc(routeHref('/launch'))}">Launch page</a> (which also generates a ready-to-use <code>forum.config.json</code>) or via <code>node cli/forum.mjs deploy</code>.</li>
          <li><strong>Fork &amp; brand:</strong> Clone ${srcLink}, drop in your generated <code>mirror/forum.config.json</code> (title, subtitle, theme colors, disclaimer, FAQ, RPC endpoint, and root circle), and run <code>node scripts/stamp-version.mjs</code> to sync version, cache keys, and CSP origins automatically.</li>
          <li><strong>Administer onchain:</strong> The deploying account starts as Owner (<code>role = 2</code>) and can add boards, pin topics, promote admins/moderators, ban abusive accounts, and tune cooldowns and reputation minimums from <code>/admin</code> and <code>/users</code>.</li>
          <li><strong>Host anywhere:</strong> Publish the static <code>mirror/</code> directory on Cloudflare Pages or any root-path static host with SPA fallback to <code>index.html</code>.</li>
        </ul>

        <h3>Trust Model &amp; Security Boundaries</h3>
        <ul>
          <li><strong>Owner vs. admin permissions:</strong> In <code>forum-wasm/2.8</code>, only the circle owner can change privacy gates (<code>set_gate</code>), grant or revoke role-2 admins, run staged rollover (<code>spawn_next</code> / <code>import_user</code> / <code>seal_next</code>), or <code>sweep</code> accidental direct transfers. Role-2 admins manage boards, posting policy (including <code>read_only</code> and cooldowns), the write allowlist, and moderators. Deployments still running <code>forum-wasm/2.7</code> also allow role-2 admins to call <code>set_gate</code> and promote role-2 admins. Tips pay post authors atomically, so the circle never custodies user funds.</li>
          <li><strong>Limits of control:</strong> Owners and admins cannot edit other users' posts, cannot erase historical ledger transactions (hiding is UI-only), and cannot spend from user forum wallets or linked wallets.</li>
          <li><strong>Deployment &amp; rollover init:</strong> Circle creation and <code>init</code> are separate transactions on Octra. Both <code>cli/forum.mjs</code> and <code>/launch</code> verify that <code>meta.owner</code> matches the deploying signer after <code>init</code> before publishing or sealing a successor.</li>
          <li><strong>Allowlist &amp; privacy:</strong> The member allowlist (<code>gated</code>) restricts writes only. All <code>circle_view</code> reads and encrypted account vaults stay publicly readable onchain, so combine gating with Mode 1 (<code>E2E2:</code>) if post bodies must stay private.</li>
          <li><strong>Voting vs. weight:</strong> Voting is 1 account = 1 vote. Linked wallet metadata (<code>main_addr</code> / <code>proof_tx</code>) is verified client-side (confirmed standard transfer of at least 1 unit) for display-only holder weight and does not multiply vote counts.</li>
          <li><strong>Mirror trust &amp; vaults:</strong> Any public web mirror serves frontend JS you can audit or self-host via <code>mirror/</code>, <code>cli/forum.mjs</code>, or <code>oct://&lt;circle&gt;/index.html</code>. Encrypted account vaults live permanently onchain (<code>PBKDF2-SHA256</code> 600k + <code>AES-256-GCM</code>), so use a strong generated passphrase and keep only small spending amounts in your forum wallet.</li>
        </ul>
      </div>`;
  }

  function renderLaunch() {
    const app = $('app');
    const eff = effectiveAddr();
    const unit = unitLabel();
    const th = st.cfg.theme || {};
    app.innerHTML = `
      <div class="cat-bar"><span>Launch Your Own Forum</span><span>wasm_v1 Circle</span></div>
      <div class="box form-grid">
        <div class="muted">Deploy a brand-new independent forum Circle onchain owned by your signed-in account. You get an instant live link plus a customizable <code>forum.config.json</code> for hosting on your own domain.</div>
        <div class="setting-field">
          <label class="field-label" for="ln-mode">Privacy Mode</label>
          <select id="ln-mode" class="input">
            <option value="public">public forum</option>
            <option value="encrypted">private group (passphrase)</option>
            <option value="sealed">sealed circle (webcli)</option>
          </select>
          <div id="ln-mode-desc" class="muted"></div>
          <div id="ln-mode-warn" class="banner hidden"></div>
        </div>
        <div class="admin-grid">
          <div class="setting-field">
            <label class="field-label" for="ln-title">Forum Title</label>
            <input id="ln-title" class="input" type="text" maxlength="80" value="Community Forum">
          </div>
          <div class="setting-field">
            <label class="field-label" for="ln-desc">Subtitle / Description</label>
            <input id="ln-desc" class="input" type="text" maxlength="280" value="Independent onchain discussion board">
          </div>
        </div>
        <div>
          <label class="field-label" for="ln-cats">Initial Boards (comma separated, up to 16)</label>
          <input id="ln-cats" class="input" type="text" maxlength="512" value="General, Announcements, Off-Topic">
        </div>
        <div id="ln-pass-wrap" class="form-grid" hidden>
          <div>
            <label class="field-label" for="ln-pass">Shared Passphrase (stays strictly on your device)</label>
            <input id="ln-pass" class="input" type="password" placeholder="enter strong passphrase" autocomplete="off">
          </div>
          <label class="check-row" id="ln-gate-wrap"><input id="ln-gated" type="checkbox" checked> Require member allowlist for posting (restricts writes only, views and vaults remain public onchain)</label>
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
        <details>
          <summary class="field-label">Optional: Initial Anti-Spam Policy (enforced onchain)</summary>
          <div class="admin-grid mt-8">
            <div class="setting-field">
              <label class="field-label" for="ln-reg-cd">New-Account Cooldown (epochs)</label>
              <input id="ln-reg-cd" class="input" type="number" min="0" value="0">
            </div>
            <div class="setting-field">
              <label class="field-label" for="ln-post-cd">Cooldown Between Posts (epochs)</label>
              <input id="ln-post-cd" class="input" type="number" min="0" value="0">
            </div>
            <div class="setting-field">
              <label class="field-label" for="ln-rep-topic">Min Rep for Topics</label>
              <input id="ln-rep-topic" class="input" type="number" min="-1000" value="0">
            </div>
            <div class="setting-field">
              <label class="field-label" for="ln-rep-media">Min Rep for Images</label>
              <input id="ln-rep-media" class="input" type="number" min="-1000" value="0">
            </div>
          </div>
          <label class="check-row mt-8"><input id="ln-media-on" type="checkbox" checked> Allow user image uploads</label>
        </details>
        <details>
          <summary class="field-label">Optional: Self-Hosting Appearance &amp; Config (forum.config.json)</summary>
          <div class="form-grid mt-8">
            <div class="form-row">
              <label class="check-row">Header <input id="ln-c-hdr" class="color-in" type="color" value="${esc(th.header_bg || '#243f6b')}"></label>
              <label class="check-row">Accent <input id="ln-c-acc" class="color-in" type="color" value="${esc(th.accent || '#1d4e89')}"></label>
              <label class="check-row">Background <input id="ln-c-bg" class="color-in" type="color" value="${esc(th.page_bg || '#eef2f7')}"></label>
            </div>
            <div class="setting-field">
              <label class="field-label" for="ln-disc">Footer Disclaimer</label>
              <input id="ln-disc" class="input" type="text" value="Independent open-source interface provided as is, with no warranty or operator liability.">
            </div>
            <div class="setting-field">
              <label class="field-label" for="ln-rpc">RPC Endpoint URL</label>
              <input id="ln-rpc" class="input" type="text" value="${esc(st.cfg.rpc_url || '')}">
            </div>
          </div>
        </details>
        <label class="check-row" id="ln-ui-wrap"><input id="ln-ui" type="checkbox" checked> Upload built-in onchain Circle UI (/index.html)</label>
        <div class="form-row">
          <button type="button" id="ln-go" class="btn btn-primary">${eff ? 'Deploy Forum Onchain' : 'Sign In to Deploy'}</button>
          <span class="muted">Deploys the wasm_v1 program onchain (under 28 KB).</span>
        </div>
        <div id="ln-out" class="code-box" hidden></div>
        <div id="ln-cfg-wrap" class="form-grid" hidden>
          <div class="form-row">
            <strong>Generated forum.config.json (for self-hosting your own domain)</strong>
            <button type="button" id="ln-cfg-copy" class="btn btn-sm">Copy JSON</button>
            <button type="button" id="ln-cfg-dl" class="btn btn-sm">Download forum.config.json</button>
          </div>
          <pre id="ln-cfg-json" class="code-box"></pre>
        </div>
        <details>
          <summary class="muted">Or deploy from terminal via zero-dependency CLI (cli/forum.mjs)</summary>
          <div id="ln-cli" class="code-box mt-8"></div>
        </details>
      </div>`;

    const buildConfigObj = (cid) => {
      const title = $('ln-title').value.trim() || 'Community Forum';
      const desc = $('ln-desc').value.trim() || 'Independent onchain discussion board';
      const rpcUrl = $('ln-rpc').value.trim() || st.cfg.rpc_url;
      return {
        title,
        subtitle: desc,
        description: desc,
        disclaimer: $('ln-disc').value.trim() || 'Independent open-source interface provided as is, with no warranty or operator liability.',
        source_url: st.cfg.source_url || '',
        network: st.cfg.network || 'mainnet',
        unit: unitLabel(),
        unit_decimals: num(st.cfg.unit_decimals, 6),
        rpc_url: rpcUrl,
        rpc_urls: [rpcUrl],
        root_circle: cid,
        max_shards_walk: 64,
        cache_ttl_ms: 15000,
        theme: {
          header_bg: $('ln-c-hdr').value || '#243f6b',
          header_border: '#172b4d',
          accent: $('ln-c-acc').value || '#1d4e89',
          page_bg: $('ln-c-bg').value || '#eef2f7'
        },
        faq: [
          { q: `What is ${title}?`, a: `${title} is an independent onchain discussion board running on linked WASM Circles.` },
          { q: 'How do accounts work?', a: `Register a username and strong passphrase to create a locally encrypted onchain vault and fund it with 1 ${unitLabel()} for posting fees and tips.` }
        ]
      };
    };

    const modeDescs = {
      public: 'open read, mirrorable at /?c=<id>, public_resources.',
      encrypted: 'onchain-enforced E2E2 AES-256-GCM posts and media with optional write allowlist (views and vaults remain public). shared group passphrase: removing a member does not revoke access to past posts.',
      sealed: 'native sealed_read OCRS1 encrypted circle assets.'
    };
    const syncUi = () => {
      const m = $('ln-mode').value;
      $('ln-mode-desc').textContent = modeDescs[m] || '';
      const warn = $('ln-mode-warn');
      if (warn) {
        if (m === 'sealed') {
          warn.textContent = 'warning: sealed mode encrypts only OCRS1 circle assets. topic titles, replies, votes, and flags sent via circle_call remain publicly visible onchain unless encrypted client-side. choose private encrypted group (E2E2) if post contents must stay private.';
          warn.className = 'banner';
        } else {
          warn.textContent = '';
          warn.className = 'banner hidden';
        }
      }
      $('ln-pass-wrap').hidden = m === 'public';
      $('ln-gate-wrap').hidden = m !== 'encrypted';
      $('ln-seal-opts').hidden = m !== 'sealed';
      $('ln-ui-wrap').hidden = m === 'encrypted';
      const flag = m === 'sealed' ? 'deploy-sealed'
        : (m === 'encrypted' ? 'deploy --encrypted --gated' : 'deploy');
      const envPref = m === 'public' ? '' : 'OCTRA_FORUM_PASSPHRASE="<passphrase>" ';
      $('ln-cli').textContent = `${envPref}node cli/forum.mjs ${flag} --rpc ${$('ln-rpc').value.trim() || st.cfg.rpc_url} --wallet ./wallet.json --title "${$('ln-title').value}" --cats "${$('ln-cats').value}"`;
    };
    $('ln-mode').onchange = syncUi;
    $('ln-title').oninput = syncUi;
    $('ln-cats').oninput = syncUi;
    $('ln-rpc').oninput = syncUi;
    syncUi();

    $('ln-go').onclick = async () => {
      if (!st.account.signedIn) return openAccountModal('signin', $('ln-go'));
      const mode = $('ln-mode').value;
      const title = $('ln-title').value.trim();
      const desc = $('ln-desc').value.trim();
      const cats = $('ln-cats').value.trim();
      const pass = $('ln-pass').value;
      const isSealed = mode === 'sealed';
      const isEnc = mode === 'encrypted';
      const withUi = !isEnc && $('ln-ui').checked;
      const regCd = Math.max(0, num($('ln-reg-cd').value));
      const postCd = Math.max(0, num($('ln-post-cd').value));
      const repTop = num($('ln-rep-topic').value);
      const repMed = num($('ln-rep-media').value);
      const medOn = $('ln-media-on').checked;
      const hasCustomPolicy = Boolean(regCd || postCd || repTop || repMed || !medOn);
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

        out.textContent = 'Step 1: deploying wasm_v1 circle...';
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
        if (!bal) throw new Error('Unable to fetch current nonce from RPC.');
        const nonce = bal.nonce + 1;
        const cid = await deriveCircleId(st.account.address, nonce, body);
        const depTx = await submitSignedTx(st.account, cid, '0', deployOu, 'deploy_circle', null, body, nonce);
        out.textContent = `Step 1 confirming ${cid} (${depTx.slice(0, 12)}...)...`;
        await waitTxConfirmed(depTx, 'deploy_circle');

        out.textContent = 'Step 2: initializing forum metadata...';
        const initTx = await submitSignedTx(st.account, cid, '0', 10000, 'circle_call', 'init', JSON.stringify([title, desc, cats, '', 1, pmode, gated ? 1 : 0, salt]));
        await waitTxConfirmed(initTx, 'circle_call');

        const verifyMeta = normMeta(await view(cid, 'get_meta', [], true));
        if (!verifyMeta.initialized || verifyMeta.owner !== st.account.address) {
          throw new Error(`Circle init ownership verification failed (owner=${verifyMeta.owner}). Do not publish this Circle ID.`);
        }

        if (hasCustomPolicy) {
          out.textContent = 'Applying initial anti-spam policy onchain...';
          const pTx = await submitSignedTx(st.account, cid, '0', 10000, 'circle_call', 'set_policy', JSON.stringify([regCd, postCd, repTop, repMed, 0, medOn ? 0 : 1, 60]));
          await waitTxConfirmed(pTx, 'circle_call');
        }

        if (uiBytes) {
          out.textContent = isSealed ? 'Encrypting & uploading sealed UI (OCRS1)...' : 'Uploading onchain circle UI...';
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
            ? `Open in Circles: oct://${esc(cid)}/index.html (with your passphrase)`
            : `Open now: <a href="/?c=${esc(cid)}">${esc(location.origin)}/?c=${esc(cid)}</a>\nCircle URI: oct://${esc(cid)}/index.html`);

        const cfgText = JSON.stringify(buildConfigObj(cid), null, 2);
        $('ln-cfg-json').textContent = cfgText;
        $('ln-cfg-wrap').hidden = false;
        $('ln-cfg-copy').onclick = async () => {
          try { await navigator.clipboard.writeText(cfgText); } catch (_) {}
          $('ln-cfg-copy').textContent = 'copied';
        };
        $('ln-cfg-dl').onclick = () => {
          const blob = new Blob([cfgText], { type: 'application/json' });
          const a = document.createElement('a');
          a.href = URL.createObjectURL(blob);
          a.download = 'forum.config.json';
          a.click();
          URL.revokeObjectURL(a.href);
        };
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
    deactivateModal($('wallet-modal'));
  }

  function openAccountModal(initialTab = null, openerEl = null) {
    stopRegPoll();
    const modal = $('wallet-modal');
    activateModal(modal, closeAccountModal, openerEl);
    let pending = loadPendingReg();
    let tab = st.account.signedIn ? 'account' : (initialTab || (pending ? 'register' : 'signin'));
    const unit = unitLabel();

    const setMsg = (txt, cls = 'status-wait') => {
      const el = $('wm-msg');
      if (!el) return;
      el.className = txt ? cls : '';
      el.textContent = lowerText(txt);
    };

    const draw = async (refocus = false) => {
      stopRegPoll();
      const body = $('wm-body');
      if (st.account.signedIn) {
        $('wm-title').textContent = st.account.handle ? `account @${st.account.handle}` : 'forum account';
        body.innerHTML = '<div class="muted">loading account details...</div>';
        const holder = await resolveHolderInfo(st.account.address, true, true);
        if (modal.classList.contains('hidden')) return;
        const funderHtml = holder.funders.length
          ? holder.funders.map((f) => `<div class="linked-card">
              <div class="linked-addr-row"><span class="mono">${esc(f.addr)}</span><strong>${esc(fmtUnit(f.raw, true))}</strong></div>
              <div class="form-row">
                <button type="button" class="btn" data-use-wd="${esc(f.addr)}">withdraw here</button>
                ${st.account.handle ? '<button type="button" class="btn" id="ac-scan-funders">change wallet</button><button type="button" class="btn btn-danger" id="ac-unlink-main">unlink</button>' : ''}
              </div>
            </div>`).join('')
          : `<div class="muted">no linked wallet yet. deposit 1+ ${esc(unit)} from your wallet above, then click link wallet.</div>
             ${st.account.handle ? '<div class="form-row"><button type="button" class="btn" id="ac-scan-funders">link wallet</button></div>' : ''}`;
        body.innerHTML = `
          <div class="acct-summary">
            <a href="${esc(routeHref(`/u/${st.account.address}`))}" id="ac-prof-avatar" aria-label="my profile">${renderAvatarHtml(st.account.address, 'md')}</a>
            <div class="acct-summary-body">
              <div class="acct-summary-row"><span class="acct-summary-label">balance</span><span class="acct-summary-val">${esc(fmtUnit(holder.posterRaw))}</span><span class="muted hidden" data-usd-raw="${esc(holder.posterRaw.toString())}" data-usd-mode="parens" data-usd-nospace></span><span class="muted">for fees and tips</span></div>
              <div class="acct-summary-row"><span class="acct-summary-label">weight</span><span class="acct-summary-val">${esc(fmtUnit(holder.totalRaw))}</span><span class="muted hidden" data-usd-raw="${esc(holder.totalRaw.toString())}" data-usd-mode="parens" data-usd-nospace></span><span class="muted">${holder.hasFunders ? 'balance + linked wallet' : 'forum balance'}</span></div>
              <div class="acct-summary-row"><a href="${esc(routeHref(`/u/${st.account.address}`))}" id="ac-prof-link">view public profile</a></div>
            </div>
          </div>
          <div class="acct-section">
            <strong>deposit ${esc(unit)}</strong>
            <div class="muted">funding this address with 1+ ${esc(unit)} links the sending wallet for forum weight and covers fees and tips.</div>
            <div class="copy-row">
              <span class="copy-val">${esc(st.account.address)}</span>
              <button type="button" id="ac-copy-addr" class="btn btn-sm">copy</button>
            </div>
            <div class="form-row">
              <button type="button" id="ac-check-topup" class="btn btn-primary">refresh balance</button>
            </div>
          </div>
          <div class="acct-section">
            <strong>linked wallets</strong>
            <div class="muted">adds your linked wallet's public balance to your forum weight without sharing its private key.</div>
            ${funderHtml}
            <div id="ac-link-cands" class="form-grid" hidden></div>
          </div>
          <div class="acct-section">
            <strong>withdraw ${esc(unit)}</strong>
            <div class="muted">send ${esc(unit)} from your forum balance to another wallet.</div>
            <div class="form-row">
              <input id="wd-to" class="input flex-1 wd-addr-in" type="text" placeholder="destination wallet address (oct...)" value="">
              <input id="wd-amt" class="input input-inline" type="text" placeholder="amount in ${esc(unit)} (e.g. 0.5)">
              <button type="button" id="wd-go" class="btn">withdraw</button>
            </div>
          </div>
          ${st.account.handle ? `
          <div class="acct-section">
            <details>
              <summary class="muted">change passphrase</summary>
              <div class="form-grid mt-8">
                <div class="muted">re-encrypts your onchain vault. if your old passphrase was leaked, withdraw to a new account instead.</div>
                <div class="form-row">
                  <input id="cp-pass1" class="input flex-1" type="password" placeholder="new passphrase" autocomplete="new-password">
                  <button type="button" id="cp-gen" class="btn">generate</button>
                </div>
                <div id="cp-meter" class="pw-meter"></div>
                <input id="cp-pass2" class="input" type="password" placeholder="confirm new passphrase" autocomplete="new-password">
                <div id="cp-gen-show" class="code-box" hidden></div>
                <div class="form-row"><button type="button" id="cp-go" class="btn">save passphrase</button></div>
              </div>
            </details>
          </div>` : ''}
          <div class="acct-section">
            <div class="form-row">
              <button type="button" id="ac-export" class="btn">export backup JSON</button>
              <button type="button" id="ac-logout" class="btn btn-danger">sign out</button>
            </div>
          </div>
          <div id="wm-msg"></div>`;

        const closeOnProf = () => closeAccountModal();
        const pa = $('ac-prof-avatar');
        const pl = $('ac-prof-link');
        if (pa) pa.onclick = closeOnProf;
        if (pl) pl.onclick = closeOnProf;
        normalizeCase($('wallet-modal'));
        updateOracleDom();
        if (!currentUsdPrice()) refreshOraclePrice().catch(() => {});
        wirePassMeter('cp-pass1', 'cp-meter', () => st.account.handle);
        const updateLinkedWallet = async (newMain, newProof) => {
          const acc = await findAccount(st.account.address, true);
          if (!acc || !acc.exists || !acc.vault) throw new Error('Onchain account record not found.');
          setMsg(newMain ? `Linking ${shortAddr(newMain)} permanently onchain...` : 'Unlinking primary wallet onchain...', 'status-wait');
          await executeCircleCall('register_account', [acc.handle || st.account.handle, acc.vault, newMain, newProof]);
          st.acctCache.clear();
          await refreshAccountContext();
          await draw();
        };
        body.onclick = async (e) => {
          const chip = e.target.closest('[data-use-wd]');
          if (chip) {
            $('wd-to').value = chip.getAttribute('data-use-wd');
            setMsg('Filled withdrawal destination. Double-check this is your self-custody wallet, not an exchange.', 'status-wait');
            return;
          }
          const linkBtn = e.target.closest('[data-link-addr]');
          if (linkBtn) {
            try {
              linkBtn.disabled = true;
              await updateLinkedWallet(linkBtn.getAttribute('data-link-addr'), linkBtn.getAttribute('data-link-tx'));
            } catch (err) {
              linkBtn.disabled = false;
              setMsg(err.message || String(err), 'status-err');
            }
          }
        };
        const unlinkBtn = $('ac-unlink-main');
        if (unlinkBtn) {
          unlinkBtn.onclick = async () => {
            try {
              unlinkBtn.disabled = true;
              await updateLinkedWallet('', '');
            } catch (err) {
              unlinkBtn.disabled = false;
              setMsg(err.message || String(err), 'status-err');
            }
          };
        }
        const scanBtn = $('ac-scan-funders');
        if (scanBtn) {
          scanBtn.onclick = async () => {
            try {
              scanBtn.disabled = true;
              setMsg('Scanning your recent confirmed incoming transfers...', 'status-wait');
              const cands = await scanMyFundingCandidates(st.account.address);
              const box = $('ac-link-cands');
              if (!cands.length) {
                box.hidden = true;
                setMsg(`no recent confirmed deposits of 1+ ${unit} found. deposit at least 1 ${unit} from your wallet first.`, 'status-wait');
              } else {
                box.innerHTML = `<div class="field-label">recent senders (pick your wallet to link)</div><div class="form-grid">${cands.map((c) => `<div class="linked-card"><div class="linked-addr-row"><span class="mono">${esc(c.addr)}</span><strong>${esc(fmtUnit(c.balRaw, true))}</strong></div><div class="form-row">${c.addr === holder.mainAddr ? '<span class="badge ok">linked</span>' : `<button type="button" class="btn btn-primary" data-link-addr="${esc(c.addr)}" data-link-tx="${esc(c.txHash)}">link wallet</button>`}</div></div>`).join('')}</div>`;
                box.hidden = false;
                normalizeCase(box);
                setMsg(`Found ${cands.length} recent sender${cands.length > 1 ? 's' : ''}. Select your own self-custody wallet to save permanently onchain.`, 'status-ok');
              }
            } catch (err) {
              setMsg(err.message || String(err), 'status-err');
            } finally {
              scanBtn.disabled = false;
            }
          };
        }
        $('ac-copy-addr').onclick = async () => {
          try { await navigator.clipboard.writeText(st.account.address); } catch (_) {}
          setMsg(`Copied account address. Send ${unit} from any self-custody wallet to top up.`, 'status-ok');
        };
        $('ac-check-topup').onclick = async () => {
          $('ac-check-topup').disabled = true;
          setMsg('Checking onchain balance...', 'status-wait');
          st.balCache.clear();
          st.acctCache.clear();
          await refreshAccountContext();
          await draw(false);
          render({ preserveScroll: true });
        };
        $('wd-go').onclick = async () => {
          const to = $('wd-to').value.trim();
          const raw = parseUnitRaw($('wd-amt').value.trim());
          if (!CIRCLE_RE.test(to)) return setMsg('Invalid recipient wallet address.', 'status-err');
          if (!raw || BigInt(raw) <= 0n) return setMsg(`Enter a valid ${unit} amount.`, 'status-err');
          try {
            $('wd-go').disabled = true;
            setMsg('Submitting withdrawal...', 'status-wait');
            const h = await submitSignedTx(st.account, to, raw, 1000, 'standard');
            setMsg(`Submitted (${h.slice(0, 12)}...), confirming...`, 'status-wait');
            await waitTxConfirmed(h, 'standard');
            st.balCache.clear();
            await updateHeaderButton();
            setMsg('Withdrawal confirmed onchain.', 'status-ok');
            draw();
          } catch (err) { setMsg(err.message || String(err), 'status-err'); $('wd-go').disabled = false; }
        };
        const cpGen = $('cp-gen');
        if (cpGen) cpGen.onclick = () => {
          const g = genStrongPassphrase();
          $('cp-pass1').value = g;
          $('cp-pass2').value = g;
          $('cp-pass1').dispatchEvent(new Event('input'));
          $('cp-gen-show').textContent = `Generated passphrase (save in your password manager): ${g}`;
          $('cp-gen-show').hidden = false;
        };
        const cpGo = $('cp-go');
        if (cpGo) cpGo.onclick = async () => {
          const p1 = $('cp-pass1').value;
          const p2 = $('cp-pass2').value;
          const ev = evaluatePassphrase(p1, st.account.handle);
          if (!ev.ok) return setMsg(ev.reason, 'status-err');
          if (p1 !== p2) return setMsg('Passphrases do not match.', 'status-err');
          try {
            cpGo.disabled = true;
            setMsg('Re-encrypting V2 vault (600k PBKDF2) and updating onchain...', 'status-wait');
            const newVault = await encryptVault(b64ToBytes(st.account.privB64), b64ToBytes(st.account.pubB64), p1);
            await executeCircleCall('register_account', [st.account.handle, newVault, st.account.mainAddr || '', st.account.proofTx || '']);
            setMsg('Passphrase updated onchain (V2 vault).', 'status-ok');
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
          a.download = `forum-account-${st.account.handle || st.account.address.slice(0, 10)}.json`;
          a.click();
          URL.revokeObjectURL(a.href);
        };
        $('ac-logout').onclick = async () => {
          st.account = { signedIn: false, handle: '', address: '', mainAddr: '', proofTx: '', verifiedMain: false, privB64: '', pubB64: '', cryptoKey: null, persist: false };
          st.localNonce.clear();
          st.feedCache = null;
          clearStageBar(false);
          saveSession();
          await refreshAccountContext();
          closeAccountModal();
          render({ preserveScroll: true });
        };
        if (refocus || !modal.contains(document.activeElement)) focusModalContent(modal, true);
        return;
      }

      $('wm-title').textContent = 'sign in or register';
      body.innerHTML = `
        <div class="tab-bar">
          <button type="button" class="tab-btn${tab === 'signin' ? ' active' : ''}" id="wm-tab-in">sign in</button>
          <button type="button" class="tab-btn${tab === 'register' ? ' active' : ''}" id="wm-tab-reg">register new account</button>
        </div>
        <div id="wm-pane"></div>
        <div id="wm-msg"></div>`;

      $('wm-tab-in').onclick = () => { tab = 'signin'; draw(true); };
      $('wm-tab-reg').onclick = () => { tab = 'register'; draw(true); };
      const pane = $('wm-pane');

      if (tab === 'signin') {
        pane.innerHTML = `
          <div class="form-grid">
            <div class="muted">sign in from any browser with your forum username and passphrase.</div>
            <div>
              <label class="field-label" for="si-user">username or address</label>
              <input id="si-user" class="input" type="text" placeholder="username or address" autocomplete="username">
            </div>
            <div>
              <label class="field-label" for="si-pass">passphrase</label>
              <input id="si-pass" class="input" type="password" placeholder="your forum passphrase" autocomplete="current-password">
            </div>
            <label class="check-row"><input type="checkbox" id="si-persist"> stay signed in on this browser</label>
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
          if (!q || !pw) return setMsg('Enter username and passphrase.', 'status-err');
          try {
            $('si-go').disabled = true;
            setMsg('Fetching encrypted account from Circle...', 'status-wait');
            const acc = await findAccount(q, true);
            if (!acc || !acc.exists || !acc.vault) throw new Error('Account not found onchain.');
            setMsg('Decrypting account key locally...', 'status-wait');
            const k = await decryptVault(acc.vault, pw);
            if (k.address !== acc.poster) throw new Error('Account key mismatch.');
            st.account = {
              signedIn: true,
              handle: str(acc.handle),
              address: k.address,
              mainAddr: str(acc.main_addr),
              proofTx: str(acc.proof_tx),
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
            render({ preserveScroll: true });
          } catch (err) {
            setMsg(err?.name === 'OperationError' ? 'Wrong passphrase.' : (err.message || String(err)), 'status-err');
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
            await verifyKeypairMatch(cryptoKey, pubBytes);
            const derived = await deriveAddressFromPub(pubBytes);
            if (j.address && j.address !== derived) throw new Error('address does not match public key');
            st.account = {
              signedIn: true, handle: str(j.handle), address: derived,
              mainAddr: '', proofTx: '', verifiedMain: false,
              privB64: j.private_key, pubB64: j.public_key, cryptoKey,
              persist: $('si-persist').checked
            };
            saveSession();
            await refreshAccountContext();
            closeAccountModal();
            render({ preserveScroll: true });
          } catch (err) { setMsg(`Invalid wallet JSON: ${err.message}`, 'status-err'); }
        };
      } else {
        if (!pending) {
          pane.innerHTML = `
            <div class="form-grid">
              <div class="muted"><strong>how registration works:</strong></div>
              <ol class="help-list">
                <li>pick a username and strong passphrase to create an encrypted forum wallet.</li>
                <li>send <strong>1 ${esc(unit)}</strong> from your own wallet (never an exchange) to activate your account and link your forum weight.</li>
                <li>your 1 ${esc(unit)} stays yours for fees and tips and can be withdrawn anytime.</li>
              </ol>
              <div>
                <label class="field-label" for="rg-handle">username (3-32 chars: letters, numbers, _ or -)</label>
                <input id="rg-handle" class="input" type="text" maxlength="32" placeholder="choose a username" autocomplete="username">
              </div>
              <div>
                <label class="field-label" for="rg-p1">passphrase (save in a password manager)</label>
                <div class="form-row">
                  <input id="rg-p1" class="input flex-1" type="password" placeholder="strong passphrase" autocomplete="new-password">
                  <button type="button" id="rg-gen" class="btn">generate</button>
                </div>
                <div id="rg-meter" class="pw-meter"></div>
              </div>
              <div>
                <label class="field-label" for="rg-p2">confirm passphrase</label>
                <input id="rg-p2" class="input" type="password" placeholder="repeat passphrase" autocomplete="new-password">
              </div>
              <div id="rg-gen-show" class="code-box" hidden></div>
              <label class="check-row"><input type="checkbox" id="rg-persist"> stay signed in on this browser</label>
              <div class="form-row">
                <button type="button" id="rg-next" class="btn btn-primary">continue</button>
              </div>
            </div>`;

          wirePassMeter('rg-p1', 'rg-meter', () => $('rg-handle')?.value || '');
          $('rg-handle').oninput = () => $('rg-p1')?.dispatchEvent(new Event('input'));

          $('rg-gen').onclick = () => {
            const g = genStrongPassphrase();
            $('rg-p1').value = g;
            $('rg-p2').value = g;
            $('rg-p1').dispatchEvent(new Event('input'));
            $('rg-gen-show').textContent = `Generated passphrase (copy to your password manager): ${g}`;
            $('rg-gen-show').hidden = false;
          };

          $('rg-next').onclick = async () => {
            const handle = $('rg-handle').value.trim();
            const p1 = $('rg-p1').value;
            const p2 = $('rg-p2').value;
            if (!HANDLE_RE.test(handle)) return setMsg('Username must be 3-32 chars (letters, numbers, _ or -).', 'status-err');
            if (isReservedName(handle)) return setMsg('This username is reserved and cannot be used.', 'status-err');
            const ev = evaluatePassphrase(p1, handle);
            if (!ev.ok) return setMsg(ev.reason, 'status-err');
            if (p1 !== p2) return setMsg('Passphrases do not match.', 'status-err');
            try {
              $('rg-next').disabled = true;
              setMsg('Checking username availability...', 'status-wait');
              const existing = await findAccount(handle, true);
              if (existing && existing.exists) throw new Error(`Username "${handle}" is already taken.`);
              setMsg('Generating and encrypting your in-circle V2 account vault...', 'status-wait');
              const kp = await generateKeypair();
              const vault = await encryptVault(kp.privRaw, kp.pubRaw, p1);
              pending = {
                handle,
                address: kp.address,
                privB64: kp.privB64,
                pubB64: kp.pubB64,
                vault,
                persist: $('rg-persist').checked,
                backedUp: false,
                persisted: false
              };
              pending.persisted = savePendingReg(pending);
              draw();
            } catch (err) {
              setMsg(err.message || String(err), 'status-err');
              $('rg-next').disabled = false;
            }
          };
        } else if (!pending.privB64 && pending.vault) {
          pane.innerHTML = `
            <div class="form-grid">
              <div class="muted">pending registration for <strong>@${esc(pending.handle)}</strong> (<span class="mono nowrap">${esc(shortAddr(pending.address))}</span>) was saved as an encrypted backup without keeping your private key on disk.</div>
              <div>
                <label class="field-label" for="rg-unlock-pw">registration passphrase</label>
                <input id="rg-unlock-pw" class="input" type="password" placeholder="enter your registration passphrase" autocomplete="current-password">
              </div>
              <div class="form-row">
                <button type="button" id="rg-unlock-go" class="btn btn-primary">unlock pending registration</button>
                <button type="button" id="rg-forget" class="btn">forget pending registration</button>
              </div>
            </div>`;
          const doUnlockPending = async () => {
            const pw = $('rg-unlock-pw').value;
            if (!pw) return setMsg('Enter your registration passphrase.', 'status-err');
            try {
              $('rg-unlock-go').disabled = true;
              setMsg('Decrypting pending key locally...', 'status-wait');
              const k = await decryptVault(pending.vault, pw);
              if (k.address !== pending.address) throw new Error('Account key mismatch.');
              pending = { ...pending, privB64: k.privB64, pubB64: k.pubB64, persisted: true };
              pending.persisted = savePendingReg(pending);
              setMsg('', '');
              draw();
            } catch (err) {
              setMsg(err?.name === 'OperationError' ? 'Wrong passphrase.' : (err.message || String(err)), 'status-err');
              $('rg-unlock-go').disabled = false;
            }
          };
          $('rg-unlock-go').onclick = doUnlockPending;
          $('rg-unlock-pw').onkeydown = (e) => { if (e.key === 'Enter') doUnlockPending(); };
          $('rg-forget').onclick = async () => {
            const liveBal = await fetchBalance(pending.address, true).catch(() => null);
            if (liveBal && liveBal.raw > 0n && !pending.backedUp) {
              return setMsg(`This pending address holds ${fmtUnit(liveBal.raw)}. Unlock with your passphrase first so you do not lose access to your funds.`, 'status-err');
            }
            savePendingReg(null);
            pending = null;
            setMsg('', '');
            draw();
          };
        } else {
          let lastBalKnown = false;
          let lastBalRaw = 0n;
          const canRevealFunding = Boolean(pending.persisted || pending.backedUp);
          pane.innerHTML = `
            <div class="form-grid">
              ${!pending.persisted ? `<div class="banner err">Browser storage is blocked or unavailable. Download your Key Backup JSON first before sending any ${esc(unit)} so you cannot lose your funds if this tab closes.</div>` : ''}
              <div class="muted">${pending.persisted ? `send <strong>1 ${esc(unit)}</strong> from your own wallet (never an exchange). registration completes automatically once confirmed (10-20s).` : `click <strong>export key backup</strong> below to reveal your funding address.`}</div>
              ${canRevealFunding ? `
              <div>
                <div class="field-label">1. send 1 ${esc(unit)} to your new forum address</div>
                <div class="copy-row">
                  <span class="copy-val">${esc(pending.address)}</span>
                  <button type="button" id="rg-cp-addr" class="btn btn-sm">copy</button>
                </div>
              </div>
              <div class="muted">your sending wallet will be linked for forum weight (changeable anytime in account settings), and your 1 ${esc(unit)} stays spendable for fees and tips.</div>` : ''}
              <div class="form-row">
                <input id="rg-new-handle" class="input flex-1" type="text" maxlength="32" value="${esc(pending.handle)}" placeholder="change username">
                <button type="button" id="rg-chg-handle" class="btn">change username</button>
              </div>
              <div id="rg-status" class="status-wait">${canRevealFunding ? `Waiting for 1 ${esc(unit)} transfer to confirm onchain...` : 'Download your Key Backup first to reveal your funding address.'}</div>
              <div class="form-row">
                ${canRevealFunding ? '<button type="button" id="rg-check" class="btn btn-primary">Check Now</button>' : ''}
                <button type="button" id="rg-export" class="btn${canRevealFunding ? '' : ' btn-primary'}">Export Key Backup</button>
                <button type="button" id="rg-reset" class="btn">forget pending registration</button>
              </div>
            </div>`;

          const cpBtn = $('rg-cp-addr');
          if (cpBtn) cpBtn.onclick = async () => { try { await navigator.clipboard.writeText(pending.address); } catch (_) {} cpBtn.textContent = 'copied'; };
          $('rg-export').onclick = () => {
            const blob = new Blob([JSON.stringify({
              handle: pending.handle,
              address: pending.address,
              private_key: pending.privB64,
              public_key: pending.pubB64
            }, null, 2)], { type: 'application/json' });
            const a = document.createElement('a');
            a.href = URL.createObjectURL(blob);
            a.download = `forum-pending-${pending.handle || pending.address.slice(0, 10)}.json`;
            a.click();
            URL.revokeObjectURL(a.href);
            pending.backedUp = true;
            pending.persisted = savePendingReg(pending) || pending.persisted;
            setMsg('Key backup downloaded. Keep it safe until registration completes.', 'status-ok');
            if (!canRevealFunding) draw();
          };
          $('rg-chg-handle').onclick = async () => {
            const nh = $('rg-new-handle').value.trim();
            if (!HANDLE_RE.test(nh)) return setMsg('Username must be 3-32 chars (letters, numbers, _ or -).', 'status-err');
            if (isReservedName(nh)) return setMsg('This username is reserved and cannot be used.', 'status-err');
            const ex = await findAccount(nh, true).catch(() => null);
            if (ex && ex.exists) return setMsg(`Username "${nh}" is already taken.`, 'status-err');
            pending.handle = nh;
            pending.persisted = savePendingReg(pending);
            setMsg(`Username updated to @${nh} (keeping the same funded keypair). Click Check Now to register.`, 'status-ok');
            draw();
          };
          $('rg-reset').onclick = async () => {
            if (canRevealFunding && !pending.backedUp) {
              return setMsg('Click "Export Key Backup" before starting over so any in-flight or confirmed transfer to this address cannot be lost.', 'status-err');
            }
            const liveBal = await fetchBalance(pending.address, true).catch(() => null);
            if (!liveBal) {
              if (!pending.backedUp) {
                return setMsg('Cannot verify zero balance because RPC is currently unavailable. Click "Export Key Backup" first so you cannot lose any funded balance.', 'status-err');
              }
            } else {
              lastBalKnown = true;
              lastBalRaw = liveBal.raw;
              if (liveBal.raw > 0n && !pending.backedUp) {
                return setMsg(`This pending address already holds ${fmtUnit(liveBal.raw)}! Click "Export Key Backup" first (or change username above) so you do not lose access to your funds.`, 'status-err');
              }
            }
            if (!lastBalKnown && !pending.backedUp) {
              return setMsg('Balance has not been confirmed as zero yet. Click "Export Key Backup" first.', 'status-err');
            }
            stopRegPoll();
            savePendingReg(null);
            pending = null;
            draw();
          };

          let busy = false;
          const pollFunding = async () => {
            if (busy || !pending || !canRevealFunding) return;
            busy = true;
            try {
              let acctInfo = null;
              let notFound = false;
              try {
                acctInfo = await rpcCall('octra_account', [pending.address, 10]);
              } catch (err) {
                if (err?.rpcCode === 100 || /sender not found|account not found/i.test(err?.message || '')) {
                  notFound = true;
                }
              }
              let balRaw = 0n;
              if (!notFound) {
                const rawBalStr = typeof acctInfo?.balance_raw === 'string' || typeof acctInfo?.balance_raw === 'number'
                  ? String(acctInfo.balance_raw).trim() : '';
                if (!acctInfo || typeof acctInfo !== 'object' || !/^\d+$/.test(rawBalStr)) {
                  const sEl = $('rg-status');
                  if (sEl) sEl.textContent = lowerText('Checking balance (RPC temporarily unavailable, retrying)...');
                  busy = false;
                  return;
                }
                balRaw = BigInt(rawBalStr);
              }
              lastBalKnown = true;
              lastBalRaw = balRaw;
              const reqRaw = 10n ** BigInt(Math.max(0, num(st.cfg?.unit_decimals, 6)));
              if (balRaw < reqRaw) {
                const sEl = $('rg-status');
                if (sEl) {
                  sEl.textContent = lowerText(balRaw > 0n
                    ? `Received ${fmtUnit(balRaw)}, send ${fmtUnit(reqRaw - balRaw)} more to reach 1 ${unit}.`
                    : `Waiting for 1 ${unit} transfer to ${shortAddr(pending.address)}...`);
                }
                busy = false;
                return;
              }
              stopRegPoll();
              const sEl = $('rg-status');
              if (sEl) sEl.textContent = lowerText(`Received ${fmtUnit(balRaw)}! Registering @${pending.handle} onchain...`);

              let mainAddr = '';
              let proofTx = '';
              const shardSet = new Set(st.shards.map((s) => s.circle));
              const txs = [...(acctInfo?.recent_txs || [])].sort((a, b) => num(a.epoch) - num(b.epoch));
              for (const t of txs) {
                const full = await rpcCall('octra_transaction', [t.hash]).catch(() => null);
                if (full && full.status === 'confirmed' && full.op_type === 'standard' && full.to === pending.address && CIRCLE_RE.test(full.from || '') && full.from !== pending.address && !shardSet.has(full.from) && BigInt(bigStr(full.amount_raw)) >= reqRaw) {
                  mainAddr = full.from;
                  proofTx = full.tx_hash || t.hash;
                  break;
                }
              }

              const cryptoKey = await importEd25519Key(pending.privB64);
              const signer = { address: pending.address, pubB64: pending.pubB64, cryptoKey };
              const txHash = await submitSignedTx(signer, st.active.circle, '0', 10000, 'circle_call', 'register_account', JSON.stringify([pending.handle, pending.vault, mainAddr, proofTx]));
              if (sEl) sEl.textContent = `Registering @${pending.handle} (${txHash.slice(0, 12)}...), waiting for execution receipt...`;
              await waitTxConfirmed(txHash, 'circle_call');

              const verifyAcc = await findAccount(pending.address, true);
              if (!verifyAcc || !verifyAcc.exists) {
                throw new Error('Registration receipt confirmed, but account record not yet visible. Click Check Now to verify.');
              }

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
              await walkShards();
              await refreshAccountContext();
              closeAccountModal();
              flashBanner('tx-banner', `Account @${st.account.handle} registered onchain!`, 'ok');
              setTimeout(() => flashBanner('tx-banner', ''), 6000);
              render({ preserveScroll: true });
            } catch (err) {
              const sEl = $('rg-status');
              if (sEl) { sEl.className = 'status-err'; sEl.textContent = lowerText(`registration status: ${err.message || err}`); }
            } finally {
              busy = false;
            }
          };

          const chkBtn = $('rg-check');
          if (chkBtn) chkBtn.onclick = pollFunding;
          if (canRevealFunding) {
            pollFunding();
            st.regPollTimer = setInterval(pollFunding, 3500);
          }
        }
      }
      normalizeCase($('wallet-modal'));
      if (refocus || !modal.contains(document.activeElement)) focusModalContent(modal, true);
    };
    draw(true);
  }

  function routePendingLabel(route) {
    const p = route.p;
    if (p === '/mod') return 'moderation';
    if (p === '/users') return 'users';
    if (p === '/feed') return 'my feed';
    if (p === '/admin') return 'admin settings';
    if (p === '/faq') return 'FAQ';
    if (p === '/search') {
      const q = (route.sp.get('q') || '').trim();
      return q ? `search: ${q}` : 'search';
    }
    const mThr = p.match(/^\/t\/(\d+)$/);
    if (mThr) return `topic #${mThr[1]}`;
    const mUsr = p.match(/^\/u\/(oct[1-9A-HJ-NP-Za-km-z]{44})$/);
    if (mUsr) return `profile ${shortAddr(mUsr[1])}`;
    const mCat = p.match(/^\/c\/(\d+)$/);
    if (mCat) {
      const cats = route.active?.meta?.categories || [];
      return cats[num(mCat[1])] || `board #${mCat[1]}`;
    }
    return lowerText(route.active?.meta?.title || st.cfg?.title || 'forum');
  }

  function focusRouteHeading() {
    const app = $('app');
    if (!app) return;
    const target = app.querySelector('.cat-bar, h1, h2, h3, .box') || app;
    target.setAttribute('tabindex', '-1');
    target.focus({ preventScroll: true });
  }

  async function render(opts = {}) {
    const route = parseRoute();
    if (!route) return;
    const gen = ++navGen;
    const app = $('app');
    const preserveScroll = Boolean(opts.preserveScroll);
    if (!preserveScroll) activityVisit = null;
    const isNewNav = Boolean(opts.isNewNav);
    const restoreScrollY = typeof opts.restoreScrollY === 'number' ? opts.restoreScrollY : null;
    const hasHashTarget = Boolean(location.hash && /^#(?:r|op)-\d+$/.test(location.hash));
    const savedScrollY = preserveScroll ? window.scrollY : 0;
    const topicsY = activityVisit ? $('recent-topics')?.getBoundingClientRect().top : null;

    if (restoreRole() && roleScope && !opts.isBoot) {
      await refreshRole();
      if (!isGen(gen)) return;
    }
    renderChrome(route);
    const isSyncRoute = route.p === '/circles' || route.p === '/shards' || route.p === '/docs' || route.p === '/faq' || route.p === '/launch';
    if (!preserveScroll) {
      app.onclick = null;
      app.oninput = null;
      if (isNewNav && !hasHashTarget) window.scrollTo(0, 0);
      if (!isSyncRoute && (!st.usingSnapshot || isNewNav || (restoreScrollY !== null && !opts.isBoot))) {
        const lbl = routePendingLabel(route);
        app.innerHTML = `<div class="cat-bar"><span>${esc(lbl)}</span><span>loading</span></div><div class="box muted pending-box">loading ${esc(lbl)}...</div>`;
        normalizeCase(app);
      }
    }

    try {
      const mCat = route.p.match(/^\/c\/(\d+)$/);
      const mThr = route.p.match(/^\/t\/(\d+)$/);
      const mUsr = route.p.match(/^\/u\/(oct[1-9A-HJ-NP-Za-km-z]{44})$/);
      if (route.p === '/circles' || route.p === '/shards') {
        app.onclick = null;
        app.oninput = null;
        renderCircles();
      } else if (route.p === '/docs') {
        app.onclick = null;
        app.oninput = null;
        renderDocs();
      } else if (route.p === '/faq') {
        app.onclick = null;
        app.oninput = null;
        renderFaq(route, gen);
      } else if (route.p === '/launch') {
        app.onclick = null;
        app.oninput = null;
        renderLaunch();
      } else if (route.p === '/users') {
        await renderUsers(route, gen);
      } else if (route.p === '/feed') {
        await renderPersonalFeed(route, gen);
      } else if (route.p === '/admin') {
        await renderAdmin(route, gen);
      } else if (route.p === '/recent') {
        await renderFeed(route, -1, gen);
      } else if (route.p === '/mod') {
        await renderMod(route, gen);
      } else if (route.p === '/search') {
        await renderSearch(route, route.sp.get('q') || '', gen);
      } else if (mCat) {
        await renderFeed(route, num(mCat[1]), gen);
      } else if (mThr) {
        await renderThread(route, num(mThr[1]), gen);
      } else if (mUsr) {
        await renderUser(mUsr[1], gen);
      } else {
        await renderFeed(route, -1, gen);
      }
      if (!isGen(gen)) return;
      normalizeCase(app);
      updateOracleDom();
      applyStagedMarkers(app);
      if (preserveScroll) {
        const anchor = activityVisit && topicsY != null && topicsY <= 1 && $('recent-topics');
        window.scrollTo(0, anchor ? window.scrollY + anchor.getBoundingClientRect().top - topicsY : savedScrollY);
      } else if (restoreScrollY !== null && !hasHashTarget) {
        window.scrollTo(0, restoreScrollY);
        requestAnimationFrame(() => { if (isGen(gen)) window.scrollTo(0, restoreScrollY); });
      } else if (isNewNav && !hasHashTarget) {
        window.scrollTo(0, 0);
        focusRouteHeading();
      }
      if (st.account.signedIn && route.p !== '/feed') {
        scanPersonalFeed(route.active.circle, route.active.meta, false)
          .then(() => { if (isGen(gen)) applyFeedIndicators(app); })
          .catch(() => {});
      }
    } catch (err) {
      if (!isGen(gen)) return;
      app.onclick = null;
      app.oninput = null;
      app.innerHTML = `<div class="box">${esc(lowerText(`error loading state: ${err.message || err}`))}</div>`;
    }
  }

  if ('scrollRestoration' in history) {
    try { history.scrollRestoration = 'manual'; } catch (_) {}
  }

  let scrollSaveTimer = null;
  function saveScroll() {
    clearTimeout(scrollSaveTimer);
    scrollSaveTimer = null;
    if (!st.bootReady || document.body.classList.contains('modal-open') || document.querySelector('#app .pending-box')) return;
    try { history.replaceState({ ...(history.state || {}), scrollY: window.scrollY }, ''); } catch (_) {}
  }
  window.addEventListener('scroll', () => {
    if (!scrollSaveTimer) scrollSaveTimer = setTimeout(saveScroll, 200);
  }, { passive: true });
  window.addEventListener('pagehide', () => {
    saveScroll();
    if (snapSaveTimer) flushSnapSave();
  });

  function navTo(href) {
    saveScroll();
    history.pushState({ scrollY: 0 }, '', href);
    if (!st.bootReady) {
      st.pendingNav = { href, isNewNav: true, restoreScrollY: null };
      return;
    }
    render({ isNewNav: true });
  }

  document.addEventListener('click', (e) => {
    const a = e.target.closest('a[href]');
    if (!a || a.target === '_blank' || e.metaKey || e.ctrlKey || e.shiftKey) return;
    const href = a.getAttribute('href') || '';
    if (!href.startsWith('/') || href.startsWith('/llms.txt') || href.startsWith('/agent.json')) return;
    e.preventDefault();
    navTo(href);
  });

  window.addEventListener('popstate', (e) => {
    const savedY = num(e.state?.scrollY, 0);
    if (!st.bootReady) {
      st.pendingNav = { href: `${location.pathname}${location.search}${location.hash}`, isNewNav: false, restoreScrollY: savedY };
      return;
    }
    render({ restoreScrollY: savedY });
  });

  $('search-form').onsubmit = (e) => {
    e.preventDefault();
    const q = $('search-input').value.trim();
    const href = routeHref('/search', { q });
    if (!st.bootReady) {
      history.pushState({ scrollY: 0 }, '', href);
      st.pendingNav = { href, isNewNav: true, restoreScrollY: null };
      $('app').innerHTML = `<div class="cat-bar"><span>search: ${esc(q)}</span><span>queued</span></div><div class="box muted pending-box">connecting to RPC, search queued...</div>`;
      normalizeCase($('app'));
      return;
    }
    navTo(href);
  };
  $('wallet-btn').onclick = () => {
    if (!st.bootReady) {
      st.pendingModal = 'signin';
      return;
    }
    openAccountModal(null, $('wallet-btn'));
  };
  $('wm-close').onclick = closeAccountModal;
  $('wallet-modal').onclick = (e) => { if (e.target === $('wallet-modal')) closeAccountModal(); };

  function isUserBusy() {
    if (!$('wallet-modal').classList.contains('hidden')) return true;
    if (!$('confirm-modal').classList.contains('hidden')) return true;
    const cp = $('compose-panel');
    if (cp && !cp.hidden) return true;
    const rp = $('rp-body');
    if (rp && rp.value.trim()) return true;
    const app = $('app');
    if (app) {
      if (app.querySelector('[data-edit-box]:not([hidden]), [data-tip-box]:not([hidden])')) return true;
      const ae = document.activeElement;
      if (ae && app.contains(ae) && /^(INPUT|TEXTAREA|SELECT)$/.test(ae.tagName)) return true;
    }
    return false;
  }

  async function checkLiveUpdates() {
    if (!st.bootReady || st.liveBusy || isTxBusy() || document.visibilityState !== 'visible' || !st.active?.circle) return;
    const route = parseRoute();
    if (!route || route.p === '/launch' || route.p === '/docs' || route.p === '/admin') return;
    st.liveBusy = true;
    try {
      st.viewCache.delete(`${st.active.circle}:get_meta:[]`);
      const freshMeta = normMeta(await view(st.active.circle, 'get_meta', [], false));
      const fp = metaFingerprint(freshMeta);
      const wasSnap = st.usingSnapshot;
      if (wasSnap) {
        st.usingSnapshot = false;
        flashBanner('tx-banner', '');
      }
      if (!st.liveFp) {
        st.liveFp = fp;
        return;
      }
      if (fp === st.liveFp && !wasSnap) {
        refreshOraclePrice().catch(() => {});
        return;
      }
      if (isUserBusy()) return;
      st.liveFp = fp;
      evictCircleViews(st.active.circle);
      if (st.account.signedIn) st.balCache.delete(st.account.address);
      if (freshMeta.next_circle && freshMeta.next_circle !== st.active.meta.next_circle) {
        await walkShards(true);
      } else {
        st.active.meta = freshMeta;
        st.circleFp.set(st.active.circle, fp);
        scheduleSnapSave();
      }
      await render({ preserveScroll: true });
      if (st.account.signedIn) updateHeaderButton().catch(() => {});
    } catch (_) {
    } finally {
      st.liveBusy = false;
    }
  }

  let visListenerBound = false;
  function startLivePoll() {
    if (st.liveTimer) clearInterval(st.liveTimer);
    st.liveTimer = setInterval(checkLiveUpdates, 20000);
    if (!visListenerBound) {
      visListenerBound = true;
      document.addEventListener('visibilitychange', () => {
        if (document.visibilityState === 'visible') checkLiveUpdates();
      });
    }
  }

  let bootInFlight = false;
  let bootRetryTimer = null;
  let bootAttempts = 0;
  const MAX_AUTO_BOOT_RETRIES = 3;

  async function bootClient(isManual = false) {
    if (bootInFlight || st.bootReady) return;
    if (bootRetryTimer) { clearTimeout(bootRetryTimer); bootRetryTimer = null; }
    if (isManual) {
      bootAttempts = 0;
      $('app').innerHTML = '<div class="cat-bar"><span>loading forum</span><span>retrying</span></div><div class="box muted pending-box">reconnecting to configuration and RPC...</div>';
    }
    bootInFlight = true;
    try {
      const qCircle = new URLSearchParams(location.search).get('c') || '';
      const applyRoot = () => {
        if (qCircle && CIRCLE_RE.test(qCircle)) {
          st.customCircle = qCircle;
          st.rootCircle = qCircle;
        } else {
          st.customCircle = '';
          st.rootCircle = st.cfg.root_circle;
        }
      };
      const loadPublicSnap = () => {
        try {
          const snap = JSON.parse(localStorage.getItem(snapStoreKey()) || 'null');
          if (
            snap &&
            Array.isArray(snap.shards) &&
            snap.shards.length &&
            snap.shards[0]?.circle === st.rootCircle &&
            snap.shards.every((s) => num(s?.meta?.privacy_mode) === 0)
          ) {
            st.shards = snap.shards;
            for (const s of st.shards) st.circleFp.set(s.circle, metaFingerprint(s.meta));
            parseRoute();
            st.liveFp = metaFingerprint(st.active?.meta);
            st.usingSnapshot = true;
            return true;
          }
        } catch (_) {}
        return false;
      };

      let usedBootCache = false;
      if (!isManual) {
        const cachedBoot = loadBootCache();
        if (cachedBoot) {
          st.cfg = cachedBoot.cfg;
          st.ver = cachedBoot.ver;
          applyTheme();
          applyRoot();
          if (loadPublicSnap()) {
            loadPersistentCaches();
            usedBootCache = true;
          }
        }
      }

      if (!usedBootCache) {
        const [res, vRes] = await Promise.all([
          fetch('/forum.config.json'),
          fetch('/version.json').catch(() => null)
        ]);
        if (!res.ok) throw new Error(`config http ${res.status}`);
        st.cfg = await res.json();
        if (vRes && vRes.ok) st.ver = await vRes.json().catch(() => null);
        saveBootCache();
        applyTheme();
        applyRoot();
        loadPersistentCaches();
        loadPublicSnap();
      }

      if (hasStoredSession()) await restoreSession();

      const consumePending = () => {
        const pNav = st.pendingNav;
        st.pendingNav = null;
        return { ...(pNav || { restoreScrollY: history.state?.scrollY || null }), isBoot: true };
      };

      if (st.usingSnapshot) {
        st.bootReady = true;
        if (st.account.signedIn) updateHeaderButton().catch(() => {});
        await render(consumePending());
        startLivePoll();
        if (st.pendingModal) {
          const pm = st.pendingModal;
          st.pendingModal = null;
          openAccountModal(pm);
        }
        (async () => {
          st.liveBusy = true;
          try {
            if (usedBootCache) {
              const [res, vRes] = await Promise.all([
                fetch('/forum.config.json').catch(() => null),
                fetch('/version.json').catch(() => null)
              ]);
              if (res && res.ok) {
                const freshCfg = await res.json().catch(() => null);
                if (freshCfg && typeof freshCfg === 'object' && CIRCLE_RE.test(freshCfg.root_circle || '')) {
                  const prevRoot = st.rootCircle;
                  st.cfg = freshCfg;
                  applyTheme();
                  applyRoot();
                  if (st.rootCircle !== prevRoot) evictCircleViews();
                }
              }
              if (vRes && vRes.ok) st.ver = await vRes.json().catch(() => st.ver);
              saveBootCache();
            }
            const prevFp = st.liveFp;
            const prevCircle = st.active?.circle;
            const prevRole = st.userRole;
            await walkShards(true);
            parseRoute();
            const nextFp = metaFingerprint(st.active?.meta);
            st.liveFp = nextFp;
            await refreshAccountContext(true);
            refreshOraclePrice().catch(() => {});
            const changed = nextFp !== prevFp || st.active?.circle !== prevCircle;
            if (changed || st.userRole !== prevRole) {
              const gen = navGen;
              while (isGen(gen) && isUserBusy()) await wait(300);
              if (!isGen(gen)) return;
              if (changed) evictCircleViews(st.active.circle);
              await render({ preserveScroll: true });
            } else {
              const curRoute = parseRoute();
              if (curRoute) renderChrome(curRoute);
            }
          } catch (_) {
            flashBanner('tx-banner', 'RPC busy, showing cached snapshot while reconnecting in background...');
          } finally {
            st.liveBusy = false;
          }
        })();
      } else {
        await walkShards();
        parseRoute();
        st.liveFp = metaFingerprint(st.active?.meta);
        await refreshAccountContext();
        refreshOraclePrice().catch(() => {});
        st.bootReady = true;
        await render(consumePending());
        startLivePoll();
        if (st.pendingModal) {
          const pm = st.pendingModal;
          st.pendingModal = null;
          openAccountModal(pm);
        }
      }
    } catch (err) {
      bootAttempts++;
      const willAuto = bootAttempts <= MAX_AUTO_BOOT_RETRIES;
      const delayMs = bootAttempts === 1 ? 1500 : (bootAttempts === 2 ? 3000 : 5000);
      $('app').innerHTML = `
        <div class="cat-bar"><span>connection error</span></div>
        <div class="box form-grid">
          <div class="status-err">${esc(lowerText(`failed to boot client: ${err.message || err}`))}</div>
          <div class="form-row">
            <button type="button" id="boot-retry-btn" class="btn btn-primary">retry</button>
            <span class="muted">${willAuto ? `retrying automatically (${bootAttempts}/${MAX_AUTO_BOOT_RETRIES})...` : 'check your connection and click retry.'}</span>
          </div>
        </div>`;
      const rBtn = $('boot-retry-btn');
      if (rBtn) {
        rBtn.onclick = () => {
          rBtn.disabled = true;
          bootClient(true);
        };
      }
      if (willAuto) {
        bootRetryTimer = setTimeout(() => {
          bootRetryTimer = null;
          bootClient(false);
        }, delayMs);
      }
    } finally {
      bootInFlight = false;
    }
  }

  bootClient(false);
})();
