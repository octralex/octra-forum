const $ = (id) => document.getElementById(id);
const CIRCLE_RE = /^oct[1-9A-HJ-NP-Za-km-z]{44}$/;
const PAD_BYTES = { '4k': 4096, '16k': 16384, '32k': 32768, '128k': 131072 };

const state = {
  wallet: '',
  rootCircle: '',
  shards: [],
  activeCircle: '',
  meta: null,
  cat: -1,
  page: 1,
  thread: null,
  replyOffset: 0,
  replyStack: [],
  wasmB64: '',
  e2eKey: null,
  e2eWarn: ''
};

function txHashOf(res) {
  return res?.tx_hash || res?.hash || '';
}

async function requireCallReceipt(res, label) {
  const h = txHashOf(res);
  if (!h) throw new Error(`${label} did not return a transaction hash`);
  const rcpt = await waitReceipt(h);
  if (!rcpt.success) throw new Error(`${label} failed: ${rcpt.error || 'unknown'}`);
  return rcpt;
}

async function validateE2eKey(circleId) {
  if (!state.e2eKey) {
    state.e2eWarn = '';
    return '';
  }
  state.e2eWarn = 'verifying passphrase against existing topics...';
  try {
    const sample = await viewCircle(circleId, 'get_threads', [-1, 1, 5]);
    const list = Array.isArray(sample?.threads) ? sample.threads : [];
    const e2eTopics = list.filter((t) => typeof t?.title === 'string' && (t.title.startsWith('E2E1:') || t.title.startsWith('E2E2:')));
    if (!e2eTopics.length) {
      state.e2eWarn = '';
      return '';
    }
    for (const t of e2eTopics) {
      const check = await e2eDecrypt(t.title, circleId, t.author, 'title');
      if (check.ok) {
        state.e2eWarn = '';
        return '';
      }
    }
    state.e2eWarn = 'passphrase did not decrypt existing topics, enter the correct passphrase before posting';
  } catch (_) {
    state.e2eWarn = 'could not verify passphrase against existing topics (RPC error), retry unlock before posting';
  }
  return state.e2eWarn;
}

async function requireWalletSession() {
  const s = await apiJson('/api/wallet/session');
  state.wallet = s.address || '';
  $('wallet-badge').textContent = state.wallet ? shortAddr(state.wallet) : 'locked';
  if (!CIRCLE_RE.test(state.wallet)) throw new Error('unlock your wallet in the main webcli tab first');
  return state.wallet;
}

function setStatus(msg, isErr = false) {
  const el = $('status');
  el.textContent = msg;
  el.classList.toggle('err', isErr);
}

function fmtOct(raw) {
  const n = BigInt(raw || 0);
  const s = n.toString().padStart(7, '0');
  return (s.slice(0, -6) + '.' + s.slice(-6)).replace(/\.?0+$/, '') + ' OCT';
}

function shortAddr(a) {
  return a && a.length > 14 ? `${a.slice(0, 8)}..${a.slice(-4)}` : (a || '');
}

function bytesToB64(bytes) {
  let bin = '';
  for (let i = 0; i < bytes.length; i += 0x8000) bin += String.fromCharCode(...bytes.subarray(i, i + 0x8000));
  return btoa(bin);
}

function b64ToBytes(b64) {
  return Uint8Array.from(atob(b64), (c) => c.charCodeAt(0));
}

function randHex(len) {
  const b = crypto.getRandomValues(new Uint8Array(len));
  return Array.from(b, (x) => x.toString(16).padStart(2, '0')).join('');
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
  if (!state.e2eKey || !text) return text;
  const nonce = crypto.getRandomValues(new Uint8Array(12));
  const alg = { name: 'AES-GCM', iv: nonce };
  const useV2 = Boolean(circle && author && field);
  if (useV2) alg.additionalData = new TextEncoder().encode(e2eAad(circle, author, field));
  const ct = new Uint8Array(await crypto.subtle.encrypt(alg, state.e2eKey, new TextEncoder().encode(text)));
  const out = new Uint8Array(12 + ct.length);
  out.set(nonce, 0);
  out.set(ct, 12);
  return (useV2 ? 'E2E2:' : 'E2E1:') + bytesToB64(out);
}

async function e2eDecrypt(val, circle = '', author = '', field = '') {
  if (typeof val !== 'string') return { text: val, ok: true };
  const isV2 = val.startsWith('E2E2:');
  const isV1 = val.startsWith('E2E1:');
  if (!isV1 && !isV2) return { text: val, ok: true, plaintext: true };
  if (!state.e2eKey) return { text: '[encrypted - enter passphrase]', ok: false };
  try {
    const raw = b64ToBytes(val.slice(5));
    const alg = { name: 'AES-GCM', iv: raw.subarray(0, 12) };
    if (isV2 && circle && author && field) alg.additionalData = new TextEncoder().encode(e2eAad(circle, author, field));
    const plain = await crypto.subtle.decrypt(alg, state.e2eKey, raw.subarray(12));
    return { text: new TextDecoder().decode(plain), ok: true };
  } catch (_) {
    return { text: '[encrypted - wrong passphrase]', ok: false };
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
      frame.set(bare, 0);
      frame.set(pad, bare.length);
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

async function apiJson(url, body) {
  const opts = body === undefined
    ? { method: 'GET' }
    : { method: 'POST', headers: { 'Content-Type': 'application/json' }, body: JSON.stringify(body) };
  const res = await fetch(url, opts);
  const data = await res.json().catch(() => ({}));
  if (!res.ok || data.error) throw new Error(data.error || `http ${res.status}`);
  return data;
}

function askPin(title, detail) {
  return new Promise((resolve) => {
    $('pin-title').textContent = title;
    $('pin-detail').textContent = detail;
    $('pin-input').value = '';
    $('pin-modal').classList.add('open');
    $('pin-input').focus();
    const done = (val) => {
      $('pin-modal').classList.remove('open');
      $('pin-ok').onclick = null;
      $('pin-cancel').onclick = null;
      $('pin-input').onkeydown = null;
      resolve(val);
    };
    $('pin-ok').onclick = () => done($('pin-input').value);
    $('pin-cancel').onclick = () => done(null);
    $('pin-input').onkeydown = (e) => {
      if (e.key === 'Enter') done($('pin-input').value);
      if (e.key === 'Escape') done(null);
    };
  });
}

function assetOu(b64Len) {
  const raw = Math.ceil(b64Len / 4) * 3;
  const tiers = [[4096, 5000], [16384, 10000], [32768, 20000], [131072, 40000], [524288, 80000]];
  for (const [lim, ou] of tiers) if (raw <= lim) return String(ou);
  return '160000';
}

async function loadWasmB64() {
  if (state.wasmB64) return state.wasmB64;
  for (const url of ['./forum.wasm', '../dist/forum.wasm']) {
    try {
      const r = await fetch(url);
      if (r.ok) {
        const buf = new Uint8Array(await r.arrayBuffer());
        if (buf.length > 4 && buf[0] === 0 && buf[1] === 0x61 && buf[2] === 0x73 && buf[3] === 0x6d) {
          state.wasmB64 = bytesToB64(buf);
          return state.wasmB64;
        }
      }
    } catch (_) {}
  }
  throw new Error('forum.wasm not found next to forum.html');
}

async function loadCircleHtmlBytes() {
  for (const u of ['./circle/index.html', '../circle/index.html']) {
    try {
      const r = await fetch(u);
      if (r.ok) return new Uint8Array(await r.arrayBuffer());
    } catch (_) {}
  }
  return null;
}

async function viewCircleRaw(circleId, method, params = []) {
  const r = await apiJson('/api/program/view', { circle_id: circleId, method, params });
  return r.result;
}

async function viewCircle(circleId, method, params = []) {
  const val = await viewCircleRaw(circleId, method, params);
  return typeof val === 'string' ? JSON.parse(val) : val;
}

function estimateCircleCallOu(method, meta, payloadBytes = 0) {
  const e = BigInt(Math.max(0, Math.trunc(Number(meta?.kv_entries) || 0)));
  const b = BigInt(Math.max(0, Math.trunc(Number(meta?.kv_bytes) || 0)));
  const p = BigInt(Math.max(0, Math.trunc(Number(payloadBytes) || 0)));
  let base;
  let floor;
  if (method === 'tip') {
    base = 1200000n + e * 8500n + (b * 7n) / 2n + p * 4n;
    floor = 3000000n;
  } else if (method === 'sweep') {
    base = 1050000n + e * 5500n + (b * 5n) / 2n + p * 4n;
    floor = 2500000n;
  } else if (method === 'spawn_next') {
    base = 2000000n + e * 3000n + b * 2n + p * 8n;
    floor = 4000000n;
  } else if (method === 'put_media') {
    base = 950000n + (e + 1n) * 2600n + ((b + p) * 9n) / 5n;
    floor = 2200000n;
  } else {
    base = 900000n + e * 2600n + (b * 3n) / 2n + p * 3n;
    floor = 2000000n;
  }
  const scaled = (base * 16n + 9n) / 10n;
  const need = scaled > floor ? scaled : floor;
  const capped = need > 20000000n ? 20000000n : need;
  return ((capped + 999n) / 1000n).toString();
}

async function callCircle(circleId, method, params, amountRaw = '0', ou = null, pin = null) {
  const payloadBytes = new TextEncoder().encode(JSON.stringify(params || [])).length;
  const meta = method !== 'init' && circleId === state.activeCircle ? state.meta : null;
  const useOu = ou ? String(ou) : estimateCircleCallOu(method, meta, payloadBytes);
  const usePin = pin ?? await askPin(`confirm ${method}`, `circle: ${circleId}\namount: ${fmtOct(amountRaw)} | fee: ${useOu} ou`);
  if (!usePin) throw new Error('cancelled');
  return apiJson('/api/program/call', { circle_id: circleId, method, params, amount: String(amountRaw), ou: useOu, pin: usePin });
}

async function waitCircleReady(circleId, tries = 26) {
  for (let i = 0; i < tries; i++) {
    await new Promise((r) => setTimeout(r, 2500));
    try {
      const info = await apiJson(`/api/circle/info?circle_id=${encodeURIComponent(circleId)}`);
      if (info && info.circle_id === circleId) return info;
    } catch (_) {}
  }
  throw new Error('timed out waiting for circle confirmation');
}

async function waitInitReady(circleId, tries = 22) {
  for (let i = 0; i < tries; i++) {
    await new Promise((r) => setTimeout(r, 2500));
    try {
      const m = await viewCircle(circleId, 'get_meta', []);
      if (m && m.initialized) return m;
    } catch (_) {}
  }
  throw new Error('timed out waiting for init confirmation');
}

async function waitReceipt(txHash, tries = 24) {
  for (let i = 0; i < tries; i++) {
    await new Promise((r) => setTimeout(r, 2500));
    try {
      const r = await apiJson(`/api/program/receipt?tx_hash=${encodeURIComponent(txHash)}`);
      if (r && typeof r.success === 'boolean') return r;
    } catch (_) {}
  }
  throw new Error(`receipt unavailable for ${txHash}`);
}

async function waitTxStatus(txHash, tries = 24) {
  for (let i = 0; i < tries; i++) {
    await new Promise((r) => setTimeout(r, 2500));
    try {
      const tx = await apiJson(`/api/tx/status?tx_hash=${encodeURIComponent(txHash)}`);
      if (tx && tx.status && tx.status !== 'pending') return tx;
    } catch (_) {
      try {
        const r = await apiJson(`/api/program/receipt?tx_hash=${encodeURIComponent(txHash)}`);
        if (r && typeof r.success === 'boolean') return { status: r.success ? 'confirmed' : 'rejected', error: r.error };
      } catch (_) {}
    }
  }
  return null;
}

async function uploadCircleUi(circleId, pin, sealedOpts = null) {
  const bytes = await loadCircleHtmlBytes();
  if (!bytes || !bytes.length) throw new Error('circle/index.html not found, cannot upload onchain UI');
  let res;
  if (sealedOpts) {
    const enc = await encryptSealedBytes(circleId, sealedOpts.keyId, sealedOpts.passphrase, bytes, sealedOpts.padding);
    res = await apiJson('/api/circle/asset_encrypted', {
      circle_id: circleId,
      path: '/index.html',
      content_type: 'text/html',
      ciphertext_b64: enc.ciphertext_b64,
      key_id: sealedOpts.keyId,
      plaintext_hash: enc.plaintext_hash,
      encoding: 'identity',
      padding_class: sealedOpts.padding,
      metadata_mode: 'reveal',
      ou: assetOu(enc.ciphertext_b64.length),
      pin
    });
  } else {
    const b64 = bytesToB64(bytes);
    res = await apiJson('/api/circle/asset_plain', {
      circle_id: circleId,
      path: '/index.html',
      content_type: 'text/html',
      body_b64: b64,
      encoding: 'identity',
      ou: assetOu(b64.length),
      pin
    });
  }
  const txHash = txHashOf(res);
  if (!txHash) throw new Error('UI upload did not return a transaction hash');
  const st = await waitTxStatus(txHash, 24);
  if (!st || st.status !== 'confirmed') {
    throw new Error(`UI upload not confirmed: ${st ? (st.error || st.status) : 'timed out waiting for confirmation'}`);
  }
}

function showTab(name) {
  for (const t of ['launch', 'open', 'admin']) {
    $(`view-${t}`).hidden = t !== name;
    $(`tab-${t}`).classList.toggle('active', t === name);
  }
}

function syncLaunchModeUi() {
  const mode = $('l-mode').value;
  $('l-pass-wrap').hidden = mode === 'public';
  $('l-gate-wrap').hidden = mode !== 'encrypted';
  $('l-key-wrap').hidden = mode !== 'sealed';
}

async function launchForum() {
  const mode = $('l-mode').value;
  const title = $('l-title').value.trim();
  const desc = $('l-desc').value.trim();
  const cats = $('l-cats').value.trim();
  const withUi = $('l-ui').checked;
  const pass = $('l-pass').value;
  const isSealed = mode === 'sealed';
  const isEncrypted = mode === 'encrypted';
  if (!title) return setStatus('forum title is required', true);
  if ((isSealed || isEncrypted) && !pass) return setStatus('passphrase is required for private/sealed mode', true);

  try {
    const walletAddr = await requireWalletSession();
    setStatus('loading forum.wasm...');
    const codeB64 = await loadWasmB64();
    let deployOu = String(Math.max(200000, codeB64.length * 16 + 4096));
    try {
      const q = await fetch('/api/fee?op=deploy_circle').then((r) => (r.ok ? r.json() : null));
      if (q && q.recommended && BigInt(q.recommended) > BigInt(deployOu)) deployOu = String(q.recommended);
    } catch (_) {}
    const estOct = fmtOct(BigInt(deployOu) + 40000n);
    const pin = await askPin('launch forum', `deploy ${mode} wasm_v1 circle "${title}"\nestimated cost: ~${estOct}`);
    if (!pin) return setStatus('launch cancelled');

    setStatus('step 1/3: deploying wasm_v1 circle...');
    const dep = await apiJson('/api/circle/deploy', {
      runtime: 'wasm_v1',
      privacy_class: isSealed ? 'sealed' : 'public',
      browser_mode: isSealed ? 'native_sealed' : 'gateway_allowed',
      resource_mode: isSealed ? 'sealed_read' : 'public_resources',
      code_b64: codeB64,
      limits: {
        max_stable_bytes: '33554432',
        max_assets_bytes: '33554432',
        max_inline_value: '65536',
        max_wasm_bytes: '33554432'
      },
      ou: deployOu,
      pin
    });
    const circleId = dep.circle_id;
    setStatus(`step 1/3 submitted ${circleId} (waiting for epoch)...`);
    await waitCircleReady(circleId);

    const pmode = isSealed ? 2 : (isEncrypted ? 1 : 0);
    const gated = isSealed ? 1 : (isEncrypted && $('l-gated').checked ? 1 : 0);
    const salt = isEncrypted ? randHex(16) : '';
    setStatus('step 2/3: initializing forum metadata...');
    const initCall = await callCircle(circleId, 'init', [title, desc, cats, '', 1, pmode, gated, salt], '0', '10000', pin);
    await requireCallReceipt(initCall, 'init');
    const initMeta = await waitInitReady(circleId);
    if (!initMeta.initialized || initMeta.owner !== walletAddr) {
      throw new Error(`unexpected owner ${initMeta.owner} (expected ${walletAddr})`);
    }

    if (withUi && !isEncrypted) {
      setStatus(isSealed ? 'step 3/3: encrypting & uploading sealed UI (OCRS1)...' : 'step 3/3: uploading onchain circle ui...');
      const sOpts = isSealed ? { passphrase: pass, keyId: $('l-keyid').value.trim() || 'k1', padding: $('l-pad').value || '4k' } : null;
      await uploadCircleUi(circleId, pin, sOpts);
    }

    setStatus(`${mode} forum live: ${circleId}`);
    const box = $('launch-result');
    box.hidden = false;
    box.replaceChildren();
    const h = document.createElement('div');
    h.className = 'f-title';
    h.textContent = `${mode} forum live: ${circleId}`;
    const info = document.createElement('div');
    info.className = 'f-meta';
    info.textContent = isSealed
      ? `Open oct://${circleId}/index.html in Circles with your passphrase.`
      : (isEncrypted ? `Share circle ID + passphrase with members (add members under Manage tab if gated).` : `Circle ID: ${circleId} (oct://${circleId}/index.html)`);
    const row = document.createElement('div');
    row.className = 'f-row';
    row.style.marginTop = '8px';
    const bOpen = document.createElement('button');
    bOpen.className = 'f-btn primary';
    bOpen.textContent = 'open forum now';
    bOpen.onclick = async () => {
      $('open-id').value = circleId;
      if (isEncrypted) $('open-pass').value = pass;
      showTab('open');
      await openForum(circleId);
    };
    const aCircle = document.createElement('a');
    aCircle.className = 'f-btn';
    aCircle.href = `circles.html?uri=${encodeURIComponent(`oct://${circleId}/index.html`)}`;
    aCircle.textContent = 'open in circle browser';
    row.append(bOpen, aCircle);
    box.append(h, info, row);
  } catch (err) {
    setStatus(err.message || String(err), true);
  }
}

async function openForum(rootId) {
  if (!CIRCLE_RE.test(rootId)) return setStatus('invalid circle id', true);
  try {
    setStatus(`loading linked circles from ${rootId}...`);
    const shards = [];
    const seen = new Set();
    let cur = rootId;
    while (cur && !seen.has(cur) && shards.length < 64) {
      seen.add(cur);
      const meta = await viewCircle(cur, 'get_meta', []);
      shards.push({ circle: cur, meta });
      cur = meta.next_circle || '';
    }
    if (cur && !seen.has(cur)) {
      throw new Error('linked circle chain exceeded 64 hops');
    }
    state.rootCircle = rootId;
    state.shards = shards;
    const tip = shards[shards.length - 1];
    state.activeCircle = tip.circle;
    state.meta = tip.meta;
    state.cat = -1;
    state.page = 1;
    state.thread = null;
    state.replyOffset = 0;
    state.e2eKey = null;
    state.e2eWarn = '';
    $('e2e-bar').hidden = tip.meta.privacy_mode !== 1;
    if (tip.meta.privacy_mode === 1 && $('open-pass').value && tip.meta.salt) {
      state.e2eKey = await deriveE2eKey($('open-pass').value, tip.meta.salt);
      await validateE2eKey(tip.circle);
    }
    $('forum-shell').hidden = false;
    $('tab-admin').hidden = false;
    renderHeader();
    await loadFeed();
    setStatus(state.e2eWarn
      ? `connected to circle #${tip.meta.shard_index} (warning: ${state.e2eWarn})`
      : `connected to circle #${tip.meta.shard_index} (${tip.circle})`, Boolean(state.e2eWarn));
  } catch (err) {
    setStatus(err.message || String(err), true);
  }
}

function renderHeader() {
  const m = state.meta;
  const tag = m.privacy_mode === 2 ? ' [sealed]' : (m.privacy_mode === 1 ? ' [encrypted]' : '');
  $('f-name').textContent = `${m.title || 'Forum'}${tag}${m.gated ? ' [gated]' : ''}${m.archived ? ' [archived]' : ''}`;
  $('f-desc').textContent = `${m.description || ''} | ${m.thread_count} topics | ${m.post_count} replies | ${m.kv_entries} kv entries`;
  const sel = $('shard-select');
  sel.replaceChildren();
  for (const s of state.shards) {
    const o = document.createElement('option');
    o.value = s.circle;
    o.textContent = `circle #${s.meta.shard_index}${s.meta.archived ? ' (archive)' : ' (active)'}`;
    o.selected = s.circle === state.activeCircle;
    sel.append(o);
  }
  const ntCat = $('nt-cat');
  ntCat.replaceChildren();
  const bar = $('cat-bar');
  bar.replaceChildren();
  const allBtn = document.createElement('button');
  allBtn.className = `f-btn${state.cat === -1 ? ' active' : ''}`;
  allBtn.textContent = 'recent';
  allBtn.onclick = () => { state.cat = -1; state.page = 1; renderHeader(); loadFeed(); };
  bar.append(allBtn);
  (m.categories || []).forEach((c, idx) => {
    const b = document.createElement('button');
    b.className = `f-btn${state.cat === idx ? ' active' : ''}`;
    b.textContent = c;
    b.onclick = () => { state.cat = idx; state.page = 1; renderHeader(); loadFeed(); };
    bar.append(b);
    const o = document.createElement('option');
    o.value = String(idx);
    o.textContent = c;
    ntCat.append(o);
  });
  $('btn-new-thread').hidden = Boolean(m.archived);
  $('admin-stats').textContent = `circle #${m.shard_index} | ${state.activeCircle} | owner ${m.owner} | mode ${m.privacy_mode || 0} | gated ${Boolean(m.gated)} | kv ${m.kv_entries} (${m.kv_bytes} B)`;
}

async function loadFeed() {
  $('thread-detail').hidden = true;
  $('thread-list').hidden = false;
  const data = await viewCircle(state.activeCircle, 'get_threads', [state.cat, state.page, 20]);
  const list = $('thread-list');
  list.replaceChildren();
  if (!data.threads.length) {
    list.textContent = 'no topics yet';
    return;
  }
  const cats = state.meta.categories || [];
  for (const t of data.threads) {
    const dec = t.hidden ? { text: '[hidden]', ok: true } : await e2eDecrypt(t.title, state.activeCircle, t.author, 'title');
    const row = document.createElement('div');
    row.className = 'f-thread';
    row.onclick = () => { state.replyStack = []; openThread(t.tid, 0); };
    const title = document.createElement('div');
    title.className = 'f-title';
    title.textContent = `${t.pinned ? '[pinned] ' : ''}${t.locked ? '[locked] ' : ''}${t.hidden ? '[hidden] ' : ''}${dec.text}`;
    const meta = document.createElement('div');
    meta.className = 'f-meta';
    meta.textContent = `#${t.tid} | ${cats[t.cat] || 'General'} | ${t.author_name || shortAddr(t.author)} (${shortAddr(t.author)}) | score ${t.score} | tips ${fmtOct(t.tips)} | ${t.replies} replies`;
    row.append(title, meta);
    list.append(row);
  }
  const totalPages = Math.max(1, Math.ceil((data.total || 0) / 20));
  if (totalPages > 1) {
    const pg = document.createElement('div');
    pg.className = 'f-between';
    pg.style.marginTop = '10px';
    const info = document.createElement('span');
    info.className = 'f-meta';
    info.textContent = `page ${state.page} of ${totalPages} (${data.total} topics)`;
    const btns = document.createElement('div');
    btns.className = 'f-row';
    if (state.page > 1) {
      const bPrev = document.createElement('button');
      bPrev.className = 'f-btn'; bPrev.textContent = 'prev';
      bPrev.onclick = () => { state.page -= 1; loadFeed(); };
      btns.append(bPrev);
    }
    if (state.page < totalPages) {
      const bNext = document.createElement('button');
      bNext.className = 'f-btn'; bNext.textContent = 'next';
      bNext.onclick = () => { state.page += 1; loadFeed(); };
      btns.append(bNext);
    }
    pg.append(info, btns);
    list.append(pg);
  }
}

async function loadMediaImg(mediaPath) {
  if (!mediaPath) return null;
  let cid = state.activeCircle;
  let p = mediaPath;
  if (mediaPath.startsWith('oct://')) {
    cid = mediaPath.slice(6, 53);
    p = mediaPath.slice(53);
  }
  if (!CIRCLE_RE.test(cid)) return null;
  const kv = p.match(/^\/kv\/(\d+)$/);
  if (kv) {
    try {
      const raw = await viewCircleRaw(cid, 'get_media', [Number(kv[1])]);
      if (typeof raw !== 'string') return null;
      const nl = raw.indexOf('\n');
      if (nl < 1) return null;
      let ct = raw.slice(0, nl);
      let bytes = b64ToBytes(raw.slice(nl + 1));
      if (ct === 'application/octet-stream') {
        if (!state.e2eKey) return null;
        const plain = await crypto.subtle.decrypt({ name: 'AES-GCM', iv: bytes.subarray(0, 12) }, state.e2eKey, bytes.subarray(12));
        bytes = new Uint8Array(plain);
        ct = 'image/webp';
      }
      if (!/^image\/(webp|jpeg|png|gif)$/i.test(ct)) return null;
      const img = document.createElement('img');
      img.className = 'f-media';
      img.src = URL.createObjectURL(new Blob([bytes], { type: ct }));
      img.alt = p;
      return img;
    } catch (_) {
      return null;
    }
  }
  if (!p.startsWith('/media/')) return null;
  try {
    const a = await apiJson(`/api/circle/asset?circle_id=${encodeURIComponent(cid)}&path=${encodeURIComponent(p)}`);
    if (!a || !a.body_b64) return null;
    const ct = a.content_type || '';
    const sameCircle = cid === state.activeCircle;
    const okCt = /^image\/(png|jpeg|webp|gif)$/i.test(ct) || (sameCircle && /^image\/svg\+xml$/i.test(ct));
    if (!okCt) return null;
    const raw = b64ToBytes(a.body_b64);
    const img = document.createElement('img');
    img.className = 'f-media';
    img.src = URL.createObjectURL(new Blob([raw], { type: ct }));
    img.alt = p;
    return img;
  } catch (_) {
    return null;
  }
}

async function openThread(tid, offset = 0) {
  state.replyOffset = offset;
  setStatus(`loading topic #${tid}...`);
  const th = await viewCircle(state.activeCircle, 'get_thread', [tid]);
  const rp = await viewCircle(state.activeCircle, 'get_replies', [tid, offset, 50]);
  state.thread = th;
  $('thread-list').hidden = true;
  const box = $('thread-detail');
  box.hidden = false;
  box.replaceChildren();

  const back = document.createElement('button');
  back.className = 'f-btn';
  back.textContent = 'back to topics';
  back.onclick = () => loadFeed();

  const decTitle = th.hidden ? { text: '[hidden]' } : await e2eDecrypt(th.title, state.activeCircle, th.author, 'title');
  const decBody = th.hidden ? { text: '[hidden by moderator]' } : await e2eDecrypt(th.body, state.activeCircle, th.author, 'body');

  const head = document.createElement('div');
  head.className = 'f-title';
  head.textContent = `#${th.tid} ${decTitle.text}`;

  const info = document.createElement('div');
  info.className = 'f-meta';
  info.textContent = `${th.author_name || shortAddr(th.author)} (${th.author}) | epoch ${th.created} | score ${th.score} | tips ${fmtOct(th.tips)}`;

  const body = document.createElement('div');
  body.className = 'f-body';
  body.textContent = decBody.text;

  box.append(back, head, info, body);
  if (!th.hidden && th.media) {
    const img = await loadMediaImg(th.media);
    if (img) box.append(img);
  }

  if (!state.meta.archived) {
    const acts = document.createElement('div');
    acts.className = 'f-row';
    const bUp = document.createElement('button');
    bUp.className = 'f-btn';
    bUp.textContent = '+1 upvote';
    bUp.onclick = async () => { await callCircle(state.activeCircle, 'vote', [0, th.tid, 0, 1]); setStatus('vote submitted'); };
    const bTip = document.createElement('button');
    bTip.className = 'f-btn';
    bTip.textContent = 'tip 0.05 OCT';
    bTip.onclick = async () => { await callCircle(state.activeCircle, 'tip', [0, th.tid, 0], '50000'); setStatus('tip submitted'); };
    const bFlag = document.createElement('button');
    bFlag.className = 'f-btn';
    bFlag.textContent = 'flag';
    bFlag.onclick = async () => {
      const reason = prompt('flag reason');
      if (!reason) return;
      await callCircle(state.activeCircle, 'flag', [0, th.tid, 0, reason]);
      setStatus('flag submitted');
    };
    acts.append(bUp, bTip, bFlag);
    box.append(acts);
  }

  for (const r of rp.replies) {
    const d = document.createElement('div');
    d.className = `f-reply${r.parent > 0 ? ' nested' : ''}`;
    const rm = document.createElement('div');
    rm.className = 'f-meta';
    rm.textContent = `#${r.seq}${r.parent ? ` -> #${r.parent}` : ''} | ${r.author_name || shortAddr(r.author)} (${shortAddr(r.author)}) | score ${r.score} | tips ${fmtOct(r.tips)}`;
    const decR = r.hidden ? { text: '[hidden]' } : await e2eDecrypt(r.body, state.activeCircle, r.author, 'body');
    const rb = document.createElement('div');
    rb.className = 'f-body';
    rb.textContent = decR.text;
    d.append(rm, rb);
    if (!r.hidden && r.media) {
      const img = await loadMediaImg(r.media);
      if (img) d.append(img);
    }
    if (!state.meta.archived) {
      const ra = document.createElement('div');
      ra.className = 'f-row';
      ra.style.marginTop = '6px';
      const u = document.createElement('button');
      u.className = 'f-btn';
      u.textContent = '+1';
      u.onclick = async () => { await callCircle(state.activeCircle, 'vote', [1, th.tid, r.seq, 1]); setStatus('reply vote submitted'); };
      const tp = document.createElement('button');
      tp.className = 'f-btn';
      tp.textContent = 'tip 0.05';
      tp.onclick = async () => { await callCircle(state.activeCircle, 'tip', [1, th.tid, r.seq], '50000'); setStatus('reply tip submitted'); };
      ra.append(u, tp);
      d.append(ra);
    }
    box.append(d);
  }

  if (offset > 0 || rp.next_offset > 0) {
    const pg = document.createElement('div');
    pg.className = 'f-between';
    pg.style.marginTop = '10px';
    const lbl = document.createElement('span');
    lbl.className = 'f-meta';
    lbl.textContent = `replies ${offset + 1}-${offset + rp.replies.length} of ${rp.total}`;
    const btns = document.createElement('div');
    btns.className = 'f-row';
    if (offset > 0) {
      const bPrev = document.createElement('button');
      bPrev.className = 'f-btn'; bPrev.textContent = 'prev replies';
      bPrev.onclick = () => {
        const prevOff = state.replyStack.length ? state.replyStack.pop() : Math.max(0, offset - 50);
        openThread(tid, prevOff);
      };
      btns.append(bPrev);
    }
    if (rp.next_offset > 0) {
      const bNext = document.createElement('button');
      bNext.className = 'f-btn'; bNext.textContent = 'more replies';
      bNext.onclick = () => {
        state.replyStack.push(offset);
        openThread(tid, rp.next_offset);
      };
      btns.append(bNext);
    }
    pg.append(lbl, btns);
    box.append(pg);
  }

  if (!state.meta.archived && !th.locked) {
    const form = document.createElement('div');
    form.className = 'f-grid';
    form.style.marginTop = '10px';
    const ta = document.createElement('textarea');
    ta.className = 'f-input';
    ta.rows = 3;
    ta.placeholder = 'write a reply...';
    const sb = document.createElement('button');
    sb.className = 'f-btn primary';
    sb.textContent = 'post reply';
    sb.onclick = async () => {
      if (!ta.value.trim()) return;
      try {
        const walletAddr = await requireWalletSession();
        if (state.meta.privacy_mode === 1 && (!state.e2eKey || state.e2eWarn)) {
          return setStatus(state.e2eWarn || 'unlock passphrase before posting', true);
        }
        const payload = state.meta.privacy_mode === 1
          ? await e2eEncrypt(ta.value.trim(), state.activeCircle, walletAddr, 'body')
          : ta.value.trim();
        await callCircle(state.activeCircle, 'create_reply', [th.tid, 0, payload, '']);
        ta.value = '';
        setStatus('reply submitted (refresh after epoch)');
      } catch (err) { setStatus(err.message || String(err), true); }
    };
    form.append(ta, sb);
    box.append(form);
  }
  setStatus(`loaded topic #${tid}`);
}

async function spawnSuccessor() {
  try {
    const walletAddr = await requireWalletSession();
    let parentCircle = state.activeCircle;
    let m = await viewCircle(parentCircle, 'get_meta', []);
    let nextId = ($('rollover-next')?.value || '').trim();
    if (nextId && !CIRCLE_RE.test(nextId)) throw new Error('invalid resume child circle id');

    const prevMeta = CIRCLE_RE.test(m.prev_circle || '') ? await viewCircle(m.prev_circle, 'get_meta', []) : null;
    const sealedToTip = Boolean(prevMeta?.archived && prevMeta.next_circle === parentCircle);
    const untouchedChild = Boolean(m.read_only && Number(m.mod_count || 0) === 0 && Number(m.thread_count || 0) === 0);
    if (sealedToTip) {
      if (nextId === parentCircle) {
        if (!m.read_only) {
          if ($('rollover-next')) $('rollover-next').value = '';
          return setStatus(`rollover to ${parentCircle} is already complete`);
        }
        if (!untouchedChild) {
          throw new Error('child circle already completed rollover (mod_count > 0 or threads > 0), refusing to overwrite live state from archived parent');
        }
        parentCircle = m.prev_circle;
        m = prevMeta;
      } else if (!nextId && untouchedChild) {
        nextId = parentCircle;
        parentCircle = m.prev_circle;
        m = prevMeta;
      }
    }
    if (nextId && m.archived && m.next_circle === nextId) {
      const cm = await viewCircle(nextId, 'get_meta', []);
      if (!cm.read_only) {
        if ($('rollover-next')) $('rollover-next').value = '';
        return setStatus(`rollover to ${nextId} is already complete`);
      }
      if (Number(cm.mod_count || 0) > 0 || Number(cm.thread_count || 0) > 0) {
        throw new Error('child circle already completed rollover (mod_count > 0 or threads > 0), refusing to overwrite live state from archived parent');
      }
    }
    if (m.owner !== walletAddr) {
      throw new Error(`only the circle owner (${m.owner}) can roll over to a successor circle`);
    }
    let sealedOpts = null;
    if (m.privacy_mode === 2) {
      const pass = prompt('Enter sealed circle passphrase to encrypt successor UI (OCRS1):');
      if (!pass) throw new Error('passphrase required to upload sealed UI during rollover');
      sealedOpts = { passphrase: pass, keyId: 'k1', padding: '4k' };
    }
    const codeB64 = await loadWasmB64();
    const pin = await askPin('staged circle rollover', `${nextId ? `resumes rollover into ${nextId}` : `spawns circle #${m.shard_index + 1}`}, initializes atomically read-only, migrates users, seals parent, reconciles, and restores policy`);
    if (!pin) return;

    if (!nextId) {
      setStatus('step 1/7: spawning successor circle onchain...');
      const sp = await callCircle(parentCircle, 'spawn_next', [codeB64], '0', '10000', pin);
      const rcpt = await requireCallReceipt(sp, 'spawn_next');
      const evChild = Array.isArray(rcpt?.events)
        ? rcpt.events.find((e) => e?.event === 'ShardSpawned')?.values?.[0]
        : '';
      const spawned = CIRCLE_RE.test(evChild || '') ? evChild : (rcpt.return_value || '');
      if (!CIRCLE_RE.test(spawned)) {
        throw new Error(`spawn_next failed: ${spawned || 'invalid child id'}`);
      }
      nextId = spawned;
      if ($('rollover-next')) $('rollover-next').value = nextId;
    }

    setStatus(`step 2/7: initializing circle #${m.shard_index + 1} (${nextId}) atomically read-only...`);
    let childMeta = await viewCircle(nextId, 'get_meta', []).catch(() => null);
    if (!childMeta || !childMeta.initialized) {
      const initCall = await callCircle(nextId, 'init', [
        m.title,
        m.description,
        (m.categories || ['General']).join('\n'),
        parentCircle,
        m.shard_index + 1,
        Number(m.privacy_mode || 0),
        m.gated ? 1 : 0,
        m.salt || ''
      ], '0', '10000', pin);
      await requireCallReceipt(initCall, 'init');
      childMeta = await waitInitReady(nextId);
      if (Number(childMeta.user_count || 0) !== 1 || Number(childMeta.thread_count || 0) !== 0) {
        throw new Error('aborting rollover: unexpected activity detected on fresh child circle');
      }
    }
    if (!childMeta.initialized || childMeta.owner !== walletAddr || childMeta.prev_circle !== parentCircle) {
      throw new Error(`aborting rollover: child owner/prev mismatch (owner=${childMeta.owner}, prev=${childMeta.prev_circle})`);
    }

    if (!childMeta.read_only) {
      setStatus('step 3/7: locking child read-only during migration...');
      const lockCall = await callCircle(nextId, 'set_policy', [
        Number(m.reg_cooldown || 0), Number(m.post_cooldown || 0),
        Number(m.min_rep_topic || 0), Number(m.min_rep_media || 0), Number(m.min_rep_vote || 0),
        4, Number(m.max_media_kb || 60)
      ], '0', '10000', pin);
      await requireCallReceipt(lockCall, 'set_policy(lock)');
      childMeta = await viewCircle(nextId, 'get_meta', []);
      if (!childMeta.read_only) throw new Error('child failed to enter read_only migration lock');
    }

    if (m.privacy_mode === 0 || m.privacy_mode === 2) {
      setStatus('step 4/7: uploading onchain circle UI...');
      await uploadCircleUi(nextId, pin, sealedOpts);
    }

    const checkUserParity = async (parentMeta, u, allowed, acc, handle) => {
      const cu = await viewCircle(nextId, 'get_user', [u.addr]);
      const cAllowed = parentMeta.gated ? Boolean(await viewCircle(nextId, 'get_member', [u.addr])) : false;
      const cAccByAddr = await viewCircle(nextId, 'get_account', [u.addr]);
      const cAccByHandle = handle ? await viewCircle(nextId, 'get_account', [handle]) : null;
      return Boolean(
        cu?.exists &&
        cu.role === (u.addr === walletAddr ? 2 : Number(u.role || 0)) &&
        cu.banned === (u.addr === walletAddr ? false : Boolean(u.banned)) &&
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

    const migratePass = async (parentMeta, onlyChanged, verifyAfter) => {
      const totalUsers = Number(parentMeta.indexed_users || parentMeta.user_count || 0);
      const pages = Math.max(1, Math.ceil(totalUsers / 50));
      const expected = [];
      for (let page = 1; page <= pages; page++) {
        const pd = await viewCircle(parentCircle, 'get_users', [page, 50]);
        for (const u of (pd.users || [])) {
          if (!CIRCLE_RE.test(u.addr || '')) continue;
          const allowed = parentMeta.gated ? Boolean(await viewCircle(parentCircle, 'get_member', [u.addr])) : false;
          const acc = await viewCircle(parentCircle, 'get_account', [u.addr]);
          const rf = (Number(u.role || 0) & 3) | (u.banned ? 4 : 0) | (allowed ? 8 : 0);
          const handle = acc?.exists ? (acc.handle || '') : (u.handle || '');
          const packed = acc?.exists && acc.vault ? `${acc.main_addr || ''}\n${acc.proof_tx || ''}\n${acc.vault}` : '';
          expected.push({ u, allowed, acc, handle });
          if (onlyChanged && await checkUserParity(parentMeta, u, allowed, acc, handle)) continue;
          const imp = await callCircle(nextId, 'import_user', [
            u.addr, rf, Number(u.rep || 0), Number(u.posts || 0),
            u.name || '', u.bio || '', handle, packed
          ], '0', '10000', pin);
          await requireCallReceipt(imp, `import_user(${u.addr})`);
        }
      }
      if (verifyAfter) {
        for (const item of expected) {
          if (!(await checkUserParity(parentMeta, item.u, item.allowed, item.acc, item.handle))) {
            throw new Error(`post-reconcile parity mismatch for ${item.u.addr}`);
          }
        }
      }
    };

    if (!m.archived || m.next_circle !== nextId) {
      setStatus('step 5/7: migrating users, roles, bans, and vaults...');
      await migratePass(m, false, false);

      setStatus(`step 6/7: sealing parent circle to ${nextId} and reconciling final state...`);
      const seal = await callCircle(parentCircle, 'seal_next', [nextId], '0', '10000', pin);
      await requireCallReceipt(seal, 'seal_next');
    }
    const parentFrozen = await viewCircle(parentCircle, 'get_meta', []);
    if (!parentFrozen.archived || parentFrozen.next_circle !== nextId) {
      throw new Error('parent seal verification failed');
    }
    await migratePass(parentFrozen, true, true);

    setStatus('step 7/7: restoring anti-spam policy and lifting read-only lock...');
    const pFlags = (parentFrozen.media_enabled === false ? 1 : 0) | (parentFrozen.reg_paused ? 2 : 0) | (parentFrozen.read_only ? 4 : 0);
    const polCall = await callCircle(nextId, 'set_policy', [
      Number(parentFrozen.reg_cooldown || 0), Number(parentFrozen.post_cooldown || 0),
      Number(parentFrozen.min_rep_topic || 0), Number(parentFrozen.min_rep_media || 0), Number(parentFrozen.min_rep_vote || 0),
      pFlags, Number(parentFrozen.max_media_kb || 60)
    ], '0', '10000', pin);
    await requireCallReceipt(polCall, 'set_policy(restore)');
    const polCheck = await viewCircle(nextId, 'get_meta', []);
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
      throw new Error('final child policy/user verification failed');
    }
    if ($('rollover-next')) $('rollover-next').value = '';
    await openForum(state.rootCircle);
    setStatus(`rolled over cleanly to ${nextId}`);
  } catch (err) {
    setStatus(err.message || String(err), true);
  }
}

async function refreshFlags() {
  const data = await viewCircle(state.activeCircle, 'get_flags', [0, 30]);
  const box = $('admin-flags');
  box.replaceChildren();
  if (!data.flags.length) { box.textContent = 'no flags'; return; }
  for (const f of data.flags) {
    const row = document.createElement('div');
    row.className = 'f-card f-between';
    const txt = document.createElement('div');
    txt.className = 'f-meta';
    txt.textContent = `#${f.fid} [${['open', 'resolved', 'dismissed'][f.status] || f.status}] target ${f.tt}:${f.tid}:${f.seq} | ${f.reason}`;
    row.append(txt);
    if (f.status === 0) {
      const b = document.createElement('button');
      b.className = 'f-btn';
      b.textContent = 'resolve';
      b.onclick = async () => {
        await callCircle(state.activeCircle, 'mod_action', ['resolve', f.fid, 0, 'resolved']);
        setStatus(`resolved flag #${f.fid}`);
      };
      row.append(b);
    }
    box.append(row);
  }
}

$('l-mode').onchange = syncLaunchModeUi;
$('tab-launch').onclick = () => showTab('launch');
$('tab-open').onclick = () => showTab('open');
$('tab-admin').onclick = () => { showTab('admin'); refreshFlags().catch(() => {}); };
$('btn-launch').onclick = launchForum;
$('btn-load').onclick = () => openForum($('open-id').value.trim());
$('btn-unlock-e2e').onclick = async () => {
  if (!state.meta?.salt) return;
  const pass = $('open-pass').value;
  state.e2eKey = pass ? await deriveE2eKey(pass, state.meta.salt) : null;
  const warn = await validateE2eKey(state.activeCircle);
  if (state.thread) await openThread(state.thread.tid, state.replyOffset);
  else await loadFeed();
  setStatus(state.e2eKey ? (warn ? `warning: ${warn}` : 'passphrase unlocked in memory') : 'passphrase cleared', Boolean(warn));
};
$('shard-select').onchange = async () => {
  state.activeCircle = $('shard-select').value;
  state.meta = state.shards.find((s) => s.circle === state.activeCircle).meta;
  if (state.meta.privacy_mode === 1 && state.e2eKey) await validateE2eKey(state.activeCircle);
  else state.e2eWarn = '';
  renderHeader();
  await loadFeed();
};
$('btn-new-thread').onclick = () => { $('compose-box').hidden = !$('compose-box').hidden; };
$('btn-cancel-thread').onclick = () => { $('compose-box').hidden = true; };
$('btn-submit-thread').onclick = async () => {
  try {
    const walletAddr = await requireWalletSession();
    if (state.meta.privacy_mode === 1 && (!state.e2eKey || state.e2eWarn)) {
      return setStatus(state.e2eWarn || 'unlock passphrase before posting', true);
    }
    const rawT = $('nt-title').value.trim();
    const rawB = $('nt-body').value.trim();
    const title = state.meta.privacy_mode === 1 ? await e2eEncrypt(rawT, state.activeCircle, walletAddr, 'title') : rawT;
    const body = state.meta.privacy_mode === 1 ? await e2eEncrypt(rawB, state.activeCircle, walletAddr, 'body') : rawB;
    await callCircle(state.activeCircle, 'create_thread', [
      Number($('nt-cat').value), title, body, $('nt-media').value.trim()
    ]);
    $('compose-box').hidden = true;
    $('nt-title').value = '';
    $('nt-body').value = '';
    $('nt-media').value = '';
    setStatus('topic submitted (refresh after epoch)');
  } catch (err) { setStatus(err.message, true); }
};
$('btn-profile').onclick = () => { $('profile-box').hidden = !$('profile-box').hidden; };
$('btn-cancel-profile').onclick = () => { $('profile-box').hidden = true; };
$('btn-save-profile').onclick = async () => {
  try {
    await callCircle(state.activeCircle, 'set_profile', [$('pr-name').value.trim(), $('pr-bio').value.trim()]);
    $('profile-box').hidden = true;
    setStatus('profile submitted');
  } catch (err) { setStatus(err.message, true); }
};
$('btn-mem-add').onclick = async () => {
  try {
    const a = $('mem-addr').value.trim();
    if (!CIRCLE_RE.test(a)) return setStatus('invalid member address', true);
    await callCircle(state.activeCircle, 'set_member', [a, 1]);
    setStatus(`allowed member ${a}`);
  } catch (err) { setStatus(err.message, true); }
};
$('btn-mem-del').onclick = async () => {
  try {
    const a = $('mem-addr').value.trim();
    if (!CIRCLE_RE.test(a)) return setStatus('invalid member address', true);
    await callCircle(state.activeCircle, 'set_member', [a, 0]);
    setStatus(`revoked member ${a}`);
  } catch (err) { setStatus(err.message, true); }
};
$('btn-spawn-next').onclick = spawnSuccessor;
$('btn-refresh-flags').onclick = () => refreshFlags().catch((e) => setStatus(e.message, true));

(async () => {
  syncLaunchModeUi();
  try {
    const s = await apiJson('/api/wallet/session');
    state.wallet = s.address || '';
    $('wallet-badge').textContent = state.wallet ? shortAddr(state.wallet) : 'locked';
  } catch (_) {
    $('wallet-badge').textContent = 'unlock wallet in main tab';
  }
  const q = new URLSearchParams(location.search).get('circle');
  if (q && CIRCLE_RE.test(q)) {
    $('open-id').value = q;
    showTab('open');
    openForum(q);
  }
})();
