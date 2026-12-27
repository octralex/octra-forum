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
  wasmB64: '',
  e2eKey: null
};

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

async function e2eEncrypt(text) {
  if (!state.e2eKey || !text) return text;
  const nonce = crypto.getRandomValues(new Uint8Array(12));
  const ct = new Uint8Array(await crypto.subtle.encrypt({ name: 'AES-GCM', iv: nonce }, state.e2eKey, new TextEncoder().encode(text)));
  const out = new Uint8Array(12 + ct.length);
  out.set(nonce, 0);
  out.set(ct, 12);
  return 'E2E1:' + bytesToB64(out);
}

async function e2eDecrypt(val) {
  if (typeof val !== 'string' || !val.startsWith('E2E1:')) return val;
  if (!state.e2eKey) return '[encrypted - enter passphrase]';
  try {
    const raw = b64ToBytes(val.slice(5));
    const plain = await crypto.subtle.decrypt({ name: 'AES-GCM', iv: raw.subarray(0, 12) }, state.e2eKey, raw.subarray(12));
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

async function viewCircle(circleId, method, params = []) {
  const r = await apiJson('/api/program/view', { circle_id: circleId, method, params });
  const val = r.result;
  return typeof val === 'string' ? JSON.parse(val) : val;
}

async function callCircle(circleId, method, params, amountRaw = '0', ou = '10000', pin = null) {
  const usePin = pin ?? await askPin(`confirm ${method}`, `circle: ${circleId}\namount: ${fmtOct(amountRaw)} | fee: ${ou} ou`);
  if (!usePin) throw new Error('cancelled');
  return apiJson('/api/program/call', { circle_id: circleId, method, params, amount: String(amountRaw), ou: String(ou), pin: usePin });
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

async function uploadCircleUi(circleId, pin, sealedOpts = null) {
  const bytes = await loadCircleHtmlBytes();
  if (!bytes) return;
  if (sealedOpts) {
    const enc = await encryptSealedBytes(circleId, sealedOpts.keyId, sealedOpts.passphrase, bytes, sealedOpts.padding);
    await apiJson('/api/circle/asset_encrypted', {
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
    await apiJson('/api/circle/asset_plain', {
      circle_id: circleId,
      path: '/index.html',
      content_type: 'text/html',
      body_b64: b64,
      encoding: 'identity',
      ou: assetOu(b64.length),
      pin
    });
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
    setStatus('loading forum.wasm...');
    const codeB64 = await loadWasmB64();
    const deployOu = String(Math.max(200000, codeB64.length * 16 + 4096));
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
    await callCircle(circleId, 'init', [title, desc, cats, '', 1, pmode, gated, salt], '0', '10000', pin);
    await waitInitReady(circleId);

    if (withUi) {
      setStatus(isSealed ? 'step 3/3: encrypting & uploading sealed UI (OCRS1)...' : 'step 3/3: uploading on-chain circle ui...');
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
      ? `Open oct://${circleId}/index.html in webcli Circles with your passphrase.`
      : (isEncrypted ? `Share circle ID + passphrase with members (add members under Manage tab if gated).` : `Open at oct://${circleId}/index.html or https://octra.forum/?c=${circleId}`);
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
    setStatus(`loading shard chain from ${rootId}...`);
    const shards = [];
    const seen = new Set();
    let cur = rootId;
    while (cur && !seen.has(cur) && shards.length < 64) {
      seen.add(cur);
      const meta = await viewCircle(cur, 'get_meta', []);
      shards.push({ circle: cur, meta });
      cur = meta.next_circle || '';
    }
    state.rootCircle = rootId;
    state.shards = shards;
    const tip = shards[shards.length - 1];
    state.activeCircle = tip.circle;
    state.meta = tip.meta;
    state.cat = -1;
    state.page = 1;
    state.thread = null;
    state.e2eKey = null;
    $('e2e-bar').hidden = tip.meta.privacy_mode !== 1;
    if (tip.meta.privacy_mode === 1 && $('open-pass').value && tip.meta.salt) {
      state.e2eKey = await deriveE2eKey($('open-pass').value, tip.meta.salt);
    }
    $('forum-shell').hidden = false;
    $('tab-admin').hidden = false;
    renderHeader();
    await loadFeed();
    setStatus(`connected to shard #${tip.meta.shard_index} (${tip.circle})`);
  } catch (err) {
    setStatus(err.message || String(err), true);
  }
}

function renderHeader() {
  const m = state.meta;
  const tag = m.privacy_mode === 2 ? ' [sealed]' : (m.privacy_mode === 1 ? ' [encrypted]' : '');
  $('f-name').textContent = `${m.title || 'Forum'}${tag}${m.gated ? ' [gated]' : ''}${m.archived ? ' [archived]' : ''}`;
  $('f-desc').textContent = `${m.description || ''} | ${m.thread_count} threads | ${m.post_count} replies | ${m.kv_entries} kv entries`;
  const sel = $('shard-select');
  sel.replaceChildren();
  for (const s of state.shards) {
    const o = document.createElement('option');
    o.value = s.circle;
    o.textContent = `shard #${s.meta.shard_index}${s.meta.archived ? ' (archive)' : ' (active)'}`;
    o.selected = s.circle === state.activeCircle;
    sel.append(o);
  }
  const ntCat = $('nt-cat');
  ntCat.replaceChildren();
  const bar = $('cat-bar');
  bar.replaceChildren();
  const allBtn = document.createElement('button');
  allBtn.className = `f-btn${state.cat === -1 ? ' active' : ''}`;
  allBtn.textContent = 'all';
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
  $('admin-stats').textContent = `shard #${m.shard_index} | circle ${state.activeCircle} | owner ${m.owner} | mode ${m.privacy_mode || 0} | gated ${Boolean(m.gated)} | kv ${m.kv_entries} (${m.kv_bytes} B)`;
}

async function loadFeed() {
  $('thread-detail').hidden = true;
  $('thread-list').hidden = false;
  const data = await viewCircle(state.activeCircle, 'get_threads', [state.cat, state.page, 20]);
  const list = $('thread-list');
  list.replaceChildren();
  if (!data.threads.length) {
    list.textContent = 'no threads yet';
    return;
  }
  const cats = state.meta.categories || [];
  for (const t of data.threads) {
    const decTitle = await e2eDecrypt(t.title);
    const row = document.createElement('div');
    row.className = 'f-thread';
    row.onclick = () => openThread(t.tid);
    const title = document.createElement('div');
    title.className = 'f-title';
    title.textContent = `${t.pinned ? '[pin] ' : ''}${t.locked ? '[locked] ' : ''}${t.hidden ? '[hidden] ' : ''}${decTitle}`;
    const meta = document.createElement('div');
    meta.className = 'f-meta';
    meta.textContent = `#${t.tid} | ${cats[t.cat] || 'General'} | ${t.author_name || shortAddr(t.author)} | score ${t.score} | tips ${fmtOct(t.tips)} | ${t.replies} replies`;
    row.append(title, meta);
    list.append(row);
  }
}

async function loadMediaImg(mediaPath) {
  if (!mediaPath) return null;
  let cid = state.activeCircle;
  let path = mediaPath;
  if (mediaPath.startsWith('oct://')) {
    cid = mediaPath.slice(6, 53);
    path = mediaPath.slice(53);
  }
  try {
    const a = await apiJson(`/api/circle/asset?circle_id=${encodeURIComponent(cid)}&path=${encodeURIComponent(path)}`);
    if (!a || !a.body_b64) return null;
    const raw = b64ToBytes(a.body_b64);
    const blob = new Blob([raw], { type: a.content_type || 'image/svg+xml' });
    const img = document.createElement('img');
    img.className = 'f-media';
    img.src = URL.createObjectURL(blob);
    img.alt = path;
    return img;
  } catch (_) {
    return null;
  }
}

async function openThread(tid) {
  setStatus(`loading thread #${tid}...`);
  const th = await viewCircle(state.activeCircle, 'get_thread', [tid]);
  const rp = await viewCircle(state.activeCircle, 'get_replies', [tid, 0, 50]);
  state.thread = th;
  $('thread-list').hidden = true;
  const box = $('thread-detail');
  box.hidden = false;
  box.replaceChildren();

  const back = document.createElement('button');
  back.className = 'f-btn';
  back.textContent = 'back to threads';
  back.onclick = () => loadFeed();

  const head = document.createElement('div');
  head.className = 'f-title';
  head.textContent = `#${th.tid} ${await e2eDecrypt(th.title)}`;

  const info = document.createElement('div');
  info.className = 'f-meta';
  info.textContent = `${th.author_name || shortAddr(th.author)} (${th.author}) | epoch ${th.created} | score ${th.score} | tips ${fmtOct(th.tips)}`;

  const body = document.createElement('div');
  body.className = 'f-body';
  body.textContent = th.hidden ? '[hidden by moderator]' : await e2eDecrypt(th.body);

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
    rm.textContent = `#${r.seq}${r.parent ? ` -> #${r.parent}` : ''} | ${r.author_name || shortAddr(r.author)} | score ${r.score} | tips ${fmtOct(r.tips)}`;
    const rb = document.createElement('div');
    rb.className = 'f-body';
    rb.textContent = r.hidden ? '[hidden]' : await e2eDecrypt(r.body);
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
      if (state.meta.privacy_mode === 1 && !state.e2eKey) return setStatus('unlock passphrase before posting', true);
      const payload = await e2eEncrypt(ta.value.trim());
      await callCircle(state.activeCircle, 'create_reply', [th.tid, 0, payload, '']);
      ta.value = '';
      setStatus('reply submitted (refresh after epoch)');
    };
    form.append(ta, sb);
    box.append(form);
  }
  setStatus(`loaded thread #${tid}`);
}

async function spawnSuccessor() {
  try {
    const codeB64 = await loadWasmB64();
    const pin = await askPin('spawn successor shard', `archives shard #${state.meta.shard_index} and spawns shard #${state.meta.shard_index + 1} on-chain`);
    if (!pin) return;
    setStatus('spawning successor circle on-chain...');
    await callCircle(state.activeCircle, 'spawn_next', [codeB64], '0', '10000', pin);
    let nextId = '';
    for (let i = 0; i < 20; i++) {
      await new Promise((r) => setTimeout(r, 2500));
      const m = await viewCircle(state.activeCircle, 'get_meta', []);
      if (m.next_circle) { nextId = m.next_circle; break; }
    }
    if (!nextId) throw new Error('timed out waiting for spawned next_circle');
    setStatus(`initializing shard #${state.meta.shard_index + 1} (${nextId})...`);
    await callCircle(nextId, 'init', [
      state.meta.title,
      state.meta.description,
      (state.meta.categories || ['General']).join('\n'),
      state.activeCircle,
      state.meta.shard_index + 1,
      Number(state.meta.privacy_mode || 0),
      state.meta.gated ? 1 : 0,
      state.meta.salt || ''
    ], '0', '10000', pin);
    await waitInitReady(nextId);
    if (state.meta.privacy_mode !== 2) await uploadCircleUi(nextId, pin);
    await openForum(state.rootCircle);
    setStatus(`rolled over to ${nextId}`);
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
  if (state.thread) await openThread(state.thread.tid);
  else await loadFeed();
  setStatus(state.e2eKey ? 'passphrase unlocked in memory' : 'passphrase cleared');
};
$('shard-select').onchange = async () => {
  state.activeCircle = $('shard-select').value;
  state.meta = state.shards.find((s) => s.circle === state.activeCircle).meta;
  renderHeader();
  await loadFeed();
};
$('btn-new-thread').onclick = () => { $('compose-box').hidden = !$('compose-box').hidden; };
$('btn-cancel-thread').onclick = () => { $('compose-box').hidden = true; };
$('btn-submit-thread').onclick = async () => {
  try {
    if (state.meta.privacy_mode === 1 && !state.e2eKey) return setStatus('unlock passphrase before posting', true);
    const title = await e2eEncrypt($('nt-title').value.trim());
    const body = await e2eEncrypt($('nt-body').value.trim());
    await callCircle(state.activeCircle, 'create_thread', [
      Number($('nt-cat').value), title, body, $('nt-media').value.trim()
    ]);
    $('compose-box').hidden = true;
    $('nt-title').value = '';
    $('nt-body').value = '';
    $('nt-media').value = '';
    setStatus('thread submitted (refresh after epoch)');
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
$('btn-link-poster').onclick = async () => {
  try {
    const a = $('del-addr').value.trim();
    if (!CIRCLE_RE.test(a)) return setStatus('invalid poster address', true);
    await callCircle(state.activeCircle, 'link_poster', [a]);
    setStatus(`linked delegated poster ${a}`);
  } catch (err) { setStatus(err.message, true); }
};
$('btn-unlink-poster').onclick = async () => {
  try {
    await callCircle(state.activeCircle, 'unlink_poster', []);
    setStatus('unlinked delegated poster');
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
