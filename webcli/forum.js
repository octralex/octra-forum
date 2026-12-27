const $ = (id) => document.getElementById(id);
const CIRCLE_RE = /^oct[1-9A-HJ-NP-Za-km-z]{44}$/;

const state = {
  wallet: '',
  rootCircle: '',
  shards: [],
  activeCircle: '',
  meta: null,
  cat: -1,
  page: 1,
  thread: null,
  wasmB64: ''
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

function bytesToB64(bytes) {
  let bin = '';
  for (let i = 0; i < bytes.length; i += 0x8000) {
    bin += String.fromCharCode(...bytes.subarray(i, i + 0x8000));
  }
  return btoa(bin);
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

async function waitCircleReady(circleId, tries = 24) {
  for (let i = 0; i < tries; i++) {
    await new Promise((r) => setTimeout(r, 2500));
    try {
      const info = await apiJson(`/api/circle/info?circle_id=${encodeURIComponent(circleId)}`);
      if (info && info.circle_id === circleId) return info;
    } catch (_) {}
  }
  throw new Error('timed out waiting for circle confirmation');
}

async function waitInitReady(circleId, tries = 20) {
  for (let i = 0; i < tries; i++) {
    await new Promise((r) => setTimeout(r, 2500));
    try {
      const m = await viewCircle(circleId, 'get_meta', []);
      if (m && m.initialized) return m;
    } catch (_) {}
  }
  throw new Error('timed out waiting for init confirmation');
}

async function uploadCircleUi(circleId, pin) {
  const files = [
    ['/index.html', 'text/html; charset=utf-8', './circle/index.html', '../circle/index.html'],
    ['/style.css', 'text/css; charset=utf-8', './circle/style.css', '../circle/style.css'],
    ['/app.js', 'application/javascript; charset=utf-8', './circle/app.js', '../circle/app.js']
  ];
  for (const [remote, ct, u1, u2] of files) {
    let bytes = null;
    for (const u of [u1, u2]) {
      try {
        const r = await fetch(u);
        if (r.ok) { bytes = new Uint8Array(await r.arrayBuffer()); break; }
      } catch (_) {}
    }
    if (!bytes) continue;
    const b64 = bytesToB64(bytes);
    await apiJson('/api/circle/asset_plain', {
      circle_id: circleId,
      path: remote,
      content_type: ct,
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

async function launchForum() {
  const title = $('l-title').value.trim();
  const desc = $('l-desc').value.trim();
  const cats = $('l-cats').value.trim();
  const withUi = $('l-ui').checked;
  if (!title) return setStatus('forum title is required', true);

  try {
    setStatus('loading forum.wasm...');
    const codeB64 = await loadWasmB64();
    const deployOu = String(Math.max(200000, codeB64.length * 16 + 4096));
    const estOct = fmtOct(BigInt(deployOu) + 40000n);
    const pin = await askPin('launch forum', `deploy public wasm_v1 circle "${title}"\nestimated cost: ~${estOct}`);
    if (!pin) return setStatus('launch cancelled');

    setStatus('step 1/3: deploying wasm_v1 circle...');
    const dep = await apiJson('/api/circle/deploy', {
      runtime: 'wasm_v1',
      privacy_class: 'public',
      browser_mode: 'gateway_allowed',
      resource_mode: 'public_resources',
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
    setStatus(`step 1/3 confirmed submission: ${circleId} (waiting for epoch)...`);
    await waitCircleReady(circleId);

    setStatus('step 2/3: initializing forum metadata...');
    await callCircle(circleId, 'init', [title, desc, cats, '', 1], '0', '10000', pin);
    await waitInitReady(circleId);

    if (withUi) {
      setStatus('step 3/3: uploading on-chain circle ui...');
      await uploadCircleUi(circleId, pin);
    }

    setStatus(`forum live: ${circleId}`);
    const box = $('launch-result');
    box.hidden = false;
    box.replaceChildren();
    const h = document.createElement('div');
    h.className = 'f-title';
    h.textContent = `forum live: ${circleId}`;
    const row = document.createElement('div');
    row.className = 'f-row';
    row.style.marginTop = '8px';
    const bOpen = document.createElement('button');
    bOpen.className = 'f-btn primary';
    bOpen.textContent = 'open forum now';
    bOpen.onclick = () => { $('open-id').value = circleId; showTab('open'); openForum(circleId); };
    const aCircle = document.createElement('a');
    aCircle.className = 'f-btn';
    aCircle.href = `circles.html?uri=${encodeURIComponent(`oct://${circleId}/index.html`)}`;
    aCircle.textContent = 'open in circle browser';
    row.append(bOpen, aCircle);
    box.append(h, row);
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
  $('f-name').textContent = `${m.title || 'Forum'}${m.archived ? ' [archived]' : ''}`;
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
  $('admin-stats').textContent = `shard #${m.shard_index} | circle ${state.activeCircle} | owner ${m.owner} | kv ${m.kv_entries} entries (${m.kv_bytes} bytes)`;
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
    const row = document.createElement('div');
    row.className = 'f-thread';
    row.onclick = () => openThread(t.tid);
    const title = document.createElement('div');
    title.className = 'f-title';
    title.textContent = `${t.pinned ? '[pin] ' : ''}${t.locked ? '[locked] ' : ''}${t.hidden ? '[hidden] ' : ''}${t.title}`;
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
    const raw = Uint8Array.from(atob(a.body_b64), (c) => c.charCodeAt(0));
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
  head.textContent = `#${th.tid} ${th.title}`;

  const info = document.createElement('div');
  info.className = 'f-meta';
  info.textContent = `${th.author_name || shortAddr(th.author)} (${th.author}) | epoch ${th.created} | score ${th.score} | tips ${fmtOct(th.tips)}`;

  const body = document.createElement('div');
  body.className = 'f-body';
  body.textContent = th.hidden ? '[hidden by moderator]' : th.body;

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
    bUp.onclick = async () => {
      await callCircle(state.activeCircle, 'vote', [0, th.tid, 0, 1]);
      setStatus('vote submitted');
    };
    const bTip = document.createElement('button');
    bTip.className = 'f-btn';
    bTip.textContent = 'tip 0.05 OCT';
    bTip.onclick = async () => {
      await callCircle(state.activeCircle, 'tip', [0, th.tid, 0], '50000');
      setStatus('tip submitted');
    };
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
    rb.textContent = r.hidden ? '[hidden]' : r.body;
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
      await callCircle(state.activeCircle, 'create_reply', [th.tid, 0, ta.value.trim(), '']);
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
      state.meta.shard_index + 1
    ], '0', '10000', pin);
    await waitInitReady(nextId);
    await uploadCircleUi(nextId, pin);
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

$('tab-launch').onclick = () => showTab('launch');
$('tab-open').onclick = () => showTab('open');
$('tab-admin').onclick = () => { showTab('admin'); refreshFlags().catch(() => {}); };
$('btn-launch').onclick = launchForum;
$('btn-load').onclick = () => openForum($('open-id').value.trim());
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
    await callCircle(state.activeCircle, 'create_thread', [
      Number($('nt-cat').value),
      $('nt-title').value.trim(),
      $('nt-body').value.trim(),
      $('nt-media').value.trim()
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
$('btn-spawn-next').onclick = spawnSuccessor;
$('btn-refresh-flags').onclick = () => refreshFlags().catch((e) => setStatus(e.message, true));

(async () => {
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
