(() => {
  'use strict';
  const CIRCLE_RE = /^oct[1-9A-HJ-NP-Za-km-z]{44}$/;
  const ROLE = ['Member', 'Moderator', 'Admin'];
  const FLAG_ST = ['Open', 'Resolved', 'Dismissed'];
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
    viewCache: new Map()
  };

  const esc = (s) => String(s ?? '')
    .replace(/&/g, '&amp;').replace(/</g, '&lt;').replace(/>/g, '&gt;')
    .replace(/"/g, '&quot;').replace(/'/g, '&#39;');

  const shortAddr = (a) => a && a.length > 16 ? `${a.slice(0, 9)}...${a.slice(-5)}` : (a || '');

  function fmtUnit(raw) {
    const dec = Number(st.cfg?.unit_decimals ?? 6);
    const unit = st.cfg?.unit || 'OCT';
    const v = BigInt(raw || 0);
    if (v === 0n) return `0 ${unit}`;
    const s = v.toString().padStart(dec + 1, '0');
    const whole = s.slice(0, -dec);
    const frac = s.slice(-dec).replace(/0+$/, '');
    return `${frac ? `${whole}.${frac}` : whole} ${unit}`;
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
        if (data.error) throw new Error(data.error.message || JSON.stringify(data.error));
        st.rpcIdx = idx;
        return data.result;
      } catch (err) {
        lastErr = err;
      }
    }
    throw lastErr || new Error('rpc unavailable');
  }

  async function view(circle, method, params = []) {
    const key = `${circle}:${method}:${JSON.stringify(params)}`;
    const now = Date.now();
    const hit = st.viewCache.get(key);
    const ttl = Number(st.cfg?.cache_ttl_ms || 15000);
    if (hit && now - hit.ts < ttl) return hit.val;
    const r = await rpcCall('circle_view', [circle, method, params]);
    const raw = r && typeof r === 'object' && 'result' in r ? r.result : r;
    const val = typeof raw === 'string' ? JSON.parse(raw) : raw;
    st.viewCache.set(key, { ts: now, val });
    return val;
  }

  async function fetchAssetUrl(circle, mediaPath) {
    if (!mediaPath) return '';
    let cid = circle;
    let p = mediaPath;
    if (mediaPath.startsWith('oct://')) {
      cid = mediaPath.slice(6, 53);
      p = mediaPath.slice(53);
    }
    if (!CIRCLE_RE.test(cid) || !p.startsWith('/media/')) return '';
    const key = `${cid}${p}`;
    if (st.assetCache.has(key)) return st.assetCache.get(key);
    try {
      const a = await rpcCall('circle_asset', [cid, p]);
      const b64 = a?.body_b64 || a?.data_b64 || a?.content_b64;
      if (!b64) return '';
      const bytes = Uint8Array.from(atob(b64), (c) => c.charCodeAt(0));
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
      if (!url) {
        el.textContent = `[media unavailable: ${path}]`;
        return;
      }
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

  function flashBanner(id, text) {
    const el = $(id);
    if (!text) { el.classList.add('hidden'); el.textContent = ''; return; }
    el.textContent = text;
    el.classList.remove('hidden');
  }

  function parseRoute() {
    let p = location.pathname || '/';
    const sp = new URLSearchParams(location.search);
    const page = Math.max(1, Number(sp.get('page') || 1) || 1);
    let shardIdx = st.shards.length ? st.shards[st.shards.length - 1].index : 1;
    const sm = p.match(/^\/s\/(\d+)(\/.*)?$/);
    if (sm) {
      shardIdx = Number(sm[1]);
      p = sm[2] || '/';
    }
    const tip = st.shards[st.shards.length - 1];
    const active = st.shards.find((s) => s.index === shardIdx) || tip;
    st.active = active;
    st.shardIdx = active.index;
    const prefix = active.index === tip.index ? '' : `/s/${active.index}`;
    return { p, sp, page, active, tip, prefix };
  }

  function renderChrome(route) {
    const m = route.active.meta;
    const title = m.title || st.cfg.title || 'Forum';
    document.title = title;
    $('site-title').textContent = title;
    $('site-title').href = routeHref('/');
    $('site-subtitle').textContent = m.description || st.cfg.subtitle || '';

    const nav = $('forum-nav');
    const links = [
      ['Index', routeHref(`${route.prefix}/`), route.p === '/'],
      ['Shards', routeHref('/shards'), route.p === '/shards'],
      ['Moderation', routeHref(`${route.prefix}/mod`), route.p === '/mod']
    ];
    let navHtml = '<div class="nav-links">';
    for (const [label, href, act] of links) {
      navHtml += `<a href="${esc(href)}" class="${act ? 'active' : ''}">${esc(label)}</a>`;
    }
    (m.categories || []).forEach((c, idx) => {
      const act = route.p === `/c/${idx}`;
      navHtml += `<a href="${esc(routeHref(`${route.prefix}/c/${idx}`))}" class="${act ? 'active' : ''}">${esc(c)}</a>`;
    });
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
        const dest = idx === route.tip.index ? routeHref('/') : routeHref(`/s/${idx}/`);
        navTo(dest);
      };
    }

    const totalThreads = st.shards.reduce((a, s) => a + (s.meta.thread_count || 0), 0);
    const totalPosts = st.shards.reduce((a, s) => a + (s.meta.post_count || 0), 0);
    $('stats-strip').innerHTML =
      `<span>Shard #${route.active.index}/${st.shards.length} | ${totalThreads} threads | ${totalPosts} replies | ${m.user_count || 0} users | epoch ${m.epoch || 0}</span>` +
      `<span class="mono">${esc(st.cfg.network || 'octra')} | ${esc(shortAddr(route.active.circle))}</span>`;

    const disc = st.cfg.disclaimer || 'Open-source read-only mirror provided as is with no warranty or operator liability.';
    const src = st.cfg.source_url ? ` <a href="${esc(st.cfg.source_url)}" target="_blank" rel="noopener noreferrer">Source</a>` : '';
    $('mirror-notice').innerHTML = `<span>${esc(disc)}</span><span>${src} | <a href="/llms.txt">llms.txt</a> | <a href="/agent.json">agent.json</a></span>`;

    if (m.archived && m.next_circle) {
      flashBanner('shard-banner', `Viewing archived shard #${route.active.index}. New posts go to active shard #${route.tip.index} (${route.tip.circle}).`);
    } else {
      flashBanner('shard-banner', '');
    }

    $('forum-footer').innerHTML =
      `Stateless static mirror reading <span class="mono">${esc(route.active.circle)}</span> directly via JSON-RPC` +
      (st.cfg.source_url ? ` | <a href="${esc(st.cfg.source_url)}" target="_blank" rel="noopener noreferrer">MIT Open Source</a>` : '');
  }

  function renderThreadRows(threads, cats, prefix) {
    if (!threads.length) return '<tr><td colspan="5" class="muted">No threads found.</td></tr>';
    return threads.map((t) => {
      const badges = [
        t.pinned ? '<span class="badge ok">PIN</span>' : '',
        t.locked ? '<span class="badge arch">LOCKED</span>' : '',
        t.hidden ? '<span class="badge err">HIDDEN</span>' : '',
        t.media ? '<span class="badge img">IMG</span>' : '',
        t.tips > 0 ? `<span class="badge tip">${esc(fmtUnit(t.tips))}</span>` : ''
      ].join('');
      const author = t.author_name ? esc(t.author_name) : `<span class="mono">${esc(shortAddr(t.author))}</span>`;
      return `<tr>
        <td class="num muted">#${t.tid}</td>
        <td>
          <div class="topic-title"><a href="${esc(routeHref(`${prefix}/t/${t.tid}`))}">${esc(t.hidden ? '[hidden]' : t.title)}</a>${badges}</div>
          <div class="topic-sub">${esc(cats[t.cat] || 'General')} | by <a href="${esc(routeHref(`/u/${t.author}`))}">${author}</a></div>
        </td>
        <td class="num">${t.replies}</td>
        <td class="num">${t.score}</td>
        <td class="num muted">${t.created}</td>
      </tr>`;
    }).join('');
  }

  async function renderFeed(route, cat = -1) {
    const app = $('app');
    const data = await view(route.active.circle, 'get_threads', [cat, route.page, 20]);
    const cats = route.active.meta.categories || [];
    const heading = cat < 0 ? 'Latest Topics' : (cats[cat] || `Category #${cat}`);
    const totalPages = Math.max(1, Math.ceil((data.total || 0) / 20));
    const base = cat < 0 ? `${route.prefix}/` : `${route.prefix}/c/${cat}`;
    app.innerHTML = `
      <div class="cat-bar"><span>${esc(heading)}</span><span>${data.total} topics</span></div>
      <table class="board">
        <thead><tr><th class="num">ID</th><th>Topic</th><th class="num">Replies</th><th class="num">Score</th><th class="num">Epoch</th></tr></thead>
        <tbody>${renderThreadRows(data.threads, cats, route.prefix)}</tbody>
      </table>
      <div class="pager">
        <span>Page ${route.page} of ${totalPages}</span>
        <div>
          ${route.page > 1 ? `<a class="btn" href="${esc(routeHref(base, { page: route.page - 1 }))}">Prev</a>` : ''}
          ${route.page < totalPages ? `<a class="btn" href="${esc(routeHref(base, { page: route.page + 1 }))}">Next</a>` : ''}
        </div>
      </div>`;
  }

  async function renderThread(route, tid) {
    const app = $('app');
    const th = await view(route.active.circle, 'get_thread', [tid]);
    if (!th) {
      app.innerHTML = '<div class="box">Thread not found on this shard.</div>';
      return;
    }
    const offset = (route.page - 1) * 50;
    const rp = await view(route.active.circle, 'get_replies', [tid, offset, 50]);
    const cats = route.active.meta.categories || [];

    const postCard = (headLeft, headRight, author, name, role, score, tips, body, hidden, media) => `
      <table class="post-table">
        <tr class="post-head"><td colspan="2"><div class="post-head-flex"><span>${headLeft}</span><span>${headRight}</span></div></td></tr>
        <tr>
          <td class="post-author">
            <a class="uname" href="${esc(routeHref(`/u/${author}`))}">${esc(name || shortAddr(author))}</a>
            <div class="rank">${esc(ROLE[role] || 'Member')}</div>
            <div class="stat">Score: ${score}</div>
            <div class="stat">Tips: ${esc(fmtUnit(tips))}</div>
            <div class="addr">${esc(author)}</div>
          </td>
          <td class="post-body-cell">
            <div class="post-text">${esc(hidden ? '[hidden by moderator]' : body)}</div>
            ${!hidden && media ? `<div data-media="${esc(media)}" class="muted">Loading on-chain media...</div>` : ''}
          </td>
        </tr>
      </table>`;

    let html = `<div class="cat-bar"><span>#${th.tid} ${esc(th.hidden ? '[hidden]' : th.title)}</span><span>${esc(cats[th.cat] || 'General')}</span></div>`;
    html += postCard(
      `OP #${th.tid} | epoch ${th.created}${th.edited ? ` (edited ${th.edited})` : ''}`,
      `${th.pinned ? '[PIN] ' : ''}${th.locked ? '[LOCKED]' : ''}`,
      th.author, th.author_name, th.author_role, th.score, th.tips, th.body, th.hidden, th.media
    );
    for (const r of rp.replies) {
      html += postCard(
        `Reply #${r.seq}${r.parent ? ` -> #${r.parent}` : ''} | epoch ${r.created}${r.edited ? ` (edited ${r.edited})` : ''}`,
        `Score ${r.score}`,
        r.author, r.author_name, r.author_role, r.score, r.tips, r.body, r.hidden, r.media
      );
    }
    const totalPages = Math.max(1, Math.ceil((rp.total || 0) / 50));
    if (totalPages > 1) {
      const base = `${route.prefix}/t/${tid}`;
      html += `<div class="pager"><span>Replies page ${route.page} of ${totalPages}</span><div>
        ${route.page > 1 ? `<a class="btn" href="${esc(routeHref(base, { page: route.page - 1 }))}">Prev</a>` : ''}
        ${route.page < totalPages ? `<a class="btn" href="${esc(routeHref(base, { page: route.page + 1 }))}">Next</a>` : ''}
      </div></div>`;
    }
    html += `<div class="box muted">Read-only mirror. Reply, vote, or tip using <span class="mono">oct://${esc(route.active.circle)}/index.html</span> in Octra webcli or <span class="mono">cli/forum.mjs</span>.</div>`;
    app.innerHTML = html;
    await hydrateMedia(app, route.active.circle);
  }

  async function renderUser(addr) {
    const app = $('app');
    const results = await Promise.all(st.shards.map((s) => view(s.circle, 'get_user', [addr]).catch(() => null)));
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
    app.innerHTML = `
      <div class="cat-bar"><span>Profile</span><span>${esc(ROLE[role] || 'Member')}${banned ? ' [BANNED]' : ''}</span></div>
      <table class="board">
        <tr><th class="th-label">Display Name</th><td>${esc(name || '(unset)')}</td></tr>
        <tr><th>Address</th><td class="mono">${esc(addr)}</td></tr>
        <tr><th>Bio</th><td>${esc(bio || '(none)')}</td></tr>
        <tr><th>Lifetime Posts</th><td>${posts}</td></tr>
        <tr><th>Lifetime Reputation</th><td>${rep}</td></tr>
        <tr><th>Tips Received</th><td>${esc(fmtUnit(tipsIn))}</td></tr>
        <tr><th>Tips Sent</th><td>${esc(fmtUnit(tipsOut))}</td></tr>
      </table>`;
  }

  async function renderMod(route) {
    const app = $('app');
    const [fl, ml] = await Promise.all([
      view(route.active.circle, 'get_flags', [0, 30]),
      view(route.active.circle, 'get_mod_log', [0, 30])
    ]);
    const flagRows = fl.flags.length
      ? fl.flags.map((f) => `<tr><td>#${f.fid}</td><td>${esc(FLAG_ST[f.status] || f.status)}</td><td>${f.tt === 0 ? 'Thread' : 'Reply'} #${f.tid}${f.seq ? `:${f.seq}` : ''}</td><td>${esc(f.reason)}</td><td class="mono">${esc(shortAddr(f.reporter))}</td></tr>`).join('')
      : '<tr><td colspan="5" class="muted">No flags.</td></tr>';
    const logRows = ml.logs.length
      ? ml.logs.map((l) => `<tr><td>#${l.mid}</td><td>${esc(l.action)}</td><td class="mono">${esc(l.target)}</td><td>${esc(l.note)}</td><td class="mono">${esc(shortAddr(l.actor))}</td><td class="num">${l.epoch}</td></tr>`).join('')
      : '<tr><td colspan="6" class="muted">No moderation actions recorded.</td></tr>';
    app.innerHTML = `
      <div class="cat-bar"><span>Flags (Shard #${route.active.index})</span><span>${fl.total} total</span></div>
      <table class="board"><thead><tr><th>ID</th><th>Status</th><th>Target</th><th>Reason</th><th>Reporter</th></tr></thead><tbody>${flagRows}</tbody></table>
      <div class="cat-bar"><span>Moderation Log</span><span>${ml.total} total</span></div>
      <table class="board"><thead><tr><th>ID</th><th>Action</th><th>Target</th><th>Note</th><th>Actor</th><th class="num">Epoch</th></tr></thead><tbody>${logRows}</tbody></table>`;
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
    const hits = query
      ? data.threads.filter((t) => `${t.title} ${t.body} ${t.author_name}`.toLowerCase().includes(query))
      : data.threads;
    const cats = route.active.meta.categories || [];
    $('app').innerHTML = `
      <div class="cat-bar"><span>Search: ${esc(q)}</span><span>${hits.length} matches</span></div>
      <table class="board"><thead><tr><th class="num">ID</th><th>Topic</th><th class="num">Replies</th><th class="num">Score</th><th class="num">Epoch</th></tr></thead>
      <tbody>${renderThreadRows(hits, cats, route.prefix)}</tbody></table>`;
  }

  async function render() {
    const route = parseRoute();
    renderChrome(route);
    try {
      const mCat = route.p.match(/^\/c\/(\d+)$/);
      const mThr = route.p.match(/^\/t\/(\d+)$/);
      const mUsr = route.p.match(/^\/u\/(oct[1-9A-HJ-NP-Za-km-z]{44})$/);
      if (route.p === '/shards') renderShards();
      else if (route.p === '/mod') await renderMod(route);
      else if (route.p === '/search') await renderSearch(route, route.sp.get('q') || '');
      else if (mCat) await renderFeed(route, Number(mCat[1]));
      else if (mThr) await renderThread(route, Number(mThr[1]));
      else if (mUsr) await renderUser(mUsr[1]);
      else await renderFeed(route, -1);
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
    const q = $('search-input').value.trim();
    navTo(routeHref('/search', { q }));
  };

  $('open-circle-btn').onclick = async () => {
    if (!st.active) return;
    const uri = `oct://${st.active.circle}/index.html`;
    try { await navigator.clipboard.writeText(uri); } catch (_) {}
    flashBanner('copy-banner', `Copied Circle URI: ${uri} (open inside Octra webcli -> Circles)`);
  };

  (async () => {
    try {
      const res = await fetch('/forum.config.json', { cache: 'no-store' });
      st.cfg = await res.json();
      applyTheme();
      const qCircle = new URLSearchParams(location.search).get('c') || '';
      if (qCircle && CIRCLE_RE.test(qCircle)) {
        st.customCircle = qCircle;
        st.rootCircle = qCircle;
      } else {
        st.rootCircle = st.cfg.root_circle;
      }
      await walkShards();
      await render();
    } catch (err) {
      $('app').innerHTML = `<div class="box">Failed to boot mirror: ${esc(err.message || err)}</div>`;
    }
  })();
})();
