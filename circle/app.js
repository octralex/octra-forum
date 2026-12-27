(() => {
  'use strict';
  const $ = (id) => document.getElementById(id);
  const st = { meta: null, cat: -1, page: 1 };

  const setStatus = (m) => { $('status').textContent = m; };
  const shortAddr = (a) => a && a.length > 14 ? `${a.slice(0, 8)}..${a.slice(-4)}` : (a || '');
  const fmtOct = (raw) => {
    const s = BigInt(raw || 0).toString().padStart(7, '0');
    return (s.slice(0, -6) + '.' + s.slice(-6)).replace(/\.?0+$/, '') + ' OCT';
  };

  async function view(method, params = []) {
    const r = await window.OctraCircle.request('program.view', { method, params });
    const v = r && typeof r === 'object' && 'result' in r ? r.result : r;
    return typeof v === 'string' ? JSON.parse(v) : v;
  }

  async function call(method, params = [], ou = '10000') {
    return window.OctraCircle.request('program.call', { method, params, ou });
  }

  async function mediaImg(path) {
    if (!path || !path.startsWith('/media/')) return null;
    try {
      const a = await window.OctraCircle.request('circle.asset', { path });
      if (!a || !a.body_b64) return null;
      const bytes = Uint8Array.from(atob(a.body_b64), (c) => c.charCodeAt(0));
      const img = document.createElement('img');
      img.className = 'media';
      img.src = URL.createObjectURL(new Blob([bytes], { type: a.content_type || 'image/svg+xml' }));
      img.alt = path;
      return img;
    } catch (_) {
      return null;
    }
  }

  function renderCats() {
    const bar = $('cats');
    const sel = $('f-cat');
    bar.replaceChildren();
    sel.replaceChildren();
    const mk = (label, idx) => {
      const b = document.createElement('button');
      b.className = st.cat === idx ? 'active' : '';
      b.textContent = label;
      b.onclick = () => { st.cat = idx; st.page = 1; renderCats(); loadFeed(); };
      bar.append(b);
    };
    mk('all', -1);
    (st.meta.categories || []).forEach((c, i) => {
      mk(c, i);
      const o = document.createElement('option');
      o.value = String(i);
      o.textContent = c;
      sel.append(o);
    });
  }

  async function loadFeed() {
    setStatus('loading threads...');
    const d = await view('get_threads', [st.cat, st.page, 20]);
    const main = $('main');
    main.replaceChildren();
    if (!d.threads.length) {
      main.textContent = 'no threads yet';
      setStatus('ready');
      return;
    }
    const cats = st.meta.categories || [];
    for (const t of d.threads) {
      const el = document.createElement('div');
      el.className = 'item';
      el.onclick = () => openThread(t.tid);
      const ti = document.createElement('div');
      ti.className = 't-title';
      ti.textContent = `${t.pinned ? '[pin] ' : ''}${t.locked ? '[locked] ' : ''}${t.hidden ? '[hidden] ' : ''}${t.title}`;
      const me = document.createElement('div');
      me.className = 'meta';
      me.textContent = `#${t.tid} | ${cats[t.cat] || 'General'} | ${t.author_name || shortAddr(t.author)} | score ${t.score} | tips ${fmtOct(t.tips)} | ${t.replies} replies`;
      el.append(ti, me);
      main.append(el);
    }
    setStatus(`shard #${st.meta.shard_index} | ${st.meta.thread_count} threads | ${st.meta.post_count} replies`);
  }

  async function openThread(tid) {
    setStatus(`loading #${tid}...`);
    const th = await view('get_thread', [tid]);
    const rp = await view('get_replies', [tid, 0, 50]);
    const main = $('main');
    main.replaceChildren();
    const card = document.createElement('div');
    card.className = 'card';
    const back = document.createElement('button');
    back.textContent = 'back';
    back.onclick = loadFeed;
    const h = document.createElement('div');
    h.className = 't-title';
    h.textContent = `#${th.tid} ${th.title}`;
    const m = document.createElement('div');
    m.className = 'meta';
    m.textContent = `${th.author_name || shortAddr(th.author)} | epoch ${th.created} | score ${th.score} | tips ${fmtOct(th.tips)}`;
    const b = document.createElement('div');
    b.className = 'body';
    b.textContent = th.hidden ? '[hidden]' : th.body;
    card.append(back, h, m, b);
    if (!th.hidden && th.media) {
      const img = await mediaImg(th.media);
      if (img) card.append(img);
    }
    if (!st.meta.archived) {
      const row = document.createElement('div');
      row.className = 'row';
      const up = document.createElement('button');
      up.textContent = '+1 upvote';
      up.onclick = async () => { await call('vote', [0, th.tid, 0, 1]); setStatus('vote sent'); };
      const tip = document.createElement('button');
      tip.textContent = 'tip OCT';
      tip.onclick = async () => { await call('tip', [0, th.tid, 0]); setStatus('tip sent'); };
      row.append(up, tip);
      card.append(row);
    }
    for (const r of rp.replies) {
      const d = document.createElement('div');
      d.className = `reply${r.parent > 0 ? ' nested' : ''}`;
      const rm = document.createElement('div');
      rm.className = 'meta';
      rm.textContent = `#${r.seq} | ${r.author_name || shortAddr(r.author)} | score ${r.score} | tips ${fmtOct(r.tips)}`;
      const rb = document.createElement('div');
      rb.className = 'body';
      rb.textContent = r.hidden ? '[hidden]' : r.body;
      d.append(rm, rb);
      if (!r.hidden && r.media) {
        const img = await mediaImg(r.media);
        if (img) d.append(img);
      }
      card.append(d);
    }
    if (!st.meta.archived && !th.locked) {
      const f = document.createElement('form');
      f.className = 'card';
      const ta = document.createElement('textarea');
      ta.rows = 3;
      ta.required = true;
      ta.placeholder = 'reply...';
      const sb = document.createElement('button');
      sb.type = 'submit';
      sb.textContent = 'post reply';
      f.onsubmit = async (e) => {
        e.preventDefault();
        await call('create_reply', [th.tid, 0, ta.value.trim(), '']);
        ta.value = '';
        setStatus('reply submitted');
      };
      f.append(ta, sb);
      card.append(f);
    }
    main.append(card);
    setStatus(`thread #${tid}`);
  }

  async function boot() {
    if (!window.OctraCircle) {
      setStatus('open this circle inside octra webcli circle browser');
      return;
    }
    st.meta = await view('get_meta', []);
    $('title').textContent = st.meta.title || 'Forum';
    $('desc').textContent = st.meta.description || '';
    if (st.meta.next_circle) {
      const bn = $('banner');
      bn.hidden = false;
      const a = document.createElement('a');
      a.href = `oct://${st.meta.next_circle}/index.html`;
      a.textContent = `this shard is archived, open successor shard ${shortAddr(st.meta.next_circle)}`;
      bn.replaceChildren(a);
      $('btn-new').hidden = true;
    }
    renderCats();
    await loadFeed();
  }

  $('btn-new').onclick = () => { $('new-form').hidden = !$('new-form').hidden; };
  $('btn-prof').onclick = () => { $('prof-form').hidden = !$('prof-form').hidden; };
  $('btn-ref').onclick = () => boot().catch((e) => setStatus(e.message));
  $('new-form').onsubmit = async (e) => {
    e.preventDefault();
    await call('create_thread', [Number($('f-cat').value), $('f-title').value.trim(), $('f-body').value.trim(), $('f-media').value.trim()]);
    $('new-form').hidden = true;
    $('new-form').reset();
    setStatus('thread submitted');
  };
  $('prof-form').onsubmit = async (e) => {
    e.preventDefault();
    await call('set_profile', [$('p-name').value.trim(), $('p-bio').value.trim()]);
    $('prof-form').hidden = true;
    setStatus('profile updated');
  };

  boot().catch((e) => setStatus(e.message || String(e)));
})();
