(function () {
  const { ForumRpcClient, isValidAddress, isSafeMediaPath, parseIntSafe } = window.ForumRpc;
  const { esc, fmtAmount, parseProfile, parseThread, revokeMediaUrls, hydrateMediaImages, renderPostbit } = window.ForumRender;

  const appEl = document.getElementById("app");
  const navEl = document.getElementById("forum-nav");
  const statsEl = document.getElementById("stats-strip");
  const noticeEl = document.getElementById("mirror-notice");
  const shardBannerEl = document.getElementById("shard-banner");
  const copyBannerEl = document.getElementById("copy-banner");
  const siteTitleEl = document.getElementById("site-title");
  const siteSubEl = document.getElementById("site-subtitle");
  const footerEl = document.getElementById("forum-footer");
  const searchForm = document.getElementById("search-form");
  const searchInput = document.getElementById("search-input");
  const openCircleBtn = document.getElementById("open-circle-btn");

  const HEX_COLOR_RE = /^#[0-9a-fA-F]{6}$/;
  let CFG = null;
  let RPC = null;
  let SHARDS = [];
  let ACTIVE_SHARD = null;
  let VIEW_SHARD = null;
  let RENDER_SEQ = 0;

  function applyTheme(theme) {
    if (!theme || typeof theme !== "object") return;
    const map = {
      header_bg: "--header-bg",
      header_border: "--header-border",
      accent: "--accent",
      page_bg: "--page-bg"
    };
    const root = document.documentElement;
    for (const [k, cssVar] of Object.entries(map)) {
      if (typeof theme[k] === "string" && HEX_COLOR_RE.test(theme[k])) {
        root.style.setProperty(cssVar, theme[k]);
      }
    }
  }

  function showCopyBanner(label, text) {
    copyBannerEl.textContent = label + ": " + text;
    copyBannerEl.classList.remove("hidden");
  }

  function copyValue(text, label) {
    if (navigator.clipboard && navigator.clipboard.writeText) {
      navigator.clipboard.writeText(text).then(
        () => showCopyBanner(label + " copied", text),
        () => showCopyBanner(label, text)
      );
    } else {
      showCopyBanner(label, text);
    }
  }

  function navigate(path) {
    if (location.protocol === "file:") {
      location.hash = "#" + path;
    } else {
      history.pushState(null, "", path);
    }
    renderRoute();
  }

  function currentRoute() {
    let raw = location.protocol === "file:" ? (location.hash.slice(1) || "/") : (location.pathname + location.search);
    if (!raw.startsWith("/")) raw = "/" + raw;
    const u = new URL(raw, "https://local.invalid");
    const page = Math.max(1, parseIntSafe(u.searchParams.get("page"), 1));
    return { path: u.pathname, query: (u.searchParams.get("q") || "").slice(0, 128), page };
  }

  function shardPrefixFor(shard) {
    if (!ACTIVE_SHARD || shard.index === ACTIVE_SHARD.index) return "";
    return "/s/" + shard.index;
  }

  async function loadCategories(shard) {
    const count = Math.min(32, shard.meta.cats);
    const promises = [];
    for (let i = 1; i <= count; i++) {
      promises.push(RPC.view(shard.program, "get_category", [i]));
    }
    const raws = await Promise.all(promises);
    const out = [];
    for (let i = 0; i < raws.length; i++) {
      if (!raws[i]) continue;
      const p = raws[i].split("|");
      out.push({
        id: p[0] || String(i + 1),
        slug: p[1] || "",
        name: p[2] || ("Category " + (i + 1)),
        desc: p[3] || ""
      });
    }
    return out;
  }

  async function loadThreads(shard, catFilter, query, page, pageSize) {
    const perPage = pageSize || 20;
    const pg = Math.max(1, page || 1);
    const total = shard.meta.threads;
    const needsScan = Boolean(catFilter || (query && query.trim()));
    const ids = [];
    if (needsScan) {
      const scanMax = Math.min(200, total);
      for (let tid = total; tid > Math.max(0, total - scanMax); tid--) ids.push(tid);
    } else {
      const startTid = total - (pg - 1) * perPage;
      const endTid = Math.max(0, startTid - perPage);
      for (let tid = startTid; tid > endTid; tid--) ids.push(tid);
    }
    const raws = await Promise.all(ids.map((id) => RPC.view(shard.program, "get_thread", [id])));
    const q = (query || "").trim().toLowerCase();
    const items = [];
    for (const raw of raws) {
      if (!raw) continue;
      const item = parseThread(raw, shard.meta.spec);
      if (!item) continue;
      if (catFilter && item.catId !== catFilter) continue;
      if (q && !item.title.toLowerCase().includes(q) && !item.body.toLowerCase().includes(q) && !item.author.toLowerCase().includes(q)) continue;
      items.push(item);
    }
    if (needsScan) {
      const totalPages = Math.max(1, Math.ceil(items.length / perPage));
      const sliceStart = (pg - 1) * perPage;
      return { items: items.slice(sliceStart, sliceStart + perPage), page: pg, totalPages, totalItems: items.length };
    }
    const totalPages = Math.max(1, Math.ceil(total / perPage));
    return { items, page: pg, totalPages, totalItems: total };
  }

  function renderPager(basePath, page, totalPages, query) {
    if (totalPages <= 1) return "";
    const qs = (p) => {
      const sp = new URLSearchParams();
      if (query) sp.set("q", query);
      if (p > 1) sp.set("page", String(p));
      const s = sp.toString();
      return basePath + (s ? ("?" + s) : "");
    };
    const prev = page > 1 ? '<a class="btn" data-nav="1" href="' + esc(qs(page - 1)) + '">&laquo; Prev</a>' : '<span class="muted">&laquo; Prev</span>';
    const next = page < totalPages ? '<a class="btn" data-nav="1" href="' + esc(qs(page + 1)) + '">Next &raquo;</a>' : '<span class="muted">Next &raquo;</span>';
    return '<div class="pager">' + prev + '<span>Page <strong>' + page + '</strong> of <strong>' + totalPages + '</strong></span>' + next + '</div>';
  }

  async function loadProfile(shard, addr) {
    const raw = await RPC.view(shard.program, "get_profile", [addr]);
    const prof = parseProfile(addr, raw, shard.meta.spec);
    if (!prof.hasProfile && SHARDS.length > 1) {
      for (let i = SHARDS.length - 1; i >= 0; i--) {
        const s = SHARDS[i];
        if (s.program === shard.program) continue;
        try {
          const prevRaw = await RPC.view(s.program, "get_profile", [addr]);
          const prev = parseProfile(addr, prevRaw, s.meta.spec);
          if (prev.hasProfile) {
            prof.name = prev.name;
            prof.bio = prev.bio;
            if (!prof.payKey) prof.payKey = prev.payKey;
            prof.hasProfile = true;
            break;
          }
        } catch (_) {}
      }
    }
    return prof;
  }

  function renderChrome(shard, cats, activeKey, query) {
    const pref = shardPrefixFor(shard);
    const m = shard.meta;
    const pct = (m.estWork / Math.max(1, m.cap)) * 100;
    const estOu = Math.max(2000, Math.ceil((m.estWork + 600000) / 1000));
    searchInput.value = query || "";

    const circleUri = shard.circle ? ("oct://" + shard.circle + "/index.html") : "";
    openCircleBtn.dataset.copy = circleUri;
    openCircleBtn.dataset.label = "Circle URI";
    openCircleBtn.style.display = circleUri ? "" : "none";

    let navHtml = '<div class="nav-links">';
    navHtml += '<a data-nav="1" class="' + (activeKey === "home" ? "active" : "") + '" href="' + esc(pref || "/") + '">Board Index</a>';
    for (const c of cats) {
      const ck = "cat-" + c.id;
      navHtml += '<a data-nav="1" class="' + (activeKey === ck ? "active" : "") + '" href="' + esc(pref + "/c/" + c.id) + '">' + esc(c.name) + '</a>';
    }
    navHtml += '<a data-nav="1" class="' + (activeKey === "mod" ? "active" : "") + '" href="' + esc(pref + "/mod") + '">Mod Log</a>';
    navHtml += '<a data-nav="1" class="' + (activeKey === "shards" ? "active" : "") + '" href="/shards">Shards (' + SHARDS.length + ')</a>';
    navHtml += '</div>';

    if (SHARDS.length > 1) {
      navHtml += '<select id="shard-switcher" class="shard-select" aria-label="Select shard">';
      for (let i = SHARDS.length - 1; i >= 0; i--) {
        const s = SHARDS[i];
        const sel = s.index === shard.index ? " selected" : "";
        const tag = s.meta.archived ? " (Archived)" : " (Active)";
        navHtml += '<option value="' + s.index + '"' + sel + '>Shard #' + s.index + tag + '</option>';
      }
      navHtml += '</select>';
    }
    navEl.innerHTML = navHtml;

    const sw = document.getElementById("shard-switcher");
    if (sw) {
      sw.onchange = function () {
        const idx = Number(sw.value);
        if (ACTIVE_SHARD && idx === ACTIVE_SHARD.index) {
          navigate("/");
        } else {
          navigate("/s/" + idx + "/");
        }
      };
    }

    statsEl.innerHTML =
      '<span>Shard <strong>#' + shard.index + '</strong> · Topics: <strong>' + m.threads + '</strong> · Replies: <strong>' + m.posts + '</strong> · Entries: <strong>' + m.entries + '</strong></span>' +
      '<span>Capacity: <strong>' + pct.toFixed(2) + '%</strong> (' + Math.round(m.cap / 1e6) + 'M cap) · Est. Write Fee: <strong>' + estOu.toLocaleString() + ' OU</strong></span>';

    if (shard.meta.archived && ACTIVE_SHARD && shard.index !== ACTIVE_SHARD.index) {
      shardBannerEl.innerHTML =
        '<span>Viewing archived <strong>Shard #' + shard.index + '</strong> (read-only). New discussions happen on Shard #' + ACTIVE_SHARD.index + '.</span>' +
        '<a class="btn" data-nav="1" href="/">Jump to Active Shard #' + ACTIVE_SHARD.index + '</a>';
      shardBannerEl.classList.remove("hidden");
    } else {
      shardBannerEl.classList.add("hidden");
    }
  }

  async function renderRoute() {
    const seqId = ++RENDER_SEQ;
    revokeMediaUrls();
    copyBannerEl.classList.add("hidden");
    const { path: rawPath, query, page } = currentRoute();

    let shard = ACTIVE_SHARD;
    let subPath = rawPath;
    const shardMatch = rawPath.match(/^\/s\/(\d+)(\/.*)?$/);
    if (shardMatch) {
      const idx = parseIntSafe(shardMatch[1], 0);
      const found = SHARDS.find((s) => s.index === idx);
      if (!found) {
        renderChrome(ACTIVE_SHARD, [], "shards", "");
        appEl.innerHTML = '<div class="box">Shard #' + idx + ' not found.</div>';
        return;
      }
      shard = found;
      subPath = shardMatch[2] || "/";
    }
    VIEW_SHARD = shard;
    const pref = shardPrefixFor(shard);

    try {
      const cats = await loadCategories(shard);
      const catMap = Object.fromEntries(cats.map((c) => [c.id, c.name]));

      if (subPath === "/shards") {
        renderChrome(shard, cats, "shards", "");
        document.title = "Shards · " + CFG.title;
        let html = '<div class="cat-bar"><span>On-Chain Shards &amp; Capacity</span><span>Auto-discovered from root</span></div>';
        html += '<table class="board"><thead><tr><th>Shard</th><th>Status</th><th>Topics / Replies</th><th>Capacity</th><th>Program / Circle</th></tr></thead><tbody>';
        for (let i = SHARDS.length - 1; i >= 0; i--) {
          const s = SHARDS[i];
          const pct = Math.min(100, (s.meta.estWork / Math.max(1, s.meta.cap)) * 100);
          const href = shardPrefixFor(s) || "/";
          const badge = s.meta.archived
            ? '<span class="badge arch">ARCHIVED</span>'
            : '<span class="badge ok">ACTIVE</span>';
          html += '<tr>' +
            '<td><a class="topic-title" data-nav="1" href="' + esc(href) + '">Shard #' + s.index + '</a></td>' +
            '<td>' + badge + '</td>' +
            '<td>' + s.meta.threads + ' topics · ' + s.meta.posts + ' replies</td>' +
            '<td><progress class="meter" max="100" value="' + pct.toFixed(1) + '"></progress>' + pct.toFixed(2) + '% <span class="muted">(rollover ' + s.shard.rolloverPct + '%)</span></td>' +
            '<td class="mono">prog: ' + esc(s.program) + (s.circle ? ('<br>circle: ' + esc(s.circle)) : "") + '</td>' +
            '</tr>';
        }
        html += '</tbody></table>';
        html += '<div class="box muted">RPC: <span class="mono">' + esc(RPC ? RPC.rpcUrl : (CFG.rpc_url || "")) + '</span> · Network: <strong>' + esc(CFG.network || "devnet") + '</strong> · Root program: <span class="mono">' + esc(CFG.root_program) + '</span> · Agent guide: <a href="/llms.txt">/llms.txt</a> · <a href="/agent.json">/agent.json</a></div>';
        appEl.innerHTML = html;
        return;
      }

      if (subPath === "/mod") {
        renderChrome(shard, cats, "mod", "");
        document.title = "Mod Log · " + CFG.title;
        const flagIds = [];
        for (let f = shard.meta.flags; f > Math.max(0, shard.meta.flags - 20); f--) flagIds.push(f);
        const modIds = [];
        for (let m = shard.meta.modLogs; m > Math.max(0, shard.meta.modLogs - 20); m--) modIds.push(m);
        const [flagsRaw, modsRaw] = await Promise.all([
          Promise.all(flagIds.map((id) => RPC.view(shard.program, "get_flag", [id]))),
          Promise.all(modIds.map((id) => RPC.view(shard.program, "get_mod_log", [id])))
        ]);
        let html = '<div class="cat-bar"><span>Open &amp; Resolved Flags</span><span>Latest 20</span></div><table class="board"><thead><tr><th>Record</th></tr></thead><tbody>';
        const fRows = flagsRaw.filter(Boolean);
        html += fRows.length ? fRows.map((r) => '<tr><td class="mono">' + esc(r) + '</td></tr>').join("") : '<tr><td class="muted">No flags recorded.</td></tr>';
        html += '</tbody></table>';
        html += '<div class="cat-bar"><span>Moderation Actions</span><span>Latest 20</span></div><table class="board"><thead><tr><th>Record</th></tr></thead><tbody>';
        const mRows = modsRaw.filter(Boolean);
        html += mRows.length ? mRows.map((r) => '<tr><td class="mono">' + esc(r) + '</td></tr>').join("") : '<tr><td class="muted">No moderation actions logged.</td></tr>';
        html += '</tbody></table>';
        appEl.innerHTML = html;
        return;
      }

      if (subPath.startsWith("/u/")) {
        const addr = decodeURIComponent(subPath.slice(3).split("/")[0] || "");
        renderChrome(shard, cats, "home", "");
        if (!isValidAddress(addr)) {
          appEl.innerHTML = '<div class="box">Invalid address format.</div>';
          return;
        }
        const [prof, pubkey, allProfs] = await Promise.all([
          loadProfile(shard, addr),
          RPC.publicKey(addr),
          Promise.all(SHARDS.map((s) => RPC.view(s.program, "get_profile", [addr]).then((r) => parseProfile(addr, r, s.meta.spec)).catch(() => null)))
        ]);
        if (seqId !== RENDER_SEQ) return;
        const totPosts = allProfs.reduce((acc, x) => acc + (x ? x.posts : 0), 0);
        const totRep = allProfs.reduce((acc, x) => acc + (x ? x.rep : 0), 0);
        const totTips = allProfs.reduce((acc, x) => acc + (x ? x.tips : 0), 0);
        const totRepSign = totRep > 0 ? "+" + totRep : String(totRep);
        document.title = prof.name + " · " + CFG.title;
        const payTarget = prof.payKey || pubkey;
        const repSign = prof.rep > 0 ? "+" + prof.rep : String(prof.rep);
        const privCmd = payTarget ? ("op_type=stealth to=stealth recipient=" + addr + " pubkey=" + payTarget) : ("op_type=stealth to=stealth recipient=" + addr);
        const multiShardNote = SHARDS.length > 1
          ? ' <span class="muted">(All ' + SHARDS.length + ' shards: '
          : "";
        appEl.innerHTML =
          '<div class="cat-bar"><span>Member Profile: ' + esc(prof.name) + '</span><span>' + esc(prof.rank) + '</span></div>' +
          '<table class="board"><tbody>' +
          '<tr><th class="th-label">Display Name</th><td><strong>' + esc(prof.name) + '</strong> (' + esc(prof.rank) + ')</td></tr>' +
          '<tr><th>Address</th><td class="mono">' + esc(addr) + '</td></tr>' +
          '<tr><th>Post Count (Shard #' + shard.index + ')</th><td><strong>' + prof.posts + '</strong>' + (multiShardNote ? (multiShardNote + '<strong>' + totPosts + '</strong>)</span>') : "") + '</td></tr>' +
          '<tr><th>Reputation (Shard #' + shard.index + ')</th><td><strong>' + esc(repSign) + '</strong>' + (multiShardNote ? (multiShardNote + '<strong>' + esc(totRepSign) + '</strong>)</span>') : "") + '</td></tr>' +
          '<tr><th>Public Tips (Shard #' + shard.index + ')</th><td><strong>' + esc(fmtAmount(prof.tips, CFG.unit, CFG.unit_decimals)) + '</strong>' + (multiShardNote ? (multiShardNote + '<strong>' + esc(fmtAmount(totTips, CFG.unit, CFG.unit_decimals)) + '</strong>)</span>') : "") + '</td></tr>' +
          '<tr><th>Payment Key</th><td class="mono">' + esc(payTarget || "Not registered") + ' <button type="button" class="btn" data-copy="' + esc(privCmd) + '" data-label="Private Payment Details">Copy</button></td></tr>' +
          '<tr><th>Bio</th><td>' + esc(prof.bio || "No bio set.") + '</td></tr>' +
          '</tbody></table>';
        return;
      }

      if (subPath.startsWith("/t/")) {
        const tidStr = subPath.slice(3).split("/")[0] || "";
        const tid = parseIntSafe(tidStr, 0);
        renderChrome(shard, cats, "home", "");
        if (!/^\d+$/.test(tidStr) || tid < 1 || tid > shard.meta.threads) {
          appEl.innerHTML = '<div class="box">Topic not found on Shard #' + shard.index + '.</div>';
          return;
        }
        const raw = await RPC.view(shard.program, "get_thread", [tid]);
        if (seqId !== RENDER_SEQ) return;
        const item = parseThread(raw, shard.meta.spec);
        if (!item) {
          appEl.innerHTML = '<div class="box">Topic not found.</div>';
          return;
        }
        const cname = catMap[item.catId] || ("Category #" + item.catId);
        const bodyText = item.body;
        const repliesN = item.replies;
        const votes = item.votes;
        const tips = item.tips;
        document.title = item.title + " · " + CFG.title;

        const perPage = 30;
        const totalPages = Math.max(1, Math.ceil(repliesN / perPage));
        const curPage = Math.min(page, totalPages);
        const startSeq = (curPage - 1) * perPage + 1;
        const endSeq = Math.min(repliesN, startSeq + perPage - 1);
        const seqs = [];
        for (let s = startSeq; s <= endSeq; s++) seqs.push(s);
        const replyRaws = await Promise.all(seqs.map((s) => RPC.view(shard.program, "get_post", [tid, s])));
        if (seqId !== RENDER_SEQ) return;
        const parsedReplies = [];
        const authors = new Set([item.author]);
        for (const pr of replyRaws) {
          if (!pr) continue;
          const pp = pr.split("|");
          if (pp.length < 8) continue;
          authors.add(pp[2]);
          parsedReplies.push({
            seq: parseIntSafe(pp[0], 0),
            parentSeq: pp[1],
            author: pp[2],
            epoch: pp[3],
            media: pp[4],
            body: pp.slice(5, -2).join("|"),
            votes: parseIntSafe(pp[pp.length - 2], 0),
            tips: parseIntSafe(pp[pp.length - 1], 0)
          });
        }

        const authorArr = Array.from(authors);
        const [profList, pkList] = await Promise.all([
          Promise.all(authorArr.map((a) => loadProfile(shard, a))),
          Promise.all(authorArr.map((a) => RPC.publicKey(a)))
        ]);
        if (seqId !== RENDER_SEQ) return;
        const profMap = Object.fromEntries(authorArr.map((a, i) => [a, profList[i]]));
        const pkMap = Object.fromEntries(authorArr.map((a, i) => [a, pkList[i]]));

        const parts = [
          '<div class="cat-bar"><span><a data-nav="1" href="' + esc(pref || "/") + '">Index</a> &raquo; ' +
          '<a data-nav="1" href="' + esc(pref + "/c/" + item.catId) + '">' + esc(cname) + '</a> &raquo; ' + esc(item.title) + '</span>' +
          '<span>Topic #' + tid + ' · ' + repliesN + ' replies</span></div>',
          renderPostbit({
            shard, cfg: CFG, ttype: 0, tid, seq: 0, author: item.author, epoch: item.epoch,
            body: bodyText, media: item.media, votes, tips, parentSeq: "0",
            profile: profMap[item.author], pubkey: pkMap[item.author], shardPrefix: pref
          })
        ];
        for (const r of parsedReplies) {
          parts.push(renderPostbit({
            shard, cfg: CFG, ttype: 1, tid, seq: r.seq, author: r.author, epoch: r.epoch,
            body: r.body, media: r.media, votes: r.votes, tips: r.tips, parentSeq: r.parentSeq,
            profile: profMap[r.author], pubkey: pkMap[r.author], shardPrefix: pref
          }));
        }
        if (parsedReplies.length === 0) {
          parts.push('<div class="box muted">No replies yet. Open this circle in the client to post a reply.</div>');
        }
        parts.push(renderPager(pref + "/t/" + tid, curPage, totalPages, ""));
        appEl.innerHTML = parts.join("\n");
        await hydrateMediaImages(appEl, RPC, shard.circle);
        return;
      }

      if (subPath === "/" || subPath.startsWith("/c/")) {
        const catFilter = subPath.startsWith("/c/") ? (subPath.slice(3).split("/")[0] || null) : null;
        if (catFilter && !catMap[catFilter]) {
          renderChrome(shard, cats, "home", query);
          appEl.innerHTML = '<div class="box">Category not found.</div>';
          return;
        }
        const activeKey = catFilter ? ("cat-" + catFilter) : "home";
        renderChrome(shard, cats, activeKey, query);
        const pageRes = await loadThreads(shard, catFilter, query, page, 20);
        if (seqId !== RENDER_SEQ) return;
        const threads = pageRes.items;
        const uniqueAuthors = Array.from(new Set(threads.map((t) => t.author)));
        const profs = await Promise.all(uniqueAuthors.map((a) => loadProfile(shard, a)));
        if (seqId !== RENDER_SEQ) return;
        const profMap = Object.fromEntries(uniqueAuthors.map((a, i) => [a, profs[i]]));

        const parts = [];
        if (!catFilter && !query && pageRes.page === 1 && cats.length > 0) {
          parts.push('<div class="cat-bar"><span>Categories</span><span>Shard #' + shard.index + '</span></div>');
          parts.push('<table class="board"><thead><tr><th>Board</th><th>Description</th></tr></thead><tbody>');
          for (const c of cats) {
            parts.push('<tr><td><a class="topic-title" data-nav="1" href="' + esc(pref + "/c/" + c.id) + '">' + esc(c.name) + '</a></td><td class="muted">' + esc(c.desc) + '</td></tr>');
          }
          parts.push('</tbody></table>');
        }
        let heading = catFilter ? ("Board: " + catMap[catFilter]) : "Latest Topics";
        if (query) heading += ' — Search "' + query + '"';
        document.title = heading + " · " + CFG.title;
        parts.push('<div class="cat-bar"><span>' + esc(heading) + '</span><span>' + pageRes.totalItems + ' total</span></div>');
        parts.push('<table class="board"><thead><tr><th>Topic</th><th>Author</th><th class="num">Replies</th><th class="num">Votes</th><th class="num">Tips</th><th class="num">Epoch</th></tr></thead><tbody>');
        if (threads.length === 0) {
          parts.push('<tr><td colspan="6" class="muted">No matching topics yet.</td></tr>');
        }
        for (const t of threads) {
          const prof = profMap[t.author];
          const cname = catMap[t.catId] || ("Cat #" + t.catId);
          let badges = '<span class="badge">' + esc(cname) + '</span>';
          if (isSafeMediaPath(t.media)) badges += '<span class="badge img">IMG</span>';
          if (t.tips > 0) badges += '<span class="badge tip">' + esc(fmtAmount(t.tips, CFG.unit, CFG.unit_decimals)) + '</span>';
          const vstr = t.votes > 0 ? ("+" + t.votes) : String(t.votes);
          parts.push(
            '<tr>' +
            '<td><a class="topic-title" data-nav="1" href="' + esc(pref + "/t/" + t.id) + '">' + esc(t.title) + '</a>' + badges +
            '<div class="topic-sub">' + esc(t.body.slice(0, 120)) + (t.body.length > 120 ? "..." : "") + '</div></td>' +
            '<td><a data-nav="1" href="' + esc(pref + "/u/" + encodeURIComponent(t.author)) + '">' + esc(prof.name) + '</a><div class="muted">' + esc(prof.rank) + ' (' + prof.posts + ')</div></td>' +
            '<td class="num">' + t.replies + '</td>' +
            '<td class="num">' + esc(vstr) + '</td>' +
            '<td class="num">' + esc(fmtAmount(t.tips, CFG.unit, CFG.unit_decimals)) + '</td>' +
            '<td class="num">' + esc(t.epoch) + '</td>' +
            '</tr>'
          );
        }
        parts.push('</tbody></table>');
        const pagerBase = catFilter ? (pref + "/c/" + catFilter) : (pref || "/");
        parts.push(renderPager(pagerBase, pageRes.page, pageRes.totalPages, query));
        appEl.innerHTML = parts.join("\n");
        return;
      }

      renderChrome(shard, cats, "home", "");
      appEl.innerHTML = '<div class="box">Page not found.</div>';
    } catch (_) {
      appEl.innerHTML = '<div class="box">Unable to load on-chain state right now. Please try again in a moment.</div>';
    }
  }

  document.addEventListener("click", function (ev) {
    const copyBtn = ev.target.closest("[data-copy]");
    if (copyBtn) {
      copyValue(copyBtn.getAttribute("data-copy") || "", copyBtn.getAttribute("data-label") || "Value");
      return;
    }
    const link = ev.target.closest("a[data-nav]");
    if (link && !ev.metaKey && !ev.ctrlKey && !ev.shiftKey && ev.button === 0) {
      ev.preventDefault();
      navigate(link.getAttribute("href") || "/");
    }
  });

  searchForm.addEventListener("submit", function (ev) {
    ev.preventDefault();
    const q = (searchInput.value || "").trim().slice(0, 128);
    const pref = VIEW_SHARD ? shardPrefixFor(VIEW_SHARD) : "";
    navigate((pref || "/") + (q ? ("?q=" + encodeURIComponent(q)) : ""));
  });

  window.addEventListener("popstate", renderRoute);
  window.addEventListener("hashchange", function () {
    if (location.protocol === "file:") renderRoute();
  });

  function safeHttpsUrl(u) {
    if (typeof u !== "string") return "";
    try {
      const parsed = new URL(u);
      return parsed.protocol === "https:" ? parsed.href : "";
    } catch (_) {
      return "";
    }
  }

  function renderMirrorNotice() {
    const fallback = "Independent open-source read-only mirror provided as is, with no warranty, endorsement, or operator responsibility. All content is submitted independently on-chain.";
    const disclaimer = (CFG && CFG.disclaimer) ? String(CFG.disclaimer) : fallback;
    const srcHref = safeHttpsUrl(CFG && CFG.source_url);
    const linkHtml = srcHref
      ? ' <a href="' + esc(srcHref) + '" target="_blank" rel="noopener noreferrer">Open-source code (MIT)</a>'
      : "";
    if (noticeEl) {
      noticeEl.innerHTML = '<span>' + esc(disclaimer) + '</span><span>' + linkHtml + '</span>';
    }
    footerEl.innerHTML = esc((CFG && CFG.title) || "Forum") +
      " · Stateless read-only mirror · Content provided as is · MIT License · <a href=\"/llms.txt\">Agents (/llms.txt)</a>" +
      (srcHref ? (' · <a href="' + esc(srcHref) + '" target="_blank" rel="noopener noreferrer">Source</a>') : "");
  }

  async function boot() {
    try {
      const resp = await fetch("/forum.config.json", { credentials: "omit" });
      if (!resp.ok) throw new Error("Missing forum.config.json");
      CFG = await resp.json();
      applyTheme(CFG.theme);
      siteTitleEl.textContent = CFG.title || "Forum";
      siteTitleEl.setAttribute("data-nav", "1");
      siteSubEl.textContent = CFG.subtitle || "";
      document.title = CFG.title || "Forum";
      renderMirrorNotice();

      const rpcList = Array.isArray(CFG.rpc_urls) && CFG.rpc_urls.length > 0
        ? CFG.rpc_urls
        : (CFG.rpc_url ? [CFG.rpc_url] : []);
      if (rpcList.length === 0 || !CFG.root_program) {
        appEl.innerHTML = '<div class="box">Forum is not configured yet. Set rpc_urls and root_program in forum.config.json.</div>';
        return;
      }
      RPC = new ForumRpcClient(rpcList, CFG.cache_ttl_ms || 15000);
      SHARDS = await RPC.discoverShards(CFG.root_program, CFG.root_circle || "", CFG.max_shards_walk || 32);
      if (SHARDS.length === 0) {
        appEl.innerHTML = '<div class="box">Could not reach the configured forum shard.</div>';
        return;
      }
      ACTIVE_SHARD = SHARDS[SHARDS.length - 1];
      if (ACTIVE_SHARD.circle) {
        const onChainCfg = await RPC.circleJson(ACTIVE_SHARD.circle, "/forum.config.json");
        if (onChainCfg) {
          if (typeof onChainCfg.title === "string" && onChainCfg.title.trim()) {
            CFG.title = onChainCfg.title.trim().slice(0, 80);
            siteTitleEl.textContent = CFG.title;
          }
          if (typeof onChainCfg.subtitle === "string" && onChainCfg.subtitle.trim()) {
            CFG.subtitle = onChainCfg.subtitle.trim().slice(0, 120);
            siteSubEl.textContent = CFG.subtitle;
          }
          renderMirrorNotice();
        }
      }
      await renderRoute();
    } catch (_) {
      appEl.innerHTML = '<div class="box">Unable to initialize forum mirror. Check RPC connectivity and forum.config.json.</div>';
    }
  }

  boot();
})();
