(function () {
  const app = document.getElementById("app");
  const metaBadge = document.getElementById("meta-badge");
  const shardBanner = document.getElementById("shard-banner");
  const bridge = window.OctraCircle || null;
  let MANIFEST = null;
  let CFG = { title: "Forum", subtitle: "", unit: "OCT", unit_decimals: 6, rules: "" };
  const profiles = {};

  function esc(s) {
    return String(s == null ? "" : s).replace(/[&<>"']/g, (c) => ({ "&": "&amp;", "<": "&lt;", ">": "&gt;", '"': "&quot;", "'": "&#39;" }[c]));
  }
  function shortAddr(a) { return a && a.length > 18 ? a.slice(0, 10) + "..." + a.slice(-5) : (a || ""); }
  function fmtAmt(raw) {
    const scale = Math.pow(10, CFG.unit_decimals || 6);
    return (Number(raw || 0) / scale).toFixed(3) + " " + (CFG.unit || "OCT");
  }
  function rankOf(posts, rep, role) {
    if (String(role) === "5") return "Owner";
    if (String(role) === "4") return "Admin";
    if (String(role) === "3") return "Moderator";
    const p = Number(posts || 0), r = Number(rep || 0);
    if (p >= 50 || r >= 25) return "Veteran";
    if (p >= 15 || r >= 10) return "Senior Member";
    if (p >= 3 || r >= 2) return "Member";
    return "Newbie";
  }
  function safeMedia(p) {
    if (!p || !/^\/media\/[A-Za-z0-9._-]{1,80}$/.test(p) || p.includes("..")) return "";
    return p;
  }

  async function rpc(method, params) {
    if (bridge && typeof bridge.request === "function") {
      return await bridge.request(method, params);
    }
    const r = await fetch("/rpc", {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify({ jsonrpc: "2.0", id: 1, method, params })
    });
    const j = await r.json();
    if (j.error) throw new Error(j.error.message || "RPC error");
    return j.result;
  }

  async function view(fn, args) {
    const prog = MANIFEST && MANIFEST.program_address;
    if (!prog) return "";
    const r = await rpc("contract_call", [prog, fn, args || []]);
    return (r && typeof r === "object" && "result" in r) ? String(r.result || "") : String(r || "");
  }

  function hasBlockedHtml(s) {
    return /<\s*\/?\s*[a-zA-Z]/.test(String(s || ""));
  }

  async function exec(fn, args, amountRaw) {
    if (!bridge || typeof bridge.request !== "function") {
      alert("Open this Circle inside the client to sign transactions.");
      return;
    }
    for (const a of args || []) {
      if (typeof a === "string" && hasBlockedHtml(a)) {
        alert("HTML tags (such as <script> or <img>) are rejected by network transaction validation. Please remove angle-bracket tags before posting.");
        return;
      }
    }
    await bridge.request("octra_programExec", [{
      to: MANIFEST.program_address,
      method: fn,
      params: args,
      amount: String(amountRaw || 0)
    }]);
    render();
  }

  function navCircle(circleId) {
    if (!circleId) return;
    const uri = "oct://" + circleId + "/index.html";
    if (bridge && typeof bridge.navigate === "function") {
      bridge.navigate(uri);
    } else {
      alert("Open URI in client: " + uri);
    }
  }

  async function getProfile(addr) {
    if (profiles[addr]) return profiles[addr];
    const raw = await view("get_profile", [addr]);
    const p = (raw || "").split("|");
    let obj;
    if (p.length >= 9) {
      obj = { name: p[0] || shortAddr(addr), bio: p[1], payKey: p[2], role: p[p.length - 5], posts: p[p.length - 4], rep: p[p.length - 3], tips: p[p.length - 2] };
    } else if (p.length >= 6) {
      obj = { name: shortAddr(addr), bio: "", payKey: "", role: p[p.length - 5], posts: p[p.length - 4], rep: p[p.length - 3], tips: p[p.length - 2] };
    } else {
      obj = { name: shortAddr(addr), bio: "", payKey: "", role: "1", posts: "0", rep: "0", tips: "0" };
    }
    profiles[addr] = obj;
    return obj;
  }

  async function loadBoot() {
    if (!MANIFEST) {
      try {
        const [mResp, cResp] = await Promise.all([fetch("/manifest.json"), fetch("/forum.config.json")]);
        if (mResp.ok) MANIFEST = await mResp.json();
        if (cResp.ok) CFG = Object.assign(CFG, await cResp.json());
      } catch (_) {}
      document.getElementById("c-title").textContent = CFG.title || "Forum";
      document.getElementById("c-sub").textContent = CFG.subtitle || "";
      document.getElementById("c-footer").textContent = (CFG.title || "Forum") + " · " + (CFG.rules || "");
      document.title = CFG.title || "Forum";
    }
  }

  function renderPostRow(ttype, tid, seq, author, prof, epoch, body, media, votes, tips, archived) {
    const mediaHtml = media ? '<img class="post-media" src="' + esc(media) + '" alt="attachment">' : "";
    const actions = archived ? "" : (
      '<div class="post-actions">' +
      '<button class="btn act-vote" data-t="' + ttype + '" data-tid="' + tid + '" data-seq="' + seq + '" data-d="1">+1 Upvote</button>' +
      '<button class="btn act-vote" data-t="' + ttype + '" data-tid="' + tid + '" data-seq="' + seq + '" data-d="-1">-1 Downvote</button>' +
      '<button class="btn act-tip" data-t="' + ttype + '" data-tid="' + tid + '" data-seq="' + seq + '">Tip 0.1 ' + esc(CFG.unit) + '</button>' +
      '</div>'
    );
    return '<table class="post-table"><tr class="post-head"><td colspan="2">' +
      (ttype === 0 ? "OP" : "Reply #" + seq) + ' · Epoch ' + esc(epoch) +
      ' | Votes: <strong>' + esc(votes) + '</strong> · Tips: <strong>' + esc(fmtAmt(tips)) + '</strong></td></tr>' +
      '<tr><td class="post-author"><span class="uname">' + esc(prof.name) + '</span>' +
      '<div class="rank">' + esc(rankOf(prof.posts, prof.rep, prof.role)) + '</div>' +
      '<div>Posts: <strong>' + esc(prof.posts) + '</strong></div>' +
      '<div>Rep: <strong>' + esc(prof.rep) + '</strong></div>' +
      '<div>Tips: <strong>' + esc(fmtAmt(prof.tips)) + '</strong></div></td>' +
      '<td class="post-body-cell"><div class="post-text">' + esc(body) + '</div>' + mediaHtml + actions + '</td></tr></table>';
  }

  async function render() {
    await loadBoot();
    const [metaRaw, shardRaw] = await Promise.all([
      view("get_meta", []),
      view("get_shard", []).catch(() => "")
    ]);
    const m = (metaRaw || "").split("|");
    const sh = (shardRaw || "").split("|");
    const threadsN = Number(m[6] || 0);
    const postsN = Number(m[7] || 0);
    const catsN = Number(m[5] || 0);
    const archived = Number(m[10] || 0) !== 0;
    const shardIdx = Number(sh[0] || (MANIFEST && MANIFEST.shard_index) || 1);
    const prevCircle = sh[1] || (MANIFEST && MANIFEST.prev_circle) || "";
    const nextCircle = sh[3] || "";

    metaBadge.textContent = "Shard #" + shardIdx + " · " + threadsN + " topics · " + postsN + " replies";
    if (archived && nextCircle) {
      shardBanner.innerHTML = '<span>This shard (#' + shardIdx + ') is archived (read-only).</span>' +
        '<button class="btn primary" id="jump-next">Open Active Shard #' + (shardIdx + 1) + '</button>';
      shardBanner.classList.remove("hidden");
      document.getElementById("jump-next").onclick = () => navCircle(nextCircle);
    } else if (prevCircle) {
      shardBanner.innerHTML = '<span>Active Shard #' + shardIdx + '</span>' +
        '<button class="btn" id="jump-prev">Browse Archived Shard #' + Math.max(1, shardIdx - 1) + '</button>';
      shardBanner.classList.remove("hidden");
      document.getElementById("jump-prev").onclick = () => navCircle(prevCircle);
    } else {
      shardBanner.classList.add("hidden");
    }

    const hash = location.hash || "#/";
    if (hash === "#/profile") {
      app.innerHTML = '<div class="form-box"><strong>Update Profile</strong>' +
        '<input id="p-name" maxlength="32" placeholder="Display name">' +
        '<input id="p-bio" maxlength="200" placeholder="Short bio or signature">' +
        '<input id="p-key" maxlength="96" placeholder="Optional private payment key">' +
        '<button class="btn primary" id="p-save">Save Profile</button></div>';
      document.getElementById("p-save").onclick = () => exec("set_profile", [
        document.getElementById("p-name").value.trim(),
        document.getElementById("p-bio").value.trim(),
        document.getElementById("p-key").value.trim()
      ], 0);
      return;
    }

    if (hash === "#/new") {
      if (archived) {
        app.innerHTML = '<div class="box">This shard is archived. Open the next active shard to post.</div>';
        return;
      }
      let opts = "";
      for (let i = 1; i <= Math.min(32, catsN); i++) {
        const cr = await view("get_category", [i]);
        if (!cr) continue;
        const cp = cr.split("|");
        opts += '<option value="' + esc(cp[0]) + '">' + esc(cp[2] || ("Category " + i)) + '</option>';
      }
      app.innerHTML = '<div class="form-box"><strong>New Topic</strong>' +
        '<select id="n-cat">' + opts + '</select>' +
        '<input id="n-title" maxlength="140" placeholder="Topic title">' +
        '<input id="n-tags" maxlength="64" placeholder="Tags (comma-separated, optional)">' +
        '<textarea id="n-body" rows="5" placeholder="Write your post..."></textarea>' +
        '<input id="n-media" maxlength="128" placeholder="Optional media path (e.g. /media/banner.svg)">' +
        '<button class="btn primary" id="n-post">Publish Topic</button></div>';
      document.getElementById("n-post").onclick = () => exec("create_thread", [
        Number(document.getElementById("n-cat").value || 1),
        document.getElementById("n-tags").value.trim().replace(/\|/g, ""),
        document.getElementById("n-title").value.trim(),
        document.getElementById("n-body").value,
        document.getElementById("n-media").value.trim().replace(/\|/g, "")
      ], 0);
      return;
    }

    if (hash === "#/mod") {
      const modN = Number(m[9] || 0);
      let rows = "";
      for (let s = modN; s >= Math.max(1, modN - 20); s--) {
        const mr = await view("get_mod_log", [s]);
        if (mr) rows += '<tr><td class="mono">' + esc(mr) + '</td></tr>';
      }
      app.innerHTML = '<div class="cat-bar">Moderation Log</div><table class="board"><tbody>' +
        (rows || '<tr><td class="muted">No actions logged yet.</td></tr>') + '</tbody></table>';
      return;
    }

    if (hash.startsWith("#/t/")) {
      const tid = Number(hash.slice(4));
      const tRaw = await view("get_thread", [tid]);
      const p = (tRaw || "").split("|");
      if (p.length < 12) { app.innerHTML = '<div class="box">Topic not found.</div>'; return; }
      const replies = Number(p[p.length - 4] || 0);
      const prof = await getProfile(p[2]);
      let html = '<div class="cat-bar">Topic #' + tid + ': ' + esc(p[6]) + '</div>';
      html += renderPostRow(0, tid, 0, p[2], prof, p[3], p.slice(7, -4).join("|"), safeMedia(p[4]), p[p.length - 2], p[p.length - 1], archived);
      for (let seq = 1; seq <= Math.min(50, replies); seq++) {
        const pr = await view("get_post", [tid, seq]);
        const pp = (pr || "").split("|");
        if (pp.length < 8) continue;
        const pprof = await getProfile(pp[2]);
        html += renderPostRow(1, tid, seq, pp[2], pprof, pp[3], pp.slice(5, -2).join("|"), safeMedia(pp[4]), pp[pp.length - 2], pp[pp.length - 1], archived);
      }
      if (!archived) {
        html += '<div class="form-box"><strong>Quick Reply</strong>' +
          '<textarea id="r-body" rows="3" placeholder="Reply text..."></textarea>' +
          '<input id="r-media" maxlength="128" placeholder="Optional media path">' +
          '<button class="btn primary" id="r-send">Post Reply</button></div>';
      }
      app.innerHTML = html;
      const sendBtn = document.getElementById("r-send");
      if (sendBtn) {
        sendBtn.onclick = () => exec("create_reply", [tid, 0, document.getElementById("r-body").value, document.getElementById("r-media").value.trim()], 0);
      }
      document.querySelectorAll(".act-vote").forEach((b) => {
        b.onclick = () => exec("vote", [Number(b.dataset.t), Number(b.dataset.tid), Number(b.dataset.seq), Number(b.dataset.d)], 0);
      });
      document.querySelectorAll(".act-tip").forEach((b) => {
        b.onclick = () => exec("tip", [Number(b.dataset.t), Number(b.dataset.tid), Number(b.dataset.seq)], 100000);
      });
      return;
    }

    let html = '<div class="cat-bar">Board Topics</div><table class="board"><thead><tr><th>Topic</th><th>Author</th><th>Replies</th><th>Votes</th><th>Tips</th><th>Epoch</th></tr></thead><tbody>';
    for (let tid = threadsN; tid >= Math.max(1, threadsN - 25); tid--) {
      const tr = await view("get_thread", [tid]);
      const p = (tr || "").split("|");
      if (p.length < 12) continue;
      const mediaTag = safeMedia(p[4]) ? " [IMG]" : "";
      html += '<tr><td><a href="#/t/' + tid + '"><strong>' + esc(p[6]) + '</strong></a>' + mediaTag + '</td>' +
        '<td class="mono">' + esc(shortAddr(p[2])) + '</td><td>' + esc(p[p.length - 4]) + '</td>' +
        '<td>' + esc(p[p.length - 2]) + '</td><td>' + esc(fmtAmt(p[p.length - 1])) + '</td><td>' + esc(p[3]) + '</td></tr>';
    }
    html += '</tbody></table>';
    app.innerHTML = html;
  }

  window.addEventListener("hashchange", render);
  render();
})();
