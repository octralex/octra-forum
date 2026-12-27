(function (global) {
  const activeBlobUrls = [];

  function esc(s) {
    return String(s == null ? "" : s).replace(/[&<>"']/g, function (c) {
      return { "&": "&amp;", "<": "&lt;", ">": "&gt;", '"': "&quot;", "'": "&#39;" }[c];
    });
  }

  function shortAddr(addr) {
    const s = String(addr || "");
    return s.length > 18 ? s.slice(0, 10) + "..." + s.slice(-5) : s;
  }

  function fmtAmount(raw, unit, decimals) {
    const d = Number.isFinite(decimals) ? decimals : 6;
    const scale = Math.pow(10, d);
    const val = Number(raw || 0) / scale;
    return val.toFixed(3) + " " + (unit || "UNIT");
  }

  function rankTitle(posts, rep, role) {
    const r = String(role || "1");
    if (r === "5") return "Owner";
    if (r === "4") return "Admin";
    if (r === "3") return "Moderator";
    if (posts >= 50 || rep >= 25) return "Veteran";
    if (posts >= 15 || rep >= 10) return "Senior Member";
    if (posts >= 3 || rep >= 2) return "Member";
    return "Newbie";
  }

  function parseProfile(addr, raw) {
    const p = raw ? String(raw).split("|") : [];
    const pi = global.ForumRpc.parseIntSafe;
    let name = shortAddr(addr), bio = "", payKey = "", role = "1", posts = 0, rep = 0, tips = 0, ban = 0;
    if (p.length >= 9) {
      name = p[0] || shortAddr(addr);
      bio = p[1] || "";
      payKey = p[2] || "";
      role = p[p.length - 5];
      posts = pi(p[p.length - 4], 0);
      rep = pi(p[p.length - 3], 0);
      tips = pi(p[p.length - 2], 0);
      ban = pi(p[p.length - 1], 0);
    } else if (p.length >= 6) {
      role = p[p.length - 5];
      posts = pi(p[p.length - 4], 0);
      rep = pi(p[p.length - 3], 0);
      tips = pi(p[p.length - 2], 0);
      ban = pi(p[p.length - 1], 0);
    }
    return {
      address: addr,
      name,
      bio,
      payKey,
      role,
      rank: rankTitle(posts, rep, role),
      posts,
      rep,
      tips,
      ban
    };
  }

  function revokeMediaUrls() {
    while (activeBlobUrls.length > 0) {
      try {
        URL.revokeObjectURL(activeBlobUrls.pop());
      } catch (_) {}
    }
  }

  async function hydrateMediaImages(container, rpcClient, circleId) {
    const imgs = container.querySelectorAll("img[data-media-path]");
    for (const img of imgs) {
      const path = img.getAttribute("data-media-path") || "";
      const item = await rpcClient.mediaBytes(circleId, path);
      if (!item) {
        img.remove();
        continue;
      }
      const blob = new Blob([item.bytes], { type: item.mime });
      const url = URL.createObjectURL(blob);
      activeBlobUrls.push(url);
      img.src = url;
      img.removeAttribute("data-media-path");
    }
  }

  function renderPostbit(opts) {
    const {
      shard,
      cfg,
      ttype,
      tid,
      seq,
      author,
      epoch,
      body,
      media,
      votes,
      tips,
      parentSeq,
      profile,
      pubkey,
      shardPrefix
    } = opts;
    const payTarget = profile.payKey || pubkey;
    const label = (ttype === 0 ? "Topic OP" : "Reply #" + seq)
      + (parentSeq && parentSeq !== "0" ? " (in reply to #" + parentSeq + ")" : "");
    const repSign = profile.rep > 0 ? "+" + profile.rep : String(profile.rep);
    const voteSign = votes > 0 ? "+" + votes : String(votes);
    const unit = cfg.unit || "OCT";
    const dec = cfg.unit_decimals || 6;
    const mediaHtml = global.ForumRpc.isSafeMediaPath(media)
      ? '<img class="post-media" data-media-path="' + esc(media) + '" alt="On-chain attachment ' + esc(media) + '">'
      : "";
    const sigHtml = profile.bio ? '<div class="post-sig">' + esc(profile.bio) + '</div>' : "";
    const circleUri = shard.circle ? ("oct://" + shard.circle + "/index.html#/t/" + tid) : "";
    const tipCmd = "program_exec " + shard.program + " tip [" + ttype + "," + tid + "," + seq + "] amount=100000";
    const privPayCmd = payTarget
      ? ("op_type=stealth to=stealth recipient=" + author + " pubkey=" + payTarget)
      : ("op_type=stealth to=stealth recipient=" + author);
    const userHref = shardPrefix + "/u/" + encodeURIComponent(author);

    return (
      '<table class="post-table">' +
      '<tr class="post-head"><td colspan="2"><div class="post-head-flex">' +
      '<span><strong>' + esc(label) + '</strong> · Epoch ' + esc(epoch) + '</span>' +
      '<span>Votes: <strong>' + esc(voteSign) + '</strong> · Tips: <strong>' + esc(fmtAmount(tips, unit, dec)) + '</strong></span>' +
      '</div></td></tr>' +
      '<tr>' +
      '<td class="post-author">' +
      '<a class="uname" data-nav="1" href="' + esc(userHref) + '">' + esc(profile.name) + '</a>' +
      '<div class="rank">' + esc(profile.rank) + '</div>' +
      '<div class="stat">Posts: <strong>' + esc(profile.posts) + '</strong></div>' +
      '<div class="stat">Reputation: <strong>' + esc(repSign) + '</strong></div>' +
      '<div class="stat">Tips: <strong>' + esc(fmtAmount(profile.tips, unit, dec)) + '</strong></div>' +
      '<div class="addr">' + esc(shortAddr(author)) + '</div>' +
      '</td>' +
      '<td class="post-body-cell">' +
      '<div class="post-text">' + esc(body) + '</div>' +
      mediaHtml +
      sigHtml +
      '<div class="post-actions">' +
      (circleUri ? '<button type="button" class="btn" data-copy="' + esc(circleUri) + '" data-label="Client URI">Open / Vote in Client</button>' : "") +
      '<button type="button" class="btn" data-copy="' + esc(tipCmd) + '" data-label="Public Tip Command">Tip ' + esc(unit) + '</button>' +
      '<button type="button" class="btn" data-copy="' + esc(privPayCmd) + '" data-label="Private Payment Details">Private Tip</button>' +
      '</div>' +
      '</td></tr></table>'
    );
  }

  global.ForumRender = {
    esc,
    shortAddr,
    fmtAmount,
    rankTitle,
    parseProfile,
    revokeMediaUrls,
    hydrateMediaImages,
    renderPostbit
  };
})(window);
