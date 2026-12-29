export default function createPages({
  $, CIRCLE_RE, b58Encode, bytesToB64, effectiveAddr, esc, fetchBalance, flashBanner,
  formatInlineMd, isGen, lowerText, normMeta, normThread, num, openAccountModal, routeHref,
  rpcCall, sha256, shortAddr, st, stageCircleCall, str, submitSignedTx, unitLabel, utf8Len, view,
  waitTxConfirmed
}) {
  const FLAG_ST = ['open', 'resolved', 'dismissed'];

  const PAD_BYTES = { '4k': 4096, '16k': 16384, '32k': 32768, '128k': 131072 };

  function randHex(len) {
    const b = crypto.getRandomValues(new Uint8Array(len));
    return Array.from(b, (x) => x.toString(16).padStart(2, '0')).join('');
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

  let cadenceCache = { ts: 0, sec: null, sample: 0, head: 0 };

  async function fetchEpochCadence() {
    const now = Date.now();
    if (cadenceCache.sec && now - cadenceCache.ts < 60000) return cadenceCache;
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

  async function renderMod(route, gen) {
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

  async function renderAdmin(route, gen) {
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

  function renderFaq(route, gen) {
    const m = route.active.meta;
    const title = m.title || st.cfg.title || 'This Forum';
    const unit = unitLabel();
    const fmtCd = (ep, sec) => ep > 0 ? `${ep} epochs (≈ ${fmtDuration(ep * sec)})` : 'None';
    const initSec = cadenceCache.sec || 10;
    const customFaq = !st.customCircle && Array.isArray(st.cfg.faq) && st.cfg.faq.length ? st.cfg.faq : null;
    const items = customFaq || [
      {
        q: `what is ${title}?`,
        a: `${title} is an onchain community board running directly on the octra network. every topic, reply, vote, tip, uploaded image, moderation log entry, and encrypted account vault lives onchain inside linked octra circles with no central backend or database.`
      },
      {
        q: `how do i register an account, and why does it ask for 1 ${unit}?`,
        a: `1. click sign in / register and open register new account.\n2. pick a username (3-32 characters) and a strong unique passphrase (click generate for a 24-character random passphrase and save it in a password manager). your browser generates a dedicated forum wallet and encrypts it locally before storing it onchain.\n3. send at least 1 ${unit} from a self-custody wallet you control (never an exchange) to the generated forum address. once confirmed onchain, registration finishes automatically.\n4. the 1 ${unit} is not a fee paid to anyone: it stays 100% yours inside your forum wallet for tiny network fees and tips, and can be withdrawn back anytime.`
      },
      {
        q: `how does weight work, and how do i link a wallet?`,
        a: `weight signals public ${unit} holdings across the forum without ever connecting or sharing your main wallet's private key. your weight equals your forum wallet balance plus the live public ${unit} balance of your primary linked self-custody wallet. the wallet you send your initial 1 ${unit} registration transfer from is recorded permanently onchain so it never drops off as you post, and random transfers from other users cannot inject balances onto your profile. you can update or unlink your primary wallet anytime from your top-right account menu. never send from or withdraw to an exchange hot wallet.`
      },
      {
        q: `what is the difference between balance in the top right and weight in the forum?`,
        a: `the top-right account button shows your spendable forum balance. posts, the users directory and profiles show your combined weight. board and topic lists omit it.`
      },
      {
        q: `can i sign in from another device, and how should i keep my forum wallet safe?`,
        a: `yes. your account key is encrypted locally in your browser (V2: PBKDF2-SHA256 600k iterations + AES-256-GCM) and stored publicly onchain inside the forum circle, so you can sign in from any browser with your username and passphrase. because encrypted vaults are public forever onchain, always use a strong unique passphrase and keep only small spending amounts in your forum wallet for fees and tips, storing larger ${unit} balances in your linked self-custody wallet. changing your passphrase does not delete older vault ciphertexts from chain history. if a passphrase is ever exposed, withdraw funds to a brand-new account.`
      },
      {
        q: `how do upvotes, reputation, and tips work?`,
        a: `upvoting or downvoting another member updates the score directly underneath the post and adjusts that author's onchain reputation. tipping opens a confirmation dialog with the exact amount, recipient, and circle ID, then sends ${unit} atomically to the post author through the circle program (you cannot vote on or tip your own posts).`
      },
      {
        q: `how are images handled and what happens to my photo metadata?`,
        a: `you can attach or paste images directly into topics and replies. before uploading onchain, your browser re-encodes the image via HTML5 canvas, automatically stripping EXIF, GPS, camera, and timestamp metadata.`
      },
      {
        q: `how do roles, moderation, and linked circles work?`,
        a: `forum owners and admins can configure onchain posting limits, create boards, pin topics, promote moderators or admins, and ban abusive accounts. only the original author can edit a post. every moderation action is recorded permanently in the public moderation log. hiding posts is cosmetic in the UI since historical chain data remains on the ledger. when a circle nears its storage budget, the owner performs a two-phase rollover that migrates policies, roles, bans, and accounts to a new linked circle while older history stays readable in the circles tab.`
      }
    ];
    if (!customFaq && !st.customCircle && Array.isArray(st.cfg.faq_extra)) {
      items.splice(2, 0, ...st.cfg.faq_extra);
    }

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
    const wasmSha = st.ver?.wasm ? `<code>${esc(st.ver.wasm)}...</code>` : '';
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
          <li><strong>Owner vs. admin permissions:</strong> From <code>forum-wasm/2.8</code>, only the circle owner can change privacy gates (<code>set_gate</code>), grant or revoke role-2 admins, run staged rollover (<code>spawn_next</code> / <code>import_user</code> / <code>seal_next</code>), or <code>sweep</code> accidental direct transfers. Role-2 admins manage boards, posting policy (including <code>read_only</code> and cooldowns), the write allowlist, and moderators. Deployments still running <code>forum-wasm/2.7</code> also allow role-2 admins to call <code>set_gate</code> and promote role-2 admins. Tips pay post authors atomically, so the circle never custodies user funds.</li>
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

  return { '/admin': renderAdmin, '/mod': renderMod, '/faq': renderFaq, '/docs': renderDocs, '/launch': renderLaunch };
}
