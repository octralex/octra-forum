export default function createAccount({
  $, CIRCLE_RE, HANDLE_RE, b58Encode, b64ToBytes, bigStr, bytesToB64, clearStageBar,
  closeAccountModal, currentUsdPrice, esc, executeCircleCall, fetchBalance, fetchTxDetail,
  findAccount, flashBanner, fmtUnit, focusModalContent, importEd25519Key, isReservedName,
  lowerText, normalizeCase, num, parseUnitRaw, refreshAccountContext, refreshOraclePrice, render,
  renderAvatarHtml, resolveHolderInfo, routeHref, rpcCall, saveSession, sha256, shortAddr, st,
  stopRegPoll, str, submitSignedTx, unitLabel, updateHeaderButton, updateOracleDom,
  waitTxConfirmed, walkShards
}) {
  const SPKI_PREFIX = Uint8Array.from([0x30,0x2a,0x30,0x05,0x06,0x03,0x2b,0x65,0x70,0x03,0x21,0x00]);

  function pendingKey() { return `octra_forum_pending_reg_v3:${st.rootCircle}`; }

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

  async function deriveAddressFromPub(pub32) {
    const h = await sha256(pub32);
    return 'oct' + b58Encode(h).padStart(44, '1');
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

  return function drawAccount(initialTab) {
    const modal = $('wallet-modal');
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
        const holder = await resolveHolderInfo(st.account.address, true);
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
        if (refocus || !modal.contains(document.activeElement)) focusModalContent(modal);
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
      if (refocus || !modal.contains(document.activeElement)) focusModalContent(modal);
    };
    draw(true);
  };
}
