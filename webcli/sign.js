(() => {
  'use strict';
  const $ = (id) => document.getElementById(id);
  const rawHash = decodeURIComponent((location.hash || '').replace(/^#/, ''));
  let targetOrigin = '';
  try {
    const u = new URL(rawHash);
    if (u.protocol === 'https:' || (u.protocol === 'http:' && (u.hostname === '127.0.0.1' || u.hostname === 'localhost'))) {
      targetOrigin = u.origin;
    }
  } catch (_) {}

  let walletAddr = '';
  let curReq = null;

  const setStatus = (msg, err = false) => {
    $('status').textContent = msg;
    $('status').classList.toggle('err', err);
  };
  const fmtOct = (raw) => {
    const s = BigInt(raw || 0).toString().padStart(7, '0');
    return (s.slice(0, -6) + '.' + s.slice(-6)).replace(/\.?0+$/, '') + ' OCT';
  };
  const reply = (obj) => {
    if (window.opener && targetOrigin) {
      window.opener.postMessage({ type: 'octra.webcli.reply', id: curReq?.id || '', ...obj }, targetOrigin);
    }
  };
  async function api(url, body) {
    const res = await fetch(url, body === undefined
      ? { method: 'GET' }
      : { method: 'POST', headers: { 'Content-Type': 'application/json' }, body: JSON.stringify(body) });
    const data = await res.json().catch(() => ({}));
    if (!res.ok || data.error) throw new Error(data.error || `http ${res.status}`);
    return data;
  }
  async function loadWallet() {
    const s = await api('/api/wallet/session');
    walletAddr = s.address || '';
    $('addr').textContent = walletAddr ? `${walletAddr.slice(0, 8)}..${walletAddr.slice(-4)}` : 'wallet locked';
    if (!walletAddr) throw new Error('unlock your wallet in the webcli tab first');
  }
  async function waitCircle(cid) {
    for (let i = 0; i < 28; i++) {
      await new Promise((r) => setTimeout(r, 2500));
      try {
        const info = await api(`/api/circle/info?circle_id=${encodeURIComponent(cid)}`);
        if (info && info.circle_id === cid) return info;
      } catch (_) {}
    }
    throw new Error('timed out waiting for circle deployment');
  }
  async function waitInit(cid) {
    for (let i = 0; i < 24; i++) {
      await new Promise((r) => setTimeout(r, 2500));
      try {
        const r = await api('/api/program/view', { circle_id: cid, method: 'get_meta', params: [] });
        const m = typeof r.result === 'string' ? JSON.parse(r.result) : r.result;
        if (m && m.initialized) return m;
      } catch (_) {}
    }
    throw new Error('timed out waiting for init confirmation');
  }

  function renderReq(req) {
    curReq = req;
    const p = req.payload || {};
    $('origin-row').textContent = `requesting site: ${targetOrigin}\nwallet: ${walletAddr || '(locked)'}\naction: ${req.action}`;
    const sum = $('summary');
    const pre = $('params');
    const needPin = req.action !== 'connect';
    $('pin-wrap').hidden = !needPin;
    sum.hidden = false;
    pre.hidden = true;
    if (req.action === 'connect') {
      sum.textContent = 'Share your active Octra address with this site.';
      $('btn-ok').textContent = 'connect wallet';
    } else if (req.action === 'circle_call') {
      sum.textContent = `circle: ${p.circle_id}\nmethod: ${p.method}\nvalue: ${fmtOct(p.amount_raw || '0')}\nfee: ${p.ou || '10000'} ou`;
      pre.hidden = false;
      pre.textContent = JSON.stringify(p.params || [], null, 2);
      $('btn-ok').textContent = 'sign & submit';
    } else if (req.action === 'launch_forum') {
      const modeLabel = p.sealed ? 'passphrase-sealed circle (OCRS1)' : (p.privacy_mode === 1 ? 'passphrase-encrypted private forum' : 'public forum');
      sum.textContent = `launch ${modeLabel}\ntitle: ${p.title}\ncategories: ${p.cats}\ndeploy fee: ${p.deploy_ou} ou + init + ui`;
      $('btn-ok').textContent = 'deploy forum';
    } else {
      setStatus(`unsupported action: ${req.action}`, true);
      return;
    }
    $('btn-ok').disabled = !walletAddr;
    if (needPin && walletAddr) $('pin').focus();
  }

  function b64ToBytes(b64) {
    return Uint8Array.from(atob(b64), (c) => c.charCodeAt(0));
  }
  function bytesToB64(bytes) {
    let bin = '';
    for (let i = 0; i < bytes.length; i += 0x8000) bin += String.fromCharCode(...bytes.subarray(i, i + 0x8000));
    return btoa(bin);
  }
  function assetOu(b64Len) {
    const raw = Math.ceil(b64Len / 4) * 3;
    for (const [lim, ou] of [[4096, 5000], [16384, 10000], [32768, 20000], [131072, 40000], [524288, 80000]]) {
      if (raw <= lim) return ou;
    }
    return 160000;
  }
  async function encryptSealed(circleId, keyId, passphrase, plainBytes, paddingClass) {
    const enc = new TextEncoder();
    const mat = await crypto.subtle.importKey('raw', enc.encode(passphrase), 'PBKDF2', false, ['deriveKey']);
    const aesKey = await crypto.subtle.deriveKey(
      { name: 'PBKDF2', salt: enc.encode(`octra:circle:sealed_read:v1:${circleId}:${keyId}`), iterations: 120000, hash: 'SHA-256' },
      mat, { name: 'AES-GCM', length: 256 }, false, ['encrypt']
    );
    const bare = new Uint8Array(4 + plainBytes.length);
    new DataView(bare.buffer).setUint32(0, plainBytes.length, false);
    bare.set(plainBytes, 4);
    const target = { '4k': 4096, '16k': 16384, '32k': 32768, '128k': 131072 }[paddingClass] || 0;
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

  async function execute() {
    if (!curReq) return;
    const req = structuredClone(curReq);
    $('btn-ok').disabled = true;
    try {
      await loadWallet();
      const p = req.payload || {};
      if (req.action === 'connect') {
        reply({ ok: true, address: walletAddr });
        window.close();
        return;
      }
      const pin = $('pin').value;
      if (!pin) {
        $('btn-ok').disabled = false;
        return setStatus('wallet PIN is required', true);
      }
      if (req.action === 'circle_call') {
        setStatus('submitting circle_call...');
        const r = await api('/api/program/call', {
          circle_id: p.circle_id, method: p.method, params: p.params || [],
          amount: String(p.amount_raw || '0'), ou: String(p.ou || '10000'), pin
        });
        reply({ ok: true, address: walletAddr, tx_hash: r.tx_hash || r.hash || '', result: r });
        window.close();
        return;
      }
      if (req.action === 'launch_forum') {
        setStatus('step 1/3: deploying wasm_v1 circle...');
        const dep = await api('/api/circle/deploy', {
          runtime: 'wasm_v1',
          privacy_class: p.sealed ? 'sealed' : 'public',
          browser_mode: p.sealed ? 'native_sealed' : 'gateway_allowed',
          resource_mode: p.sealed ? 'sealed_read' : 'public_resources',
          code_b64: p.code_b64,
          limits: { max_stable_bytes: '33554432', max_assets_bytes: '33554432', max_inline_value: '65536', max_wasm_bytes: '33554432' },
          ou: String(p.deploy_ou || '200000'), pin
        });
        const cid = dep.circle_id;
        setStatus(`step 1/3 deployed ${cid}, waiting for epoch...`);
        await waitCircle(cid);
        setStatus('step 2/3: initializing forum metadata...');
        const init = await api('/api/program/call', {
          circle_id: cid, method: 'init',
          params: [p.title, p.desc || '', p.cats || 'General', '', 1, Number(p.privacy_mode || 0), p.gated ? 1 : 0, p.salt || ''],
          amount: '0', ou: '10000', pin
        });
        const initMeta = await waitInit(cid);
        if (!initMeta?.initialized || initMeta.owner !== walletAddr) {
          throw new Error(`circle init ownership verification failed (owner=${initMeta?.owner || 'unknown'})`);
        }
        let uiTx = '';
        if (p.ui_plain_b64) {
          setStatus('step 3/3: uploading onchain circle UI...');
          const u = await api('/api/circle/asset_plain', {
            circle_id: cid, path: '/index.html', content_type: 'text/html',
            body_b64: p.ui_plain_b64, encoding: 'identity', ou: String(p.ui_ou || '10000'), pin
          });
          uiTx = u.tx_hash || u.hash || '';
        } else if (p.ui_sealed_spec) {
          setStatus('step 3/3: encrypting & uploading sealed UI...');
          const spec = p.ui_sealed_spec;
          const enc = await encryptSealed(cid, spec.key_id || 'k1', spec.passphrase, b64ToBytes(spec.plain_b64), spec.padding_class || '4k');
          const u = await api('/api/circle/asset_encrypted', {
            circle_id: cid, path: '/index.html', content_type: 'text/html',
            ciphertext_b64: enc.ciphertext_b64, key_id: spec.key_id || 'k1',
            plaintext_hash: enc.plaintext_hash, encoding: 'identity',
            padding_class: spec.padding_class || '4k', metadata_mode: 'reveal',
            ou: String(assetOu(enc.ciphertext_b64.length)), pin
          });
          uiTx = u.tx_hash || u.hash || '';
        }
        reply({ ok: true, address: walletAddr, circle_id: cid, deploy_tx: dep.tx_hash || '', init_tx: init.tx_hash || '', ui_tx: uiTx });
        window.close();
      }
    } catch (err) {
      setStatus(err.message || String(err), true);
      $('btn-ok').disabled = false;
    }
  }

  $('btn-ok').onclick = execute;
  $('pin').onkeydown = (e) => { if (e.key === 'Enter') execute(); };
  $('btn-cancel').onclick = () => { reply({ ok: false, error: 'rejected by user' }); window.close(); };

  window.addEventListener('message', (e) => {
    if (!targetOrigin || e.origin !== targetOrigin || e.source !== window.opener) return;
    if (curReq) return;
    if (e.data && e.data.type === 'octra.webcli.req') renderReq(structuredClone(e.data));
  });

  (async () => {
    if (!targetOrigin || !window.opener) {
      $('origin-row').textContent = 'This page is a local signer popup for Octra web apps.';
      $('btn-cancel').textContent = 'close';
      return;
    }
    try { await loadWallet(); } catch (err) { setStatus(err.message, true); }
    window.opener.postMessage({ type: 'octra.webcli.ready' }, targetOrigin);
  })();
})();
