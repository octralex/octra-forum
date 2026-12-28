import { renderForumCard } from './_lib/og-card.js';

const CIRCLE_RE = /^oct[1-9A-HJ-NP-Za-km-z]{40,48}$/;
const MEDIA_ROUTE_RE = /^\/og\/media\/(oct[1-9A-HJ-NP-Za-km-z]{40,48})\/(\d+)\.(webp|png|jpg|jpeg|gif)$/;
const CARD_ROUTE_RE = /^\/og\/card(?:\/s\/(\d+))?\/(t\/(\d+)|c\/(\d+)|u\/(oct[1-9A-HJ-NP-Za-km-z]{40,48}))\.png$/;
const KV_MEDIA_RE = /^\/kv\/(\d+)$/;
const CRAWLER_RE = /bot|crawl|spider|slurp|telegram|twitter|discord|slack|whatsapp|facebookexternalhit|facebot|linkedin|vkshare|pinterest|skypeuripreview|embedly|iframely|opengraph|metainspector|applebot|cardyb|mastodon|synapse|reddit|viber|line\/|micromessenger|snapchat|notion|unfurl|preview|headless|curl|wget|httpie|python-requests|go-http-client/i;
const ROLE = ['member', 'moderator', 'admin'];
const MIME_TO_EXT = {
  'image/webp': 'webp',
  'image/png': 'png',
  'image/jpeg': 'jpg',
  'image/gif': 'gif'
};
const LOWER_TOKEN_RE = /((?:https?:\/\/|oct:\/\/)[^\s<>"')]+|\boct[1-9A-HJ-NP-Za-km-z]{30,52}\b|\boct[1-9A-HJ-NP-Za-km-z]{5,12}\.\.\.[1-9A-HJ-NP-Za-km-z]{4,8}\b|@[A-Za-z0-9_-]{3,32}\b|\b(?:0x)?[0-9a-fA-F]{16,}\b|[A-Za-z\u0400-\u04FF0-9]+)/g;
const ACRONYM_RE = /^(?:[A-Z\u0410-\u042F\u0401]{2,}|(?=[A-Z\u0410-\u042F\u04010-9]*[A-Z\u0410-\u042F\u0401])(?=[A-Z\u0410-\u042F\u04010-9]*[0-9])[A-Z\u0410-\u042F\u04010-9]{2,})$/;
const FORCE_LOWER = new Set(['OCTRA', 'PIN', 'LOCKED', 'HIDDEN', 'BANNED', 'UNENCRYPTED', 'ACTIVE', 'ARCHIVED', 'IMG', 'OP']);
const CONFUSABLE_MAP = {
  'а':'a','в':'b','е':'e','ё':'e','і':'i','ј':'j','к':'k','м':'m','н':'h','о':'o','р':'p','с':'c','т':'t','у':'y','х':'x','ѕ':'s',
  'А':'a','В':'b','Е':'e','Ё':'e','І':'i','Ј':'j','К':'k','М':'m','Н':'h','О':'o','Р':'p','С':'c','Т':'t','У':'y','Х':'x','Ѕ':'s',
  'α':'a','β':'b','ε':'e','ι':'i','κ':'k','ν':'v','ο':'o','ρ':'p','τ':'t','υ':'u','χ':'x',
  'Α':'a','Β':'b','Ε':'e','Ι':'i','Κ':'k','Ν':'v','Ο':'o','Ρ':'p','Τ':'t','Υ':'u','Χ':'x'
};
const CONFUSABLE_RE = new RegExp(`[${Object.keys(CONFUSABLE_MAP).join('')}]`, 'g');
const INVIS_RE = /[\u00ad\u034f\u200b-\u200f\u202a-\u202e\u2060-\u206f\ufeff]/g;

function foldConfusables(s) {
  return String(s || '')
    .replace(INVIS_RE, '')
    .replace(CONFUSABLE_RE, (ch) => CONFUSABLE_MAP[ch] || ch);
}

function handleCandidates(rawName) {
  const name = String(rawName || '').trim();
  const out = new Set();
  if (!name) return out;
  const folded = foldConfusables(name);
  const cleanFold = folded.replace(/[^a-zA-Z0-9_-]+/g, '');
  const leet = cleanFold.toLowerCase().replace(/0/g, 'o').replace(/1/g, 'l').replace(/3/g, 'e').replace(/4/g, 'a').replace(/5/g, 's').replace(/7/g, 't');
  const leetI = cleanFold.toLowerCase().replace(/0/g, 'o').replace(/1/g, 'i').replace(/3/g, 'e').replace(/4/g, 'a').replace(/5/g, 's').replace(/7/g, 't');
  for (const c of [name, folded, cleanFold, leet, leetI]) {
    if (c && /^[a-zA-Z0-9_-]{3,32}$/.test(c)) out.add(c.toLowerCase());
  }
  return out;
}

function lowerText(s) {
  return String(s ?? '').replace(LOWER_TOKEN_RE, (tok) => {
    if (tok.startsWith('http://') || tok.startsWith('https://') || tok.startsWith('oct://') || tok.startsWith('@')) return tok;
    if (/^oct[1-9A-HJ-NP-Za-km-z]{30,52}$/.test(tok) || /^oct[1-9A-HJ-NP-Za-km-z]{5,12}\.\.\.[1-9A-HJ-NP-Za-km-z]{4,8}$/.test(tok)) return tok;
    if (/^(?:0x)?[0-9a-fA-F]{16,}$/.test(tok)) return tok;
    if (FORCE_LOWER.has(tok)) return tok.toLowerCase();
    if (ACRONYM_RE.test(tok)) return tok;
    return tok.toLowerCase();
  });
}

const memMetaCache = new Map();
const memCardCache = new Map();
const memAcctCache = new Map();
const memRpcCache = new Map();
const RPC_ALLOWED_METHODS = new Set([
  'circle_view',
  'circle_asset',
  'octra_programCall',
  'octra_balance',
  'octra_account',
  'octra_transaction',
  'contract_receipt',
  'octra_submit',
  'octra_submitBatch',
  'octra_runtimeVersion',
  'octra_recommendedFee',
  'node_status',
  'epoch_summaries'
]);
const RPC_PASS_THROUGH = new Set(['octra_submit', 'octra_submitBatch', 'contract_receipt', 'octra_account', 'circle_asset']);

function putLru(map, key, val, ttlMs, maxEntries = 64) {
  if (map.size >= maxEntries) {
    const first = map.keys().next().value;
    if (first !== undefined) map.delete(first);
  }
  map.set(key, { exp: Date.now() + ttlMs, val });
}

function getLru(map, key) {
  const hit = map.get(key);
  if (!hit) return null;
  if (Date.now() > hit.exp) { map.delete(key); return null; }
  return hit.val;
}

function escAttr(s) {
  return String(s || '')
    .replace(/&/g, '&amp;')
    .replace(/"/g, '&quot;')
    .replace(/</g, '&lt;')
    .replace(/>/g, '&gt;');
}

function fnv8(s) {
  let h = 0x811c9dc5;
  const str = String(s || '');
  for (let i = 0; i < str.length; i++) {
    h ^= str.charCodeAt(i);
    h = Math.imul(h, 0x01000193) >>> 0;
  }
  return h.toString(16).padStart(8, '0');
}

function cleanText(s, maxLen = 160) {
  const flat = String(s || '').replace(/\s+/g, ' ').trim();
  if (flat.length <= maxLen) return flat;
  return flat.slice(0, Math.max(0, maxLen - 3)).trimEnd() + '...';
}

function stripMarkdown(raw) {
  return String(raw || '')
    .replace(/```[a-zA-Z0-9_+-]*[ \t]*\r?\n([\s\S]*?)```/g, (_, code) => ` ${String(code || '').replace(/\s+/g, ' ').trim()} `)
    .replace(/`([^`\n]+)`/g, '$1')
    .replace(/\[([^\]]+)\]\((https?:\/\/[^\s)]+)\)/g, '$1')
    .replace(/\*\*([^*\n]+)\*\*/g, '$1')
    .replace(/(^|[^*])\*([^*\n]+)\*/g, '$1$2')
    .replace(/^#{1,3}\s+/gm, '')
    .replace(/^>\s?/gm, '');
}

function shortAddr(addr) {
  const s = String(addr || '');
  return s.length > 16 ? `${s.slice(0, 9)}...${s.slice(-5)}` : s;
}

function isEncryptedText(s) {
  return typeof s === 'string' && (s.startsWith('E2E1:') || s.startsWith('E2E2:'));
}

function isPreviewClient(request, url) {
  if (url.searchParams.has('og')) return true;
  const ua = request.headers.get('user-agent') || '';
  if (CRAWLER_RE.test(ua)) return true;
  if (!request.headers.get('sec-fetch-dest') && !/mozilla\/5\.0/i.test(ua)) return true;
  return false;
}

function buildSecurityHeaders(cfg, extra = {}) {
  const urls = [...(Array.isArray(cfg?.rpc_urls) ? cfg.rpc_urls : []), ...(Array.isArray(cfg?.upstream_rpc_urls) ? cfg.upstream_rpc_urls : []), cfg?.rpc_url].filter(Boolean);
  const origins = new Set();
  for (const u of urls) {
    if (!/^https?:\/\//i.test(String(u))) continue;
    try { origins.add(new URL(u).origin); } catch (_) {}
  }
  const connectSrc = ["'self'", ...origins].join(' ');
  const csp = `default-src 'none'; script-src 'self'; style-src 'self'; img-src 'self' blob: data:; connect-src ${connectSrc}; object-src 'none'; base-uri 'none'; form-action 'self'; frame-ancestors 'none'; upgrade-insecure-requests`;
  return {
    'Content-Type': 'text/html; charset=utf-8',
    'Strict-Transport-Security': 'max-age=31536000; includeSubDomains',
    'X-Content-Type-Options': 'nosniff',
    'X-Frame-Options': 'DENY',
    'Referrer-Policy': 'no-referrer',
    'Permissions-Policy': 'camera=(), microphone=(), geolocation=(), payment=(), usb=()',
    'Cross-Origin-Opener-Policy': 'same-origin-allow-popups',
    'Cross-Origin-Resource-Policy': 'same-origin',
    'Content-Security-Policy': csp,
    'Vary': 'User-Agent',
    ...extra
  };
}

function setMetaTag(html, attr, key, val) {
  const re = new RegExp(`(<meta\\s+${attr}="${key}"\\s+content=")[^"]*(")`, 'i');
  const safe = escAttr(val);
  return html.replace(re, (_, a, b) => `${a}${safe}${b}`);
}

function removeMetaTag(html, attr, key) {
  const re = new RegExp(`\\n?[ \\t]*<meta\\s+${attr}="${key}"\\s+content="[^"]*">`, 'i');
  return html.replace(re, '');
}

function rewriteMeta(html, meta) {
  let out = html.replace(/<title>[^<]*<\/title>/i, () => `<title>${escAttr(meta.title)}</title>`);
  out = setMetaTag(out, 'name', 'description', meta.description);
  out = setMetaTag(out, 'property', 'og:type', meta.type || 'website');
  out = setMetaTag(out, 'property', 'og:site_name', meta.siteName);
  out = setMetaTag(out, 'property', 'og:title', meta.title);
  out = setMetaTag(out, 'property', 'og:description', meta.description);
  out = setMetaTag(out, 'property', 'og:url', meta.url);
  out = setMetaTag(out, 'property', 'og:image', meta.image);
  out = setMetaTag(out, 'property', 'og:image:type', meta.imageType || 'image/png');
  if (meta.imageWidth && meta.imageHeight) {
    out = setMetaTag(out, 'property', 'og:image:width', String(meta.imageWidth));
    out = setMetaTag(out, 'property', 'og:image:height', String(meta.imageHeight));
  } else {
    out = removeMetaTag(out, 'property', 'og:image:width');
    out = removeMetaTag(out, 'property', 'og:image:height');
  }
  out = setMetaTag(out, 'property', 'og:image:alt', meta.imageAlt || meta.title);
  out = setMetaTag(out, 'name', 'twitter:card', meta.card || 'summary_large_image');
  out = setMetaTag(out, 'name', 'twitter:title', meta.title);
  out = setMetaTag(out, 'name', 'twitter:description', meta.description);
  out = setMetaTag(out, 'name', 'twitter:image', meta.image);
  return out;
}

function getRpcTargets(cfg, env = null) {
  const out = [];
  const seen = new Set();
  const add = (u, token = '') => {
    const s = typeof u === 'string' ? u.trim() : '';
    if (!/^https?:\/\//i.test(s) || seen.has(s)) return;
    seen.add(s);
    out.push({ url: s, token: String(token || '') });
  };
  if (env && typeof env.FORUM_RPC_UPSTREAM === 'string' && env.FORUM_RPC_UPSTREAM.trim()) {
    add(env.FORUM_RPC_UPSTREAM, env.FORUM_RPC_TOKEN || '');
  }
  const ups = Array.isArray(cfg?.upstream_rpc_urls) ? cfg.upstream_rpc_urls : [];
  for (const u of ups) add(u, '');
  const list = Array.isArray(cfg?.rpc_urls) ? cfg.rpc_urls : [];
  for (const u of list) add(u, '');
  if (cfg?.rpc_url) add(cfg.rpc_url, '');
  return out;
}

async function rpcPostUpstream(targets, payload, opts = {}) {
  const isSubmit = opts.isSubmit === true;
  const timeoutMs = opts.timeoutMs || (isSubmit ? 12000 : 3500);
  const seq = [];
  if (targets.length === 1) {
    const n = isSubmit ? 1 : 3;
    for (let i = 0; i < n; i++) seq.push(targets[0]);
  } else if (isSubmit) {
    seq.push(...targets);
  } else {
    seq.push(targets[0], targets[0], targets[1], targets[0]);
  }
  const maxAttempts = seq.length;
  let lastErr = null;
  for (let i = 0; i < maxAttempts; i++) {
    const target = seq[i];
    const ctrl = new AbortController();
    const timer = setTimeout(() => ctrl.abort(), timeoutMs);
    const headers = { 'Content-Type': 'application/json' };
    if (target.token) headers['X-RPC-Token'] = target.token;
    try {
      const res = await fetch(target.url, {
        method: 'POST',
        headers,
        body: payload,
        signal: ctrl.signal
      });
      if (isSubmit) {
        if (res.status === 502 || res.status === 503 || res.status === 504) {
          lastErr = { code: -32000, message: `upstream http ${res.status}` };
          continue;
        }
        const data = await res.json().catch(() => null);
        if (data && typeof data === 'object') return { ok: true, data };
        return { ok: false, error: { code: -32000, message: `upstream http ${res.status}` } };
      }
      if (!res.ok) {
        lastErr = { code: -32000, message: `upstream http ${res.status}` };
        if (i + 1 < maxAttempts) await new Promise((r) => setTimeout(r, 180 * (i + 1) + Math.floor(Math.random() * 100)));
        continue;
      }
      const data = await res.json();
      if (data?.error) {
        if ((data.error.code === -32005 || data.error.code === -32012) && i + 1 < maxAttempts) {
          lastErr = data.error;
          await new Promise((r) => setTimeout(r, 200 * (i + 1) + Math.floor(Math.random() * 120)));
          continue;
        }
        return { ok: true, data };
      }
      return { ok: true, data };
    } catch (err) {
      lastErr = { code: -32000, message: err?.name === 'AbortError' ? 'rpc timeout' : 'rpc unavailable' };
      if (isSubmit && err?.name === 'AbortError') break;
      if (i + 1 < maxAttempts) await new Promise((r) => setTimeout(r, 180 * (i + 1) + Math.floor(Math.random() * 100)));
    } finally {
      clearTimeout(timer);
    }
  }
  return { ok: false, error: lastErr || { code: -32000, message: 'rpc unavailable' } };
}

async function rpcViewRaw(targets, circle, method, params = [], timeoutMs = 3000) {
  if (!targets.length || !CIRCLE_RE.test(circle)) return null;
  const payload = JSON.stringify({ jsonrpc: '2.0', id: 1, method: 'circle_view', params: [circle, method, params] });
  const r = await rpcPostUpstream(targets, payload, { timeoutMs });
  if (!r.ok || !r.data || r.data.error) return null;
  const res = r.data.result;
  return res && typeof res === 'object' && 'result' in res ? res.result : res;
}

async function sha256Hex(text) {
  const buf = await crypto.subtle.digest('SHA-256', new TextEncoder().encode(text));
  return Array.from(new Uint8Array(buf), (b) => b.toString(16).padStart(2, '0')).join('');
}

function rpcCacheTtlSec(method, params, result) {
  if (RPC_PASS_THROUGH.has(method)) return 0;
  if (method === 'circle_view') {
    const sub = Array.isArray(params) ? String(params[1] || '') : '';
    if (sub === 'get_media') return 3600;
    if (sub === 'get_account') return 60;
    return 4;
  }
  if (method === 'octra_transaction') {
    return result && result.status === 'confirmed' ? 3600 : 0;
  }
  if (method === 'octra_runtimeVersion') return 300;
  if (method === 'octra_recommendedFee') return 30;
  if (method === 'node_status' || method === 'epoch_summaries') return 6;
  if (method === 'octra_balance') return 15;
  if (method === 'octra_programCall') {
    return result && typeof result === 'object' && /^\d+$/.test(String(result.result ?? '')) ? 60 : 0;
  }
  return 0;
}

function rpcJsonResponse(bodyObj, cacheStatus = 'BYPASS', status = 200, fetchedAt = 0) {
  const headers = {
    'Content-Type': 'application/json; charset=utf-8',
    'Cache-Control': 'no-store',
    'X-Content-Type-Options': 'nosniff',
    'X-RPC-Cache': cacheStatus
  };
  if (fetchedAt > 0) headers['X-RPC-Fetched'] = String(fetchedAt);
  return new Response(JSON.stringify(bodyObj), { status, headers });
}

async function handleRpcProxy(context, url) {
  const { request, env } = context;
  if (request.method !== 'POST') {
    return rpcJsonResponse({ jsonrpc: '2.0', id: null, error: { code: -32600, message: 'POST required' } }, 'BYPASS', 405);
  }
  const rawBody = await request.text();
  if (!rawBody || rawBody.length > 131072) {
    return rpcJsonResponse({ jsonrpc: '2.0', id: null, error: { code: -32600, message: 'invalid request size' } }, 'BYPASS', 413);
  }
  let reqObj;
  try { reqObj = JSON.parse(rawBody); } catch (_) {
    return rpcJsonResponse({ jsonrpc: '2.0', id: null, error: { code: -32700, message: 'parse error' } }, 'BYPASS', 400);
  }
  const method = typeof reqObj?.method === 'string' ? reqObj.method : '';
  const params = Array.isArray(reqObj?.params) ? reqObj.params : [];
  const reqId = reqObj?.id ?? 1;
  if (!RPC_ALLOWED_METHODS.has(method)) {
    return rpcJsonResponse({ jsonrpc: '2.0', id: reqId, error: { code: -32601, message: 'method not allowed' } }, 'BYPASS', 403);
  }

  const cfg = await loadAssetJson(env, url.origin, '/forum.config.json') || {};
  if (method === 'octra_programCall') {
    const oracle = cfg.price_oracle && typeof cfg.price_oracle === 'object' ? cfg.price_oracle : null;
    const oracleAddr = typeof oracle?.program === 'string' ? oracle.program : '';
    const reqProg = typeof params[0] === 'string' ? params[0] : '';
    const reqFn = typeof params[1] === 'string' ? params[1] : '';
    if (!oracleAddr || !CIRCLE_RE.test(oracleAddr) || reqProg !== oracleAddr || reqFn !== 'get_price') {
      return rpcJsonResponse({ jsonrpc: '2.0', id: reqId, error: { code: -32601, message: 'method not allowed' } }, 'BYPASS', 403);
    }
  }
  const targets = getRpcTargets(cfg, env);
  if (!targets.length) {
    return rpcJsonResponse({ jsonrpc: '2.0', id: reqId, error: { code: -32000, message: 'no upstream RPC configured' } }, 'BYPASS', 503);
  }

  const isSubmit = method === 'octra_submit' || method === 'octra_submitBatch';
  const fresh = request.headers.get('x-fresh') === '1';
  const cacheableReq = !RPC_PASS_THROUGH.has(method) && !(fresh && method !== 'octra_transaction' && !(method === 'circle_view' && params[1] === 'get_media'));
  const cache = typeof caches !== 'undefined' ? caches.default : null;
  let memKey = '';
  let edgeKey = null;
  let staleEntry = null;

  if (!RPC_PASS_THROUGH.has(method)) {
    const dig = await sha256Hex(JSON.stringify([method, params]));
    memKey = `rpc:${method}:${dig}`;
    edgeKey = cache ? new Request(`${url.origin}/__rpc_v1/${method}/${dig}`, { method: 'GET' }) : null;
    const rawMem = memRpcCache.get(memKey);
    if (rawMem) {
      const now = Date.now();
      if (cacheableReq && now < rawMem.exp) {
        if (rawMem.error) {
          return rpcJsonResponse({ jsonrpc: '2.0', id: reqId, error: rawMem.error }, 'HIT-MEM-ERR', 200, rawMem.fetchedAt || 0);
        }
        return rpcJsonResponse({ jsonrpc: '2.0', id: reqId, result: rawMem.result }, 'HIT-MEM', 200, rawMem.fetchedAt || 0);
      }
      if (!rawMem.error && now < rawMem.staleExp) staleEntry = rawMem;
    }
    if (cacheableReq && cache && edgeKey) {
      const edgeHit = await cache.match(edgeKey);
      if (edgeHit) {
        try {
          const parsed = await edgeHit.json();
          if (parsed && 'result' in parsed) {
            const ttl = rpcCacheTtlSec(method, params, parsed.result);
            const now = Date.now();
            const fAt = Number(parsed.fetchedAt || 0) || now;
            if (ttl > 0) {
              const remMs = Math.max(500, (ttl * 1000) - Math.max(0, now - fAt));
              if (memRpcCache.size >= 256) {
                const first = memRpcCache.keys().next().value;
                if (first !== undefined) memRpcCache.delete(first);
              }
              memRpcCache.set(memKey, { exp: now + remMs, staleExp: now + Math.max(ttl, 60) * 1000, fetchedAt: fAt, result: parsed.result });
            }
            return rpcJsonResponse({ jsonrpc: '2.0', id: reqId, result: parsed.result }, 'HIT-EDGE', 200, fAt);
          }
        } catch (_) {}
      }
    }
  }

  const fwdBody = JSON.stringify({ jsonrpc: '2.0', id: 1, method, params });
  const up = await rpcPostUpstream(targets, fwdBody, { isSubmit, timeoutMs: isSubmit ? 12000 : 4500 });
  if (!up.ok) {
    if (!fresh && staleEntry) return rpcJsonResponse({ jsonrpc: '2.0', id: reqId, result: staleEntry.result }, 'STALE', 200, staleEntry.fetchedAt || 0);
    return rpcJsonResponse({ jsonrpc: '2.0', id: reqId, error: up.error }, 'ERR', 502);
  }
  const data = up.data;
  if (data.error) {
    if (!fresh && staleEntry && (data.error.code === -32005 || data.error.code === -32012)) {
      return rpcJsonResponse({ jsonrpc: '2.0', id: reqId, result: staleEntry.result }, 'STALE', 200, staleEntry.fetchedAt || 0);
    }
    if (method === 'octra_programCall' && data.error.code === -32000 && memKey) {
      const now = Date.now();
      if (memRpcCache.size >= 256) {
        const first = memRpcCache.keys().next().value;
        if (first !== undefined) memRpcCache.delete(first);
      }
      memRpcCache.set(memKey, { exp: now + 15000, staleExp: 0, fetchedAt: now, error: data.error });
    }
    return rpcJsonResponse({ jsonrpc: '2.0', id: reqId, error: data.error }, 'MISS-ERR');
  }

  const now = Date.now();
  const ttl = rpcCacheTtlSec(method, params, data.result);
  if (ttl > 0 && memKey) {
    if (memRpcCache.size >= 256) {
      const first = memRpcCache.keys().next().value;
      if (first !== undefined) memRpcCache.delete(first);
    }
    memRpcCache.set(memKey, { exp: now + ttl * 1000, staleExp: now + Math.max(ttl, 60) * 1000, fetchedAt: now, result: data.result });
    if (cache && edgeKey) {
      const putRes = new Response(JSON.stringify({ result: data.result, fetchedAt: now }), {
        status: 200,
        headers: { 'Content-Type': 'application/json', 'Cache-Control': `public, max-age=${ttl}` }
      });
      const p = cache.put(edgeKey, putRes);
      if (typeof context.waitUntil === 'function') context.waitUntil(p);
      else await p.catch(() => {});
    }
  }
  return rpcJsonResponse({ jsonrpc: '2.0', id: reqId, result: data.result }, 'MISS', 200, now);
}

async function rpcViewJson(rpcUrls, circle, method, params = [], timeoutMs = 3000) {
  const raw = await rpcViewRaw(rpcUrls, circle, method, params, timeoutMs);
  if (raw == null) return null;
  if (typeof raw === 'string') {
    try { return JSON.parse(raw); } catch (_) { return null; }
  }
  return typeof raw === 'object' ? raw : null;
}

async function getCircleMeta(rpcUrls, circle, origin, bypass = false) {
  const cacheKeyStr = `meta:${circle}`;
  if (!bypass) {
    const mem = getLru(memMetaCache, cacheKeyStr);
    if (mem) return mem;
  }
  const cache = typeof caches !== 'undefined' ? caches.default : null;
  const edgeKey = cache ? new Request(`${origin}/__og_meta_v1/${circle}`, { method: 'GET' }) : null;
  if (cache && edgeKey && !bypass) {
    const hit = await cache.match(edgeKey);
    if (hit) {
      try {
        const parsed = await hit.json();
        if (parsed && typeof parsed === 'object') {
          putLru(memMetaCache, cacheKeyStr, parsed, 60000);
          return parsed;
        }
      } catch (_) {}
    }
  }
  const meta = await rpcViewJson(rpcUrls, circle, 'get_meta', [], 3000);
  if (meta && typeof meta === 'object') {
    putLru(memMetaCache, cacheKeyStr, meta, 60000);
    if (cache && edgeKey) {
      await cache.put(edgeKey, new Response(JSON.stringify(meta), {
        status: 200,
        headers: { 'Content-Type': 'application/json', 'Cache-Control': 'public, max-age=60' }
      })).catch(() => {});
    }
  }
  return meta;
}

async function walkShards(rpcUrls, cfg, origin, stopCircle = '', bypass = false) {
  const root = String(cfg?.root_circle || '').trim();
  if (!CIRCLE_RE.test(root)) return [];
  const maxHops = Math.min(64, Math.max(1, Number(cfg?.max_shards_walk) || 64));
  const out = [];
  const seen = new Set();
  let cur = root;
  for (let i = 0; i < maxHops && cur && !seen.has(cur); i++) {
    seen.add(cur);
    const meta = await getCircleMeta(rpcUrls, cur, origin, bypass);
    if (!meta || typeof meta !== 'object') break;
    const entry = { index: Number(meta.shard_index) || (i + 1), circle: cur, meta };
    out.push(entry);
    if (stopCircle && cur === stopCircle) break;
    const next = typeof meta.next_circle === 'string' ? meta.next_circle : '';
    cur = CIRCLE_RE.test(next) ? next : '';
  }
  return out;
}

async function resolveCanonicalAuthor(rpcUrls, circle, addr, rawName) {
  if (!CIRCLE_RE.test(addr || '')) return rawName ? `@${cleanText(rawName, 32)}` : '';
  const cKey = `acct:${circle}:${addr}`;
  let acc = getLru(memAcctCache, cKey);
  if (acc === null) {
    acc = await rpcViewJson(rpcUrls, circle, 'get_account', [addr], 2000);
    if (acc && typeof acc === 'object') putLru(memAcctCache, cKey, acc, 60000, 128);
  }
  if (acc && acc.exists && typeof acc.handle === 'string' && acc.handle.trim()) {
    return `@${cleanText(acc.handle.trim(), 32)}`;
  }
  const clean = cleanText(rawName, 32);
  if (clean) {
    for (const cand of handleCandidates(clean)) {
      const hKey = `handle:${circle}:${cand}`;
      let hAcc = getLru(memAcctCache, hKey);
      if (hAcc === null) {
        hAcc = await rpcViewJson(rpcUrls, circle, 'get_account', [cand], 2000);
        if (hAcc && typeof hAcc === 'object') putLru(memAcctCache, hKey, hAcc, 60000, 128);
      }
      if (hAcc && hAcc.exists && hAcc.poster && hAcc.poster !== addr) {
        return shortAddr(addr);
      }
    }
  }
  return clean ? clean : shortAddr(addr);
}

async function resolveShardAndPayload(rpcUrls, cfg, origin, shardIdx, kind, arg, bypass = false) {
  const shards = await walkShards(rpcUrls, cfg, origin, '', bypass);
  if (!shards.length) return { active: null, data: null };
  const tip = shards[shards.length - 1];
  const active = shardIdx ? (shards.find((s) => s.index === shardIdx) || tip) : tip;
  let data = null;
  if (kind === 't') {
    data = await rpcViewJson(rpcUrls, active.circle, 'get_thread', [arg], 3500);
    if (data && typeof data === 'object' && CIRCLE_RE.test(data.author || '')) {
      data.canonical_author = await resolveCanonicalAuthor(rpcUrls, active.circle, data.author, data.author_name);
    }
  }
  if (kind === 'u') {
    data = await rpcViewJson(rpcUrls, active.circle, 'get_user', [arg], 3500);
    if (data && typeof data === 'object' && data.exists) {
      data.canonical_author = await resolveCanonicalAuthor(rpcUrls, active.circle, arg, data.name);
    }
  }
  return { active, data };
}

function b64ToBytes(b64) {
  const bin = atob(b64);
  const out = new Uint8Array(bin.length);
  for (let i = 0; i < bin.length; i++) out[i] = bin.charCodeAt(i);
  return out;
}

function parseOnchainMedia(raw) {
  if (typeof raw !== 'string') return null;
  const nl = raw.indexOf('\n');
  if (nl < 1) return null;
  const ct = raw.slice(0, nl).trim().toLowerCase();
  const ext = MIME_TO_EXT[ct];
  if (!ext) return null;
  return { ct, ext, b64: raw.slice(nl + 1).trim() };
}

async function loadAssetJson(env, origin, assetPath) {
  const res = await env.ASSETS.fetch(new Request(`${origin}${assetPath}`, { method: 'GET' }));
  if (!res.ok) return null;
  try { return await res.json(); } catch (_) { return null; }
}

function buildCardOpts(kind, arg, active, data, cfg, host) {
  const siteTitle = lowerText(String(cfg?.title || 'forum').trim());
  const siteDesc = lowerText(String(cfg?.description || cfg?.subtitle || '').trim());
  const m = active?.meta || {};
  const cats = Array.isArray(m.categories) && m.categories.length ? m.categories : ['general'];
  const pmode = Number(m.privacy_mode) || 0;
  const forumName = lowerText(String(m.title || siteTitle).trim());
  const lowHost = String(host || '').toLowerCase();

  if (kind === 't' && data && typeof data === 'object') {
    if (pmode === 1 || isEncryptedText(data.title) || isEncryptedText(data.body)) {
      return {
        siteName: forumName,
        tag: 'encrypted',
        title: 'encrypted topic',
        excerpt: `passphrase-encrypted discussion on ${forumName}.`,
        author: '',
        metaItems: [`#${arg}`, shortAddr(active.circle)],
        host: lowHost
      };
    }
    if (data.hidden) {
      return {
        siteName: forumName,
        tag: '',
        title: `topic #${arg}`,
        excerpt: siteDesc,
        author: '',
        metaItems: [shortAddr(active.circle)],
        host: lowHost
      };
    }
    const board = lowerText(cleanText(cats[Number(data.cat) || 0] || 'general', 36));
    const author = data.canonical_author || (data.author_name ? `@${cleanText(data.author_name, 32)}` : shortAddr(data.author));
    const created = Math.max(0, Number(data.created) || 0);
    const items = [`#${arg}`];
    if (created) items.push(`epoch ${created}`);
    items.push(shortAddr(active.circle));
    return {
      siteName: forumName,
      tag: board,
      title: lowerText(cleanText(data.title || `topic #${arg}`, 160)),
      excerpt: lowerText(cleanText(stripMarkdown(data.body), 200)),
      author,
      metaItems: items,
      host: lowHost
    };
  }

  if (kind === 'c') {
    const bName = lowerText(cleanText(cats[arg] || `board #${arg}`, 60));
    const tc = Math.max(0, Number(m.thread_count) || 0);
    const pc = Math.max(0, Number(m.post_count) || 0);
    return {
      siteName: forumName,
      tag: 'board',
      title: bName,
      excerpt: `community discussions in ${bName}.`,
      author: '',
      metaItems: [`${tc} topics`, `${pc} replies`, shortAddr(active.circle)],
      host: lowHost
    };
  }

  if (kind === 'u') {
    const exists = Boolean(data && data.exists);
    const uname = exists ? (data.canonical_author || (data.name ? `@${cleanText(data.name, 32)}` : shortAddr(arg))) : shortAddr(arg);
    const role = exists ? (ROLE[Math.max(0, Math.min(2, Number(data.role) || 0))] || 'member') : 'profile';
    const posts = exists ? Math.max(0, Number(data.posts) || 0) : 0;
    const rep = exists ? (Number(data.rep) || 0) : 0;
    const bio = exists ? lowerText(cleanText(data.bio, 180)) : '';
    return {
      siteName: forumName,
      tag: role,
      title: uname,
      excerpt: bio || `member profile on ${forumName}.`,
      author: '',
      metaItems: exists ? [`${posts} posts`, `rep ${rep}`, shortAddr(arg)] : [shortAddr(arg)],
      host: lowHost
    };
  }

  return null;
}

function cardResponseHeaders(byteLen, cacheable) {
  return {
    'Content-Type': 'image/png',
    'Content-Length': String(byteLen),
    'X-Content-Type-Options': 'nosniff',
    'Content-Security-Policy': "default-src 'none'",
    'Cross-Origin-Resource-Policy': 'cross-origin',
    'Cache-Control': cacheable ? 'public, max-age=300' : 'no-store'
  };
}

async function prewarmCardCache(context, cardUrl, cardOpts) {
  const png = await renderForumCard(cardOpts);
  putLru(memCardCache, cardUrl, png, 300000);
  const cache = typeof caches !== 'undefined' ? caches.default : null;
  if (cache) {
    const res = new Response(png, { status: 200, headers: cardResponseHeaders(png.length, true) });
    const p = cache.put(new Request(cardUrl, { method: 'GET' }), res);
    if (typeof context.waitUntil === 'function') context.waitUntil(p);
    else await p.catch(() => {});
  }
}

async function handleMediaProxy(context, url, m) {
  const [, circle, idStr, reqExt] = m;
  const kvId = Number(idStr);
  if (!Number.isSafeInteger(kvId) || kvId < 1) return new Response('Not found', { status: 404 });

  const cache = typeof caches !== 'undefined' ? caches.default : null;
  const cacheKey = new Request(`${url.origin}${url.pathname}`, { method: 'GET' });
  if (cache) {
    const cached = await cache.match(cacheKey);
    if (cached) return context.request.method === 'HEAD' ? new Response(null, { status: cached.status, headers: cached.headers }) : cached;
  }

  const cfg = await loadAssetJson(context.env, url.origin, '/forum.config.json');
  const rpcUrls = getRpcTargets(cfg, context.env);
  const shards = await walkShards(rpcUrls, cfg, url.origin, circle);
  const found = shards.find((s) => s.circle === circle);
  if (!found || Number(found.meta?.privacy_mode) === 1) {
    return new Response('Not found', { status: 404 });
  }

  const raw = await rpcViewRaw(rpcUrls, circle, 'get_media', [kvId], 3000);
  const parsed = parseOnchainMedia(raw);
  if (!parsed) return new Response('Not found', { status: 404 });
  const normReqExt = reqExt === 'jpeg' ? 'jpg' : reqExt;
  if (normReqExt !== parsed.ext) return new Response('Not found', { status: 404 });

  let bytes;
  try { bytes = b64ToBytes(parsed.b64); } catch (_) { return new Response('Not found', { status: 404 }); }
  if (!bytes.length || bytes.length > 128 * 1024) return new Response('Not found', { status: 404 });

  const headers = {
    'Content-Type': parsed.ct,
    'Content-Length': String(bytes.length),
    'X-Content-Type-Options': 'nosniff',
    'Content-Security-Policy': "default-src 'none'",
    'Cross-Origin-Resource-Policy': 'cross-origin',
    'Cache-Control': 'public, max-age=3600'
  };
  const res = new Response(bytes, { status: 200, headers });
  if (cache && typeof context.waitUntil === 'function') {
    context.waitUntil(cache.put(cacheKey, res.clone()));
  }
  return context.request.method === 'HEAD' ? new Response(null, { status: 200, headers }) : res;
}

async function handleDynamicCard(context, url, cm) {
  const shardIdx = cm[1] ? Number(cm[1]) : null;
  const tid = cm[3] ? Number(cm[3]) : null;
  const cat = cm[4] !== undefined ? Number(cm[4]) : null;
  const addr = cm[5] || '';
  const kind = tid !== null ? 't' : (cat !== null ? 'c' : 'u');
  const arg = tid !== null ? tid : (cat !== null ? cat : addr);

  const bypassCache = url.searchParams.has('og');
  const verTag = url.searchParams.get('v') || '0';
  const cacheUrl = `${url.origin}${url.pathname}?v=${encodeURIComponent(verTag)}`;

  if (!bypassCache) {
    const memPng = getLru(memCardCache, cacheUrl);
    if (memPng) {
      const headers = cardResponseHeaders(memPng.length, true);
      return context.request.method === 'HEAD'
        ? new Response(null, { status: 200, headers })
        : new Response(memPng, { status: 200, headers });
    }
  }

  const cache = typeof caches !== 'undefined' ? caches.default : null;
  const cacheKey = new Request(cacheUrl, { method: 'GET' });
  if (cache && !bypassCache) {
    const cached = await cache.match(cacheKey);
    if (cached) return context.request.method === 'HEAD' ? new Response(null, { status: cached.status, headers: cached.headers }) : cached;
  }

  const cfg = await loadAssetJson(context.env, url.origin, '/forum.config.json') || {};
  const origin = String(cfg.site_url || url.origin).replace(/\/+$/, '');
  let host = url.host;
  try { host = new URL(origin).host; } catch (_) {}
  const rpcUrls = getRpcTargets(cfg, context.env);

  const { active, data } = await resolveShardAndPayload(rpcUrls, cfg, url.origin, shardIdx, kind, arg, false);
  const cardOpts = active ? buildCardOpts(kind, arg, active, data, cfg, host) : null;
  if (!cardOpts) {
    return new Response('Temporarily unavailable', {
      status: 503,
      headers: { 'Retry-After': '2', 'Cache-Control': 'no-store' }
    });
  }

  const png = await renderForumCard(cardOpts);
  const cacheable = kind === 'c' || Boolean(data);
  if (cacheable) putLru(memCardCache, cacheUrl, png, 300000);
  const headers = cardResponseHeaders(png.length, cacheable);
  const res = new Response(png, { status: 200, headers });
  if (cache && cacheable && !bypassCache && typeof context.waitUntil === 'function') {
    context.waitUntil(cache.put(cacheKey, res.clone()));
  }
  return context.request.method === 'HEAD' ? new Response(null, { status: 200, headers }) : res;
}

async function resolveRouteMeta(context, url, cfg, ver) {
  const origin = String(cfg?.site_url || url.origin).replace(/\/+$/, '');
  let host = url.host;
  try { host = new URL(origin).host; } catch (_) {}
  const siteTitle = lowerText(String(cfg?.title || 'forum').trim());
  const siteDesc = lowerText(String(cfg?.description || cfg?.subtitle || siteTitle).trim());
  const rawOg = String(cfg?.og_image || '/assets/og-card.png').trim();
  const ogHash = ver?.assets?.og_card || '';
  const ogRel = ogHash && !rawOg.includes('?') ? `${rawOg}?v=${ogHash}` : rawOg;
  const defaultImg = /^https?:\/\//i.test(ogRel) ? ogRel : `${origin}${ogRel.startsWith('/') ? '' : '/'}${ogRel}`;

  const base = {
    type: 'website',
    siteName: siteTitle,
    title: siteTitle,
    description: siteDesc,
    url: `${origin}${url.pathname}`,
    image: defaultImg,
    imageType: 'image/png',
    imageWidth: 1200,
    imageHeight: 630,
    imageAlt: siteTitle,
    card: 'summary_large_image'
  };

  let p = url.pathname || '/';
  let shardIdx = null;
  const sm = p.match(/^\/s\/(\d+)(\/.*)?$/);
  if (sm) {
    shardIdx = Number(sm[1]);
    p = sm[2] || '/';
  }
  const shardPrefix = shardIdx ? `/s/${shardIdx}` : '';

  const staticPages = {
    '/faq': [`FAQ | ${siteTitle}`, `frequently asked questions about ${siteTitle}.`],
    '/docs': [`documentation | ${siteTitle}`, `architecture, protocol details, and usage documentation for ${siteTitle}.`],
    '/circles': [`linked circles | ${siteTitle}`, `inspect active and archived onchain circles powering ${siteTitle}.`],
    '/shards': [`linked circles | ${siteTitle}`, `inspect active and archived onchain circles powering ${siteTitle}.`],
    '/users': [`members | ${siteTitle}`, `registered accounts, roles, and reputation on ${siteTitle}.`],
    '/mod': [`moderation log | ${siteTitle}`, `public onchain moderation history and reports on ${siteTitle}.`],
    '/launch': [`launch your own forum | ${siteTitle}`, `deploy an independent onchain discussion forum using linked WASM circles.`]
  };
  if (staticPages[p]) {
    base.title = staticPages[p][0];
    base.description = staticPages[p][1];
    return { meta: base, cacheable: true };
  }

  const rpcUrls = getRpcTargets(cfg, context.env);
  const tm = p.match(/^\/t\/(\d+)$/);
  const cm = p.match(/^\/c\/(\d+)$/);
  const um = p.match(/^\/u\/(oct[1-9A-HJ-NP-Za-km-z]{40,48})$/);
  if (!tm && !cm && !um) return { meta: base, cacheable: true };

  const kind = tm ? 't' : (cm ? 'c' : 'u');
  const arg = tm ? Number(tm[1]) : (cm ? Number(cm[1]) : um[1]);
  const { active, data } = await resolveShardAndPayload(rpcUrls, cfg, url.origin, shardIdx, kind, arg, false);
  if (!active) return { meta: base, cacheable: false };

  const m = active.meta || {};
  const cats = Array.isArray(m.categories) && m.categories.length ? m.categories : ['general'];
  const pmode = Number(m.privacy_mode) || 0;
  const forumName = lowerText(String(m.title || siteTitle).trim());
  base.siteName = forumName;

  if (tm) {
    const tid = Number(tm[1]);
    const th = data;
    if (!th || typeof th !== 'object') return { meta: base, cacheable: false };
    if (pmode === 1 || isEncryptedText(th.title) || isEncryptedText(th.body)) {
      base.title = `encrypted topic | ${forumName}`;
      base.description = `passphrase-encrypted discussion on ${forumName}.`;
      return { meta: base, cacheable: true };
    }
    if (th.hidden) {
      base.title = `topic #${tid} | ${forumName}`;
      base.description = siteDesc;
      return { meta: base, cacheable: true };
    }
    const tTitle = lowerText(cleanText(th.title || `topic #${tid}`, 100));
    const author = th.canonical_author || (th.author_name ? `@${cleanText(th.author_name, 32)}` : shortAddr(th.author));
    const board = lowerText(cleanText(cats[Number(th.cat) || 0] || 'general', 40));
    const replies = Math.max(0, Number(th.replies) || 0);
    const stats = `${board} | by ${author} | ${replies} ${replies === 1 ? 'reply' : 'replies'}`;
    const excerpt = lowerText(cleanText(stripMarkdown(th.body), 160));
    base.type = 'article';
    base.title = `${tTitle} | ${forumName}`;
    base.description = excerpt ? cleanText(`${stats} - ${excerpt}`, 240) : stats;
    base.imageAlt = tTitle;

    let useCustomMedia = false;
    const mediaPath = typeof th.media === 'string' ? th.media.trim() : '';
    const km = mediaPath.match(KV_MEDIA_RE);
    if (km) {
      const kvId = Number(km[1]);
      const rawMedia = await rpcViewRaw(rpcUrls, active.circle, 'get_media', [kvId], 2500);
      const parsed = parseOnchainMedia(rawMedia);
      if (parsed) {
        base.image = `${origin}/og/media/${active.circle}/${kvId}.${parsed.ext}`;
        base.imageType = parsed.ct;
        base.imageWidth = 0;
        base.imageHeight = 0;
        useCustomMedia = true;
      }
    }
    if (!useCustomMedia) {
      const cardVer = fnv8(`t|${tid}|${th.title}|${author}|${th.created}|${th.edited}|${th.cat}|${active.circle}|c5`);
      const cardUrl = `${origin}/og/card${shardPrefix}/t/${tid}.png?v=${cardVer}`;
      base.image = cardUrl;
      base.imageType = 'image/png';
      base.imageWidth = 1200;
      base.imageHeight = 630;
      const cardOpts = buildCardOpts('t', tid, active, th, cfg, host);
      if (cardOpts) await prewarmCardCache(context, `${url.origin}/og/card${shardPrefix}/t/${tid}.png?v=${cardVer}`, cardOpts);
    }
    return { meta: base, cacheable: true };
  }

  if (cm) {
    const cat = Number(cm[1]);
    const bName = lowerText(cleanText(cats[cat] || `board #${cat}`, 60));
    const tc = Math.max(0, Number(m.thread_count) || 0);
    const pc = Math.max(0, Number(m.post_count) || 0);
    const cardVer = fnv8(`c|${cat}|${bName}|${tc}|${pc}|${active.circle}|c4`);
    base.title = `${bName} | ${forumName}`;
    base.description = `topics in ${bName} on ${forumName} (${tc} topics, ${pc} replies).`;
    base.image = `${origin}/og/card${shardPrefix}/c/${cat}.png?v=${cardVer}`;
    base.imageAlt = bName;
    const cardOpts = buildCardOpts('c', cat, active, null, cfg, host);
    if (cardOpts) await prewarmCardCache(context, `${url.origin}/og/card${shardPrefix}/c/${cat}.png?v=${cardVer}`, cardOpts);
    return { meta: base, cacheable: true };
  }

  if (um) {
    const addr = um[1];
    const u = data;
    if (!u || !u.exists) {
      base.title = `${shortAddr(addr)} | ${forumName}`;
      base.description = `member profile on ${forumName}.`;
      return { meta: base, cacheable: Boolean(u) };
    }
    const uname = u.canonical_author || (u.name ? `@${cleanText(u.name, 32)}` : shortAddr(addr));
    const role = ROLE[Math.max(0, Math.min(2, Number(u.role) || 0))] || 'member';
    const posts = Math.max(0, Number(u.posts) || 0);
    const rep = Number(u.rep) || 0;
    const bio = lowerText(cleanText(u.bio, 160));
    const cardVer = fnv8(`u|${addr}|${uname}|${role}|${posts}|${rep}|${bio}|c5`);
    base.type = 'profile';
    base.title = `${uname} | ${forumName}`;
    base.description = bio ? cleanText(`${role} on ${forumName} - ${bio}`, 220) : `${role} on ${forumName} | ${posts} posts | reputation ${rep}`;
    base.image = `${origin}/og/card/u/${addr}.png?v=${cardVer}`;
    base.imageAlt = uname;
    const cardOpts = buildCardOpts('u', addr, active, u, cfg, host);
    if (cardOpts) await prewarmCardCache(context, `${url.origin}/og/card/u/${addr}.png?v=${cardVer}`, cardOpts);
    return { meta: base, cacheable: true };
  }

  return { meta: base, cacheable: true };
}

export async function onRequest(context) {
  const { request, env } = context;
  const url = new URL(request.url);
  if (url.pathname === '/rpc') return handleRpcProxy(context, url);

  if (request.method !== 'GET' && request.method !== 'HEAD') {
    return new Response('Method not allowed', { status: 405, headers: { Allow: 'GET, HEAD' } });
  }

  const mm = url.pathname.match(MEDIA_ROUTE_RE);
  if (mm) return handleMediaProxy(context, url, mm);

  const cm = url.pathname.match(CARD_ROUTE_RE);
  if (cm) return handleDynamicCard(context, url, cm);

  const [cfg, ver, indexRes] = await Promise.all([
    loadAssetJson(env, url.origin, '/forum.config.json'),
    loadAssetJson(env, url.origin, '/version.json'),
    env.ASSETS.fetch(new Request(`${url.origin}/index.html`, { method: 'GET' }))
  ]);

  if (!indexRes.ok) return new Response('Not found', { status: indexRes.status });

  const preloadLinks = [];
  if (ver?.assets?.style_css) preloadLinks.push(`</assets/style.css?v=${ver.assets.style_css}>; rel=preload; as=style`);
  if (ver?.assets?.app_js) preloadLinks.push(`</assets/app.js?v=${ver.assets.app_js}>; rel=preload; as=script`);
  const extraHeaders = preloadLinks.length ? { Link: preloadLinks.join(', ') } : {};

  if (!isPreviewClient(request, url)) {
    const headers = buildSecurityHeaders(cfg, { 'Cache-Control': 'no-cache', ...extraHeaders });
    return new Response(request.method === 'HEAD' ? null : indexRes.body, { status: 200, headers });
  }

  const baseHtml = await indexRes.text();

  const cache = typeof caches !== 'undefined' ? caches.default : null;
  const bypassCache = url.searchParams.has('og');
  const cacheVer = `${ver?.assets?.og_card || '0'}_c5`;
  const cacheKey = new Request(`${url.origin}/__og_${cacheVer}${url.pathname}`, { method: 'GET' });
  if (cache && !bypassCache) {
    const cached = await cache.match(cacheKey);
    if (cached) return request.method === 'HEAD' ? new Response(null, { status: cached.status, headers: cached.headers }) : cached;
  }

  let html = baseHtml;
  let cacheable = false;
  try {
    const resolved = await resolveRouteMeta(context, url, cfg || {}, ver || {});
    html = rewriteMeta(baseHtml, resolved.meta);
    cacheable = resolved.cacheable;
  } catch (_) {}

  const headers = buildSecurityHeaders(cfg, { 'Cache-Control': cacheable ? 'public, max-age=120' : 'no-store' });
  const res = new Response(html, { status: 200, headers });
  if (cache && cacheable && !bypassCache && typeof context.waitUntil === 'function') {
    context.waitUntil(cache.put(cacheKey, res.clone()));
  }
  return request.method === 'HEAD' ? new Response(null, { status: 200, headers }) : res;
}
