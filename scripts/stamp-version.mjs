#!/usr/bin/env node
import crypto from 'node:crypto';
import { execSync } from 'node:child_process';
import fs from 'node:fs';
import path from 'node:path';
import { fileURLToPath } from 'node:url';
import { renderForumCard } from '../functions/_lib/og-card.js';

const ROOT = path.resolve(path.dirname(fileURLToPath(import.meta.url)), '..');

function git(cmd, fallback = '') {
  try { return execSync(`git ${cmd}`, { cwd: ROOT, stdio: ['ignore', 'pipe', 'ignore'] }).toString().trim(); }
  catch (_) { return fallback; }
}

function sha8(filePath) {
  return crypto.createHash('sha256').update(fs.readFileSync(filePath)).digest('hex').slice(0, 8);
}

const LOWER_TOKEN_RE = /((?:https?:\/\/|oct:\/\/)[^\s<>"')]+|\boct[1-9A-HJ-NP-Za-km-z]{30,52}\b|\boct[1-9A-HJ-NP-Za-km-z]{5,12}\.\.\.[1-9A-HJ-NP-Za-km-z]{4,8}\b|@[A-Za-z0-9_-]{3,32}\b|\b(?:0x)?[0-9a-fA-F]{16,}\b|[A-Za-z\u0400-\u04FF0-9]+)/g;
const ACRONYM_RE = /^(?:[A-Z\u0410-\u042F\u0401]{2,}|(?=[A-Z\u0410-\u042F\u04010-9]*[A-Z\u0410-\u042F\u0401])(?=[A-Z\u0410-\u042F\u04010-9]*[0-9])[A-Z\u0410-\u042F\u04010-9]{2,})$/;
const FORCE_LOWER = new Set(['OCTRA', 'PIN', 'LOCKED', 'HIDDEN', 'BANNED', 'UNENCRYPTED', 'ACTIVE', 'ARCHIVED', 'IMG']);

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

function escAttr(s) {
  return String(s || '')
    .replace(/&/g, '&amp;')
    .replace(/"/g, '&quot;')
    .replace(/</g, '&lt;')
    .replace(/>/g, '&gt;');
}

function setMetaTag(html, attr, key, val) {
  const re = new RegExp(`(<meta\\s+${attr}="${key}"\\s+content=")[^"]*(")`, 'i');
  const safe = escAttr(val);
  return html.replace(re, (_, a, b) => `${a}${safe}${b}`);
}

const preCommit = process.argv.includes('--pre-commit');
const versionFile = path.join(ROOT, 'VERSION');
const version = fs.existsSync(versionFile) ? fs.readFileSync(versionFile, 'utf8').trim() : '0.3.25';

const commit = (process.env.CF_PAGES_COMMIT_SHA || (preCommit ? '' : git('rev-parse --short HEAD', ''))).slice(0, 7);

const out = {
  version,
  updated: new Date().toISOString().slice(0, 10)
};
if (commit) out.commit = commit;

const wasmPath = path.join(ROOT, 'dist', 'forum.wasm');
if (fs.existsSync(wasmPath)) {
  const bytes = fs.readFileSync(wasmPath);
  out.wasm_bytes = bytes.length;
  out.wasm_sha256 = crypto.createHash('sha256').update(bytes).digest('hex');
}

const cssPath = path.join(ROOT, 'mirror', 'assets', 'style.css');
const jsPath = path.join(ROOT, 'mirror', 'assets', 'app.js');
const ogPath = path.join(ROOT, 'mirror', 'assets', 'og-card.png');
const iconSvgPath = path.join(ROOT, 'mirror', 'assets', 'icon.svg');
const cfgPath = path.join(ROOT, 'mirror', 'forum.config.json');
let cfg = {};
let connectOrigins = [];
if (fs.existsSync(cfgPath)) {
  cfg = JSON.parse(fs.readFileSync(cfgPath, 'utf8'));
  const urls = [...(cfg.rpc_urls || []), ...(cfg.upstream_rpc_urls || []), cfg.rpc_url].filter(Boolean);
  const set = new Set();
  for (const u of urls) {
    if (!/^https?:\/\//i.test(String(u))) continue;
    try { set.add(new URL(u).origin); } catch (_) {}
  }
  connectOrigins = [...set];
}

if (!fs.existsSync(ogPath) || process.argv.includes('--card')) {
  let host = '';
  try { host = cfg.site_url ? new URL(cfg.site_url).host : ''; } catch (_) {}
  const cardPng = await renderForumCard({
    siteName: lowerText(String(cfg.title || 'forum').trim()),
    tag: lowerText(String(cfg.network || '').trim()),
    title: lowerText(String(cfg.title || 'forum').trim()),
    excerpt: lowerText(String(cfg.description || cfg.subtitle || '').trim()),
    author: '',
    metaItems: cfg.root_circle ? [String(cfg.root_circle)] : [],
    host: host.toLowerCase()
  });
  fs.writeFileSync(ogPath, cardPng);
}

const cssHash = fs.existsSync(cssPath) ? sha8(cssPath) : version;
const pagesHash = sha8(path.join(ROOT, 'mirror', 'assets', 'pages.js'));
const accountHash = sha8(path.join(ROOT, 'mirror', 'assets', 'account.js'));
const before = fs.readFileSync(jsPath, 'utf8');
const after = before
  .replace(/(\/assets\/pages\.js\?v=)[0-9a-f]+/, (_, p) => p + pagesHash)
  .replace(/(\/assets\/account\.js\?v=)[0-9a-f]+/, (_, p) => p + accountHash);
if (before !== after) fs.writeFileSync(jsPath, after);
const jsHash = fs.existsSync(jsPath) ? sha8(jsPath) : version;
const ogHash = fs.existsSync(ogPath) ? sha8(ogPath) : version;
const iconHash = fs.existsSync(iconSvgPath) ? sha8(iconSvgPath) : version;
out.assets = { style_css: cssHash, app_js: jsHash, pages_js: pagesHash, account_js: accountHash, og_card: ogHash, icon: iconHash };

fs.writeFileSync(path.join(ROOT, 'mirror', 'version.json'), JSON.stringify(out, null, 2) + '\n');
const connectSrc = ["'self'", ...connectOrigins].join(' ');
const metaCsp = `default-src 'none'; script-src 'self'; style-src 'self'; img-src 'self' blob: data:; connect-src ${connectSrc}; object-src 'none'; base-uri 'none'; form-action 'self'`;
const headerCsp = `${metaCsp}; frame-ancestors 'none'; upgrade-insecure-requests`;

const siteTitle = lowerText(String(cfg.title || 'forum').trim());
const siteSub = lowerText(String(cfg.subtitle || '').trim());
const siteDesc = lowerText(String(cfg.description || cfg.subtitle || siteTitle).trim());
const themeColor = String(cfg.theme?.header_bg || '#243f6b').trim();
const siteOrigin = String(cfg.site_url || '').replace(/\/+$/, '');
const rawOgImg = String(cfg.og_image || '/assets/og-card.png').trim();
const ogImgRel = rawOgImg.includes('?') ? rawOgImg : `${rawOgImg}?v=${ogHash}`;
const ogImgUrl = /^https?:\/\//i.test(ogImgRel) ? ogImgRel : (siteOrigin ? `${siteOrigin}${ogImgRel.startsWith('/') ? '' : '/'}${ogImgRel}` : ogImgRel);
const siteUrl = siteOrigin ? `${siteOrigin}/` : '/';

const idxPath = path.join(ROOT, 'mirror', 'index.html');
if (fs.existsSync(idxPath)) {
  let html = fs.readFileSync(idxPath, 'utf8');
  html = html.replace(/(\/assets\/style\.css)\?v=[^"']+/g, `$1?v=${cssHash}`);
  html = html.replace(/(\/assets\/app\.js)\?v=[^"']+/g, `$1?v=${jsHash}`);
  const build = escAttr(commit ? `${version} (${commit})` : version);
  const wasm = (out.wasm_sha256 || '').slice(0, 16);
  html = html.replace(/(<script src="\/assets\/app\.js\?v=[^"]+")(?: data-build="[^"]*" data-wasm="[^"]*")?/,
    (_, tag) => `${tag} data-build="${build}" data-wasm="${wasm}"`);
  html = html.replace(/(\/assets\/icon\.(?:svg|png))\?v=[^"']+/g, `$1?v=${iconHash}`);
  html = html.replace(
    /(<meta\s+http-equiv="Content-Security-Policy"\s+content=")[^"]*(")/i,
    (_, a, b) => `${a}${metaCsp}${b}`
  );
  html = html.replace(/<title>[^<]*<\/title>/i, () => `<title>${escAttr(siteTitle)}</title>`);
  html = html.replace(/(<a\s+id="site-title"\s+href="\/">)[^<]*(<\/a>)/i, (_, a, b) => `${a}${escAttr(siteTitle)}${b}`);
  html = html.replace(/(<span\s+id="site-subtitle"\s+class="sub">)[^<]*(<\/span>)/i, (_, a, b) => `${a}${escAttr(siteSub)}${b}`);
  html = setMetaTag(html, 'name', 'description', siteDesc);
  html = setMetaTag(html, 'name', 'theme-color', themeColor);
  html = setMetaTag(html, 'property', 'og:site_name', siteTitle);
  html = setMetaTag(html, 'property', 'og:title', siteTitle);
  html = setMetaTag(html, 'property', 'og:description', siteDesc);
  html = setMetaTag(html, 'property', 'og:url', siteUrl);
  html = setMetaTag(html, 'property', 'og:image', ogImgUrl);
  html = setMetaTag(html, 'property', 'og:image:alt', siteTitle);
  html = setMetaTag(html, 'name', 'twitter:title', siteTitle);
  html = setMetaTag(html, 'name', 'twitter:description', siteDesc);
  html = setMetaTag(html, 'name', 'twitter:image', ogImgUrl);
  fs.writeFileSync(idxPath, html);
}

const hdrPath = path.join(ROOT, 'mirror', '_headers');
if (fs.existsSync(hdrPath)) {
  let hdr = fs.readFileSync(hdrPath, 'utf8');
  hdr = hdr.replace(/Content-Security-Policy:[^\n]*/g, `Content-Security-Policy: ${headerCsp}`);
  fs.writeFileSync(hdrPath, hdr);
}

console.log(JSON.stringify(out));
