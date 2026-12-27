#!/usr/bin/env node
import crypto from 'node:crypto';
import { execSync } from 'node:child_process';
import fs from 'node:fs';
import path from 'node:path';
import { fileURLToPath } from 'node:url';

const ROOT = path.resolve(path.dirname(fileURLToPath(import.meta.url)), '..');

function git(cmd, fallback = '') {
  try { return execSync(`git ${cmd}`, { cwd: ROOT, stdio: ['ignore', 'pipe', 'ignore'] }).toString().trim(); }
  catch (_) { return fallback; }
}

function sha8(filePath) {
  return crypto.createHash('sha256').update(fs.readFileSync(filePath)).digest('hex').slice(0, 8);
}

const preCommit = process.argv.includes('--pre-commit');
const versionFile = path.join(ROOT, 'VERSION');
const version = fs.existsSync(versionFile) ? fs.readFileSync(versionFile, 'utf8').trim() : '0.3.25';

// Only stamp commit SHA when Cloudflare Pages builds (CF_PAGES_COMMIT_SHA) or outside --pre-commit
// so committed version.json never points at the parent commit.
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
const cssHash = fs.existsSync(cssPath) ? sha8(cssPath) : version;
const jsHash = fs.existsSync(jsPath) ? sha8(jsPath) : version;
out.assets = { style_css: cssHash, app_js: jsHash };

fs.writeFileSync(path.join(ROOT, 'mirror', 'version.json'), JSON.stringify(out, null, 2) + '\n');

// Derive allowed RPC origins from mirror/forum.config.json so CSP never diverges
const cfgPath = path.join(ROOT, 'mirror', 'forum.config.json');
let connectOrigins = [];
if (fs.existsSync(cfgPath)) {
  const cfg = JSON.parse(fs.readFileSync(cfgPath, 'utf8'));
  const urls = [...(cfg.rpc_urls || []), cfg.rpc_url].filter(Boolean);
  const set = new Set();
  for (const u of urls) {
    try { set.add(new URL(u).origin); } catch (_) {}
  }
  connectOrigins = [...set];
}
const connectSrc = ["'self'", ...connectOrigins].join(' ');
const metaCsp = `default-src 'none'; script-src 'self'; style-src 'self'; img-src 'self' blob: data:; connect-src ${connectSrc}; object-src 'none'; base-uri 'none'; form-action 'self'`;
const headerCsp = `${metaCsp}; frame-ancestors 'none'; upgrade-insecure-requests`;

// Sync per-file content-hash cache busters and <meta> CSP in mirror/index.html
const idxPath = path.join(ROOT, 'mirror', 'index.html');
if (fs.existsSync(idxPath)) {
  let html = fs.readFileSync(idxPath, 'utf8');
  html = html.replace(/(\/assets\/style\.css)\?v=[^"']+/g, `$1?v=${cssHash}`);
  html = html.replace(/(\/assets\/app\.js)\?v=[^"']+/g, `$1?v=${jsHash}`);
  html = html.replace(
    /(<meta\s+http-equiv="Content-Security-Policy"\s+content=")[^"]*(")/i,
    `$1${metaCsp}$2`
  );
  fs.writeFileSync(idxPath, html);
}

// Sync connect-src CSP in mirror/_headers
const hdrPath = path.join(ROOT, 'mirror', '_headers');
if (fs.existsSync(hdrPath)) {
  let hdr = fs.readFileSync(hdrPath, 'utf8');
  hdr = hdr.replace(/Content-Security-Policy:[^\n]*/g, `Content-Security-Policy: ${headerCsp}`);
  fs.writeFileSync(hdrPath, hdr);
}

console.log(JSON.stringify(out));
