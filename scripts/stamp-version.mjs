#!/usr/bin/env node
import crypto from 'node:crypto';
import { execSync } from 'node:child_process';
import fs from 'node:fs';
import path from 'node:path';
import { fileURLToPath } from 'node:url';

const ROOT = path.resolve(path.dirname(fileURLToPath(import.meta.url)), '..');
const RELEASE_SERIES = '0.3';

function git(cmd, fallback = '') {
  try { return execSync(`git ${cmd}`, { cwd: ROOT, stdio: ['ignore', 'pipe', 'ignore'] }).toString().trim(); }
  catch (_) { return fallback; }
}

const preCommit = process.argv.includes('--pre-commit');
const commit = (process.env.CF_PAGES_COMMIT_SHA || git('rev-parse --short HEAD', '')).slice(0, 7);
const count = (Number(git('rev-list --count HEAD', '0')) || 0) + (preCommit ? 1 : 0);
const version = `${RELEASE_SERIES}.${count}`;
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

// Sync cache-buster (?v=<version>) and <meta> CSP in mirror/index.html
const idxPath = path.join(ROOT, 'mirror', 'index.html');
if (fs.existsSync(idxPath)) {
  let html = fs.readFileSync(idxPath, 'utf8');
  html = html.replace(/(\/assets\/(?:style\.css|app\.js))\?v=[^"']+/g, `$1?v=${version}`);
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
