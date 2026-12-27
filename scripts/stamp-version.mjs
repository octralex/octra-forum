#!/usr/bin/env node
import { execSync } from 'node:child_process';
import fs from 'node:fs';
import path from 'node:path';
import { fileURLToPath } from 'node:url';

const ROOT = path.resolve(path.dirname(fileURLToPath(import.meta.url)), '..');

function git(cmd, fallback = '') {
  try { return execSync(`git ${cmd}`, { cwd: ROOT, stdio: ['ignore', 'pipe', 'ignore'] }).toString().trim(); }
  catch (_) { return fallback; }
}

const preCommit = process.argv.includes('--pre-commit');
const cfSha = (process.env.CF_PAGES_COMMIT_SHA || '').slice(0, 7);
const count = (Number(git('rev-list --count HEAD', '0')) || 0) + (preCommit ? 1 : 0);
const out = {
  version: `0.2.${count}`,
  updated: new Date().toISOString().slice(0, 10)
};
if (cfSha) out.commit = cfSha;

fs.writeFileSync(path.join(ROOT, 'mirror', 'version.json'), JSON.stringify(out, null, 2) + '\n');
console.log(JSON.stringify(out));
