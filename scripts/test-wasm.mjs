#!/usr/bin/env node
import { createHash } from 'node:crypto';
import test from 'node:test';
import assert from 'node:assert/strict';
import fs from 'node:fs';
import path from 'node:path';
import { fileURLToPath } from 'node:url';

const ROOT = path.resolve(path.dirname(fileURLToPath(import.meta.url)), '..');
const WASM_BYTES = fs.readFileSync(path.join(ROOT, 'dist', 'forum.wasm'));
const WASM_MOD = new WebAssembly.Module(WASM_BYTES);

const B58 = '123456789ABCDEFGHJKLMNPQRSTUVWXYZabcdefghijkmnopqrstuvwxyz';
function mkAddr(seed) {
  let n = BigInt(seed) + 1n;
  let out = '';
  for (let i = 0; i < 44; i++) {
    out += B58[Number((n * 31n + BigInt(i * 17 + 7)) % 58n)];
    n = (n * 1103515245n + 12345n) & 0xffffffffffffffffn;
  }
  return 'oct' + out;
}

const OWNER = mkAddr(1);
const ADMIN = mkAddr(2);
const MOD1 = mkAddr(3);
const MOD2 = mkAddr(4);
const ALICE = mkAddr(5);
const BOB = mkAddr(6);
const CHILD = mkAddr(999);

function encodeReq(method, params = []) {
  const mBuf = Buffer.from(method, 'utf8');
  const parts = [Buffer.from('OCWR1'), Buffer.alloc(2), mBuf, Buffer.alloc(2)];
  parts[1].writeUInt16BE(mBuf.length, 0);
  parts[3].writeUInt16BE(params.length, 0);
  for (const p of params) {
    if (p === null || p === undefined) {
      parts.push(Buffer.from([0, 0, 0, 0, 0]));
    } else if (typeof p === 'boolean') {
      parts.push(Buffer.from([p ? 2 : 1, 0, 0, 0, 0]));
    } else if (typeof p === 'number' || typeof p === 'bigint') {
      const b = Buffer.from(String(p), 'utf8');
      const h = Buffer.alloc(5); h[0] = 3; h.writeUInt32BE(b.length, 1);
      parts.push(h, b);
    } else {
      const b = Buffer.from(String(p), 'utf8');
      const h = Buffer.alloc(5); h[0] = 4; h.writeUInt32BE(b.length, 1);
      parts.push(h, b);
    }
  }
  return Buffer.concat(parts);
}

function encodeRes(tag, payload = Buffer.alloc(0)) {
  const b = Buffer.isBuffer(payload) ? payload : Buffer.from(String(payload), 'utf8');
  const h = Buffer.alloc(10);
  h.write('OCWS1', 0);
  h[5] = tag;
  h.writeUInt32BE(b.length, 6);
  return Buffer.concat([h, b]);
}

function decodeRes(buf) {
  if (buf.length < 10 || buf.subarray(0, 5).toString() !== 'OCWS1') return null;
  const tag = buf[5];
  const len = buf.readUInt32BE(6);
  const body = buf.subarray(10, 10 + len);
  if (tag === 0) return null;
  if (tag === 1) return false;
  if (tag === 2) return true;
  if (tag === 3) return Number(body.toString('utf8'));
  return body.toString('utf8');
}

function decodeReq(buf) {
  const mlen = buf.readUInt16BE(5);
  let off = 7;
  const method = buf.subarray(off, off + mlen).toString('utf8');
  off += mlen;
  const pcnt = buf.readUInt16BE(off);
  off += 2;
  const params = [];
  for (let i = 0; i < pcnt; i++) {
    const tag = buf[off];
    const len = buf.readUInt32BE(off + 1);
    off += 5;
    params.push({ tag, val: buf.subarray(off, off + len).toString('utf8') });
    off += len;
  }
  return { method, params };
}

class MockHost {
  constructor() {
    this.kv = new Map();
    this.epoch = 1000;
    this.events = [];
    this.transfers = [];
    this.failTransfer = false;
    this.spawnReturn = CHILD;
  }

  run(isView, caller, method, params = [], callValue = 0) {
    const kvSnap = new Map(this.kv);
    const evSnap = this.events.length;
    let resp = Buffer.alloc(0);
    let mem;
    const self = this;
    const readBuf = (p, l) => Buffer.from(new Uint8Array(mem.buffer, p, l));
    const writeBuf = (p, buf) => new Uint8Array(mem.buffer, p, buf.length).set(buf);

    const inst = new WebAssembly.Instance(WASM_MOD, {
      octra: {
        host_response_reset() { resp = Buffer.alloc(0); return 0; },
        host_response_write(p, l) { resp = Buffer.concat([resp, readBuf(p, l)]); return 0; },
        host_response_finish() { return 0; },
        host_kv_get_len(kp, kl) {
          const v = self.kv.get(readBuf(kp, kl).toString('latin1'));
          return v ? v.length : -1;
        },
        host_kv_get(kp, kl, op, oc) {
          const v = self.kv.get(readBuf(kp, kl).toString('latin1'));
          if (!v || v.length > oc) return -1;
          writeBuf(op, v);
          return v.length;
        },
        host_kv_put(kp, kl, vp, vl) {
          if (isView) return -1;
          self.kv.set(readBuf(kp, kl).toString('latin1'), Buffer.from(readBuf(vp, vl)));
          return 0;
        },
        host_kv_del(kp, kl) {
          if (isView) return -1;
          self.kv.delete(readBuf(kp, kl).toString('latin1'));
          return 0;
        },
        host_epoch() { return BigInt(self.epoch); },
        host_caller_len() { return Buffer.byteLength(caller, 'utf8'); },
        host_caller_read(op, oc) {
          const b = Buffer.from(caller, 'utf8');
          if (b.length > oc) return -1;
          writeBuf(op, b);
          return b.length;
        },
        host_emit_event(tp, tl, dp, dl) {
          self.events.push({ topic: readBuf(tp, tl).toString('utf8'), data: readBuf(dp, dl).toString('utf8') });
          return 0;
        },
        host_circle_invoke(rp, rl, op, oc) {
          const req = decodeReq(readBuf(rp, rl));
          let out;
          if (req.method === 'call_value') {
            out = encodeRes(3, String(callValue));
          } else if (req.method === 'oct_transfer') {
            if (self.failTransfer) {
              out = encodeRes(1);
            } else {
              self.transfers.push({ to: req.params[0].val, amount: Number(req.params[1].val) });
              out = encodeRes(2);
            }
          } else if (req.method === 'circle_spawn') {
            JSON.parse(req.params[0].val);
            out = encodeRes(4, self.spawnReturn);
          } else {
            return -1;
          }
          if (out.length > oc) return -1;
          writeBuf(op, out);
          return out.length;
        }
      }
    });
    mem = inst.exports.memory;
    const req = encodeReq(method, params);
    const ptr = inst.exports.octra_alloc(req.length);
    writeBuf(ptr, req);
    const code = isView ? inst.exports.octra_query(ptr, req.length) : inst.exports.octra_update(ptr, req.length);
    if (code !== 0) {
      this.kv = kvSnap;
      this.events.length = evSnap;
    }
    return { code, raw: resp, value: decodeRes(resp) };
  }

  manifest() {
    let resp = Buffer.alloc(0);
    let mem;
    const inst = new WebAssembly.Instance(WASM_MOD, {
      octra: {
        host_response_reset() { resp = Buffer.alloc(0); return 0; },
        host_response_write(p, l) { resp = Buffer.concat([resp, Buffer.from(new Uint8Array(mem.buffer, p, l))]); return 0; },
        host_response_finish() { return 0; },
        host_kv_get_len() { return -1; }, host_kv_get() { return -1; }, host_kv_put() { return -1; }, host_kv_del() { return -1; },
        host_epoch() { return 0n; }, host_caller_len() { return 0; }, host_caller_read() { return 0; },
        host_emit_event() { return 0; }, host_circle_invoke() { return -1; }
      }
    });
    mem = inst.exports.memory;
    assert.equal(inst.exports.octra_manifest(0, 0), 0);
    return JSON.parse(resp.toString('utf8'));
  }

  update(caller, method, params = [], callValue = 0) { return this.run(false, caller, method, params, callValue); }
  view(method, params = []) { return this.run(true, '', method, params); }
  viewJson(method, params = []) {
    const r = this.view(method, params);
    assert.equal(r.code, 0, `${method} failed with ${r.code}`);
    return JSON.parse(r.value);
  }
}

test('manifest includes v2.10 methods and binary stays ultra-compact', () => {
  assert.ok(WASM_BYTES.length <= 28500, `wasm size ${WASM_BYTES.length} > 28500`);
  const m = new MockHost().manifest();
  const names = new Set(m.methods.map((x) => x.name));
  for (const req of ['get_boards', 'import_user', 'sweep', 'index_boards', 'spawn_next', 'seal_next', 'set_policy']) {
    assert.ok(names.has(req), `missing manifest method ${req}`);
  }
});

test('two-phase owner-only rollover, archived moderation, and corrupt meta protection', () => {
  const h = new MockHost();
  assert.equal(h.update(OWNER, 'init', ['Test Forum', 'Desc', 'General,Dev,Meta']).code, 0);
  assert.equal(h.update(ALICE, 'init', ['Hijack', '', 'General']).code, 110);
  assert.equal(h.update(OWNER, 'set_role', [ADMIN, 2]).code, 0);
  assert.equal(h.update(OWNER, 'set_role', [MOD1, 1]).code, 0);
  assert.equal(h.update(ALICE, 'create_thread', [0, 'Hello', 'World', '']).code, 0);

  assert.equal(h.update(ADMIN, 'spawn_next', ['AAAA'.repeat(8)]).code, 190);
  assert.equal(h.update(ADMIN, 'seal_next', [CHILD]).code, 190);

  assert.equal(h.update(OWNER, 'spawn_next', ['short']).code, 241);
  const realB64 = WASM_BYTES.toString('base64');
  const t0 = Date.now();
  const sp = h.update(OWNER, 'spawn_next', [realB64]);
  assert.equal(sp.code, 0);
  assert.equal(sp.value, CHILD);
  assert.ok(Date.now() - t0 < 200, 'spawn_next took unexpectedly long');
  let meta = h.viewJson('get_meta');
  assert.equal(meta.archived, false);
  assert.equal(meta.next_circle, '');

  assert.equal(h.update(OWNER, 'seal_next', [CHILD]).code, 0);
  meta = h.viewJson('get_meta');
  assert.equal(meta.archived, true);
  assert.equal(meta.next_circle, CHILD);

  assert.equal(h.update(ALICE, 'create_thread', [0, 'Blocked', 'Body', '']).code, 101);
  assert.equal(h.update(MOD1, 'mod_action', ['pin', 1, 0, '']).code, 101);
  assert.equal(h.update(MOD1, 'mod_action', ['hide', 1, 0, 'illegal']).code, 0);
  assert.equal(h.viewJson('get_thread', [1]).hidden, true);
  assert.equal(h.update(MOD1, 'set_ban', [ALICE, 1, 'spam']).code, 0);
  assert.equal(h.update(OWNER, 'seal_next', [mkAddr(1000)]).code, 0);

  h.kv.set('m', Buffer.from([1, 0, 2]));
  assert.equal(h.update(ALICE, 'init', ['Takeover', '', 'General']).code, 61);
});

test('import_user migrates roles, bans, allowlist, rep, handles, and vaults', () => {
  const h = new MockHost();
  assert.equal(h.update(OWNER, 'init', ['Child', 'Desc', 'General', '', 2, 0, 1, '']).code, 0);
  assert.equal(h.update(OWNER, 'set_role', [ADMIN, 2]).code, 0);
  assert.equal(h.update(ALICE, 'import_user', [BOB, 1, 10, 2, 'Bob', 'Bio', 'bob', '']).code, 104);
  assert.equal(h.update(ADMIN, 'import_user', [BOB, 1, 10, 2, 'Bob', 'Bio', 'bob', '']).code, 190);
  const packed = `${OWNER}\ntxhash123\nV2:${'A'.repeat(120)}`;
  assert.equal(h.update(OWNER, 'import_user', [ALICE, 1 | 8, 42, 7, 'Alice', 'Builder', 'alice', packed]).code, 0);
  assert.equal(h.update(OWNER, 'import_user', [BOB, 4, -5, 1, 'BadBob', '', 'badbob', '']).code, 0);

  const uAlice = h.viewJson('get_user', [ALICE]);
  assert.equal(uAlice.role, 1);
  assert.equal(uAlice.rep, 42);
  assert.equal(uAlice.posts, 7);
  assert.equal(uAlice.handle, 'alice');
  assert.equal(h.view('get_member', [ALICE]).value, true);
  assert.equal(h.viewJson('get_account', ['alice']).poster, ALICE);
  assert.equal(h.viewJson('get_user', [BOB]).banned, true);
  assert.equal(h.update(ADMIN, 'register_account', ['alice', 'V2:' + 'B'.repeat(120), '', '']).code, 119);

  assert.equal(h.viewJson('get_user', [ALICE]).joined, 0);
  assert.equal(h.update(OWNER, 'set_policy', [5000, 0, 0, 0, 0, 0, 60]).code, 0);
  assert.equal(h.update(ALICE, 'create_thread', [0, 'Migrated', 'Still works!', '']).code, 0);
});

test('same-value legacy vote persists V bucket and cannot double-vote', () => {
  const h = new MockHost();
  assert.equal(h.update(OWNER, 'init', ['Votes', '', 'General']).code, 0);
  assert.equal(h.update(ALICE, 'create_thread', [0, 'Legacy', 'Post', '']).code, 0);
  const legAddr = mkAddr(888);
  const legBuf = Buffer.concat([Buffer.from([1, 0, 47, 0]), Buffer.from(legAddr, 'utf8'), Buffer.from([1])]);
  h.kv.set('v0:1:0', legBuf);
  const r1 = h.update(legAddr, 'vote', [0, 1, 0, 1]);
  assert.equal(r1.code, 0);
  assert.equal(r1.value, 0);
  assert.equal(h.kv.has('v0:1:0'), false);
  assert.equal(h.view('get_vote', [0, 1, 0, legAddr]).value, 1);
  const r2 = h.update(legAddr, 'vote', [0, 1, 0, 1]);
  assert.equal(r2.code, 0);
  assert.equal(r2.value, 0);
  assert.equal(h.viewJson('get_thread', [1]).score, 0);
  assert.equal(h.viewJson('get_user', [ALICE]).rep, 0);
});

test('membership-only users indexed for rollover and non-owner admin cannot grant/demote admins or change gate', () => {
  const h = new MockHost();
  assert.equal(h.update(OWNER, 'init', ['Gated', '', 'General', '', 1, 0, 1, '']).code, 0);
  const ADMIN2 = mkAddr(77);
  const MEMBER_ONLY = mkAddr(78);
  assert.equal(h.update(OWNER, 'set_role', [ADMIN, 2]).code, 0);
  assert.equal(h.update(ADMIN, 'set_role', [ADMIN2, 2]).code, 201);
  assert.equal(h.update(ADMIN, 'set_role', [ADMIN2, 1]).code, 0);
  assert.equal(h.update(ADMIN, 'set_gate', [0, 1, 'abcd']).code, 190);
  assert.equal(h.update(OWNER, 'set_gate', [1, 0, '']).code, 0);
  assert.equal(h.update(OWNER, 'set_role', [ADMIN2, 2]).code, 0);
  assert.equal(h.update(ADMIN, 'set_role', [ADMIN2, 0]).code, 201);
  assert.equal(h.update(OWNER, 'set_role', [ADMIN2, 1]).code, 0);
  assert.equal(h.update(OWNER, 'set_member', [MEMBER_ONLY, 1]).code, 0);
  const users = h.viewJson('get_users', [1, 50]).users;
  assert.ok(users.some((u) => u.addr === MEMBER_ONLY), 'membership-only user missing from get_users');
});

test('index_boards clears removed and restored boards and supports chunked reindex', () => {
  const h = new MockHost();
  assert.equal(h.update(OWNER, 'init', ['Boards', '', 'General,Dev,Meta']).code, 0);
  assert.equal(h.update(OWNER, 'create_thread', [0, 'T1', 'Body', '']).code, 0);
  assert.equal(h.update(OWNER, 'create_thread', [2, 'T2', 'Body', '']).code, 0);
  assert.equal(h.update(OWNER, 'create_thread', [2, 'T3', 'Body', '']).code, 0);
  assert.equal(h.update(OWNER, 'set_config', ['Boards', '', 'General']).code, 0);
  assert.equal(h.update(OWNER, 'index_boards', [1, 2]).code, 0);
  assert.equal(h.update(OWNER, 'index_boards', [3, 2]).code, 0);
  assert.equal(h.update(OWNER, 'set_config', ['Boards', '', 'General,Dev,Meta']).code, 0);
  const b = h.viewJson('get_boards').boards.sort((a, b) => a.cat - b.cat);
  assert.equal(b[0].count, 1);
  assert.equal(b[2].count, 2);
  const metaThreads = h.viewJson('get_threads', [2, 1, 20]).threads;
  assert.deepEqual(metaThreads.map((t) => t.tid), [3, 2]);
});

test('private mode 1 rejects plaintext, legacy E2E1 writes, and raster media', () => {
  const h = new MockHost();
  assert.equal(h.update(OWNER, 'init', ['Secret', 'E2E', 'General', '', 1, 1, 0, 'deadbeef']).code, 0);
  assert.equal(h.update(ALICE, 'create_thread', [0, 'Plain Title', 'Plain Body', '']).code, 133);
  assert.equal(h.update(ALICE, 'put_media', ['image/webp', 'AAAA'.repeat(10)]).code, 245);
  assert.equal(h.update(ALICE, 'put_media', ['application/octet-stream', 'AAAA'.repeat(10)]).code, 0);
  const ct = 'E2E2:' + 'A'.repeat(40);
  const ctOld = 'E2E1:' + 'B'.repeat(40);
  assert.equal(h.update(ALICE, 'create_thread', [0, ctOld, ctOld, '']).code, 133);
  assert.equal(h.update(ALICE, 'create_thread', [0, ct, ct, '/kv/1']).code, 0);
  assert.equal(h.update(ALICE, 'create_reply', [1, 0, 'Plain reply', '']).code, 133);
  assert.equal(h.update(ALICE, 'create_reply', [1, 0, ctOld, '']).code, 133);
  assert.equal(h.update(ALICE, 'create_reply', [1, 0, ct, '']).code, 0);
  assert.equal(h.update(ALICE, 'edit_post', [0, 1, 0, ct, 'Plain edit', '']).code, 133);
  assert.equal(h.update(ALICE, 'edit_post', [0, 1, 0, ct, ctOld, '']).code, 133);
  assert.equal(h.update(ALICE, 'edit_post', [0, 1, 0, ct, 'E2E2:' + 'C'.repeat(40), '']).code, 0);
});

test('reg_paused, reg_cd, and post_cd block unseen callers without breaking media and post flow', () => {
  const h = new MockHost();
  assert.equal(h.update(OWNER, 'init', ['Guarded', '', 'General']).code, 0);
  assert.equal(h.update(OWNER, 'create_thread', [0, 'Seed', 'Seed body', '']).code, 0);
  assert.equal(h.update(OWNER, 'set_policy', [0, 0, 0, 0, 0, 2, 60]).code, 0);
  assert.equal(h.update(ALICE, 'create_thread', [0, 'A', 'B', '']).code, 251);
  assert.equal(h.update(ALICE, 'put_media', ['image/webp', 'AAAA'.repeat(5)]).code, 251);
  assert.equal(h.update(ALICE, 'vote', [0, 1, 0, 1]).code, 251);
  assert.equal(h.update(ALICE, 'set_profile', ['Alice', 'Hi']).code, 251);

  assert.equal(h.update(OWNER, 'set_policy', [50, 10, 0, 0, 0, 0, 60]).code, 0);
  assert.equal(h.update(ALICE, 'create_thread', [0, 'A', 'B', '']).code, 252);
  assert.equal(h.update(ALICE, 'put_media', ['image/webp', 'AAAA'.repeat(5)]).code, 252);
  assert.equal(h.update(ALICE, 'vote', [0, 1, 0, 1]).code, 252);
  assert.equal(h.update(ALICE, 'register_account', ['alice', 'V2:' + 'C'.repeat(120), '', '']).code, 0);
  h.epoch = 1049;
  assert.equal(h.update(ALICE, 'create_thread', [0, 'TooSoon', 'Body', '']).code, 252);
  h.epoch = 1050;
  assert.equal(h.update(ALICE, 'put_media', ['image/webp', 'AAAA'.repeat(5)]).code, 0);
  assert.equal(h.update(ALICE, 'create_thread', [0, 'WithImg', 'Body', '/kv/1']).code, 0);
  assert.equal(h.update(ALICE, 'put_media', ['image/webp', 'AAAA'.repeat(5)]).code, 253);
  assert.equal(h.update(ALICE, 'create_reply', [2, 0, 'Fast', '']).code, 253);
  assert.equal(h.update(ALICE, 'edit_post', [0, 2, 0, '', 'Fast edit', '']).code, 253);
  assert.equal(h.update(ALICE, 'flag', [0, 1, 0, 'spam']).code, 253);
  h.epoch = 1060;
  assert.equal(h.update(ALICE, 'edit_post', [0, 2, 0, '', 'Allowed edit', '']).code, 0);
  assert.equal(h.update(ALICE, 'edit_post', [0, 2, 0, '', 'Second rapid edit', '']).code, 253);
  h.epoch = 1070;
  assert.equal(h.update(ALICE, 'create_reply', [2, 0, 'Allowed', '']).code, 0);
});

test('reserved names, leetspeak, Cyrillic homoglyphs, and invisible chars blocked', () => {
  const h = new MockHost();
  assert.equal(h.update(OWNER, 'init', ['Forum', '', 'General']).code, 0);
  for (const bad of ['octra', 'Octra_Labs', '0ctra', 'Octra Team', 'Octra!', 'Оctra', 'оctrа', 'оctrаlаbs']) {
    assert.equal(h.update(ALICE, 'set_profile', [bad, '']).code, 121, `should reject ${bad}`);
  }
  assert.equal(h.update(ALICE, 'set_profile', ['lambda0xe', '']).code, 0);
  assert.equal(h.update(ALICE, 'set_profile', ['octralex', '']).code, 0);
  assert.equal(h.update(ALICE, 'set_profile', ['Ali\u200bce', '']).code, 120);
  assert.equal(h.update(ALICE, 'set_profile', ['Ali\u00adce', '']).code, 120);
  assert.equal(h.update(ALICE, 'set_profile', ['Ali\u2060ce', '']).code, 120);
  assert.equal(h.update(ALICE, 'set_profile', ['Alice', 'Clean bio']).code, 0);
});

test('indexed boards beyond 400 threads, get_boards, UTF-8 preview, bounded replies', () => {
  const h = new MockHost();
  assert.equal(h.update(OWNER, 'init', ['Big', '', 'General,Dev,Meta']).code, 0);
  for (let i = 0; i < 10; i++) {
    assert.equal(h.update(OWNER, 'create_thread', [0, `Gen ${i}`, '🔥'.repeat(100), '']).code, 0);
  }
  for (let i = 0; i < 420; i++) {
    assert.equal(h.update(OWNER, 'create_thread', [1, `Dev ${i}`, 'Body', '']).code, 0);
  }
  const boards = h.viewJson('get_boards');
  assert.equal(boards.boards.length, 3);
  assert.deepEqual(boards.boards.map((b) => b.cat), [1, 0, 2]);
  boards.boards.sort((a, b) => a.cat - b.cat);
  assert.equal(boards.boards[0].count, 10);
  assert.equal(boards.boards[0].latest.tid, 10);
  assert.equal(boards.boards[1].count, 420);
  assert.equal(boards.boards[2].count, 0);
  assert.equal(boards.boards[2].latest, null);

  const g0 = h.viewJson('get_threads', [0, 1, 20]);
  assert.equal(g0.total, 10);
  assert.equal(g0.threads.length, 10);
  assert.ok(Buffer.byteLength(g0.threads[0].body, 'utf8') <= 256);
  assert.ok(!g0.threads[0].body.includes('\uFFFD'));
  assert.equal(h.viewJson('get_thread', [10]).body, '🔥'.repeat(100));
  assert.deepEqual(h.viewJson('get_threads', [0, 99999999, 20]).threads, []);

  for (let i = 0; i < 15; i++) {
    assert.equal(h.update(OWNER, 'create_reply', [1, 0, 'X'.repeat(2000), '']).code, 0);
  }
  const r1 = h.viewJson('get_replies', [1, 0, 50]);
  assert.equal(r1.total, 15);
  assert.ok(r1.replies.length < 15 && r1.next_offset === r1.replies.length);
  const r2 = h.viewJson('get_replies', [1, r1.next_offset, 50]);
  assert.equal(r1.replies.length + r2.replies.length, 15);
  assert.equal(r2.next_offset, 0);
});

test('recent activity precedes pagination with pins first and board ids intact', () => {
  const h = new MockHost();
  assert.equal(h.update(OWNER, 'init', ['Forum', '', 'One,Two,Empty,Last']).code, 0);
  assert.equal(h.update(BOB, 'set_profile', ['Bob', '']).code, 0);
  for (let i = 1; i <= 70; i++) {
    h.epoch++;
    assert.equal(h.update(ALICE, 'create_thread', [i % 2, 'Topic ' + i, 'Body', '']).code, 0);
  }
  for (const id of [6, 10]) assert.equal(h.update(OWNER, 'mod_action', ['pin', id, 0, '']).code, 0);
  for (const id of [4, 1]) {
    h.epoch++;
    assert.equal(h.update(BOB, 'create_reply', [id, 0, 'New reply', '']).code, 0);
  }
  const before = new Map(h.kv);
  const expected = [10, 6, 1, 4];
  for (let i = 70; i > 0; i--) if (!expected.includes(i)) expected.push(i);
  for (const cat of [-1, 0, 1]) {
    const order = expected.filter((id) => cat < 0 || id % 2 === cat);
    const ids = [];
    for (let page = 1; ids.length < order.length; page++) {
      const data = h.viewJson('get_threads', [cat, page, 7]);
      assert.equal(data.total, order.length);
      assert.equal(data.threads.length, Math.min(7, order.length - ids.length));
      ids.push(...data.threads.map((t) => t.tid));
    }
    assert.deepEqual(ids, order);
  }
  const { threads } = h.viewJson('get_threads', [-1, 1, 5]);
  const last = { created: h.epoch, seq: 1, author: BOB, author_name: 'Bob' };
  assert.deepEqual(threads[2].last_activity, last);
  assert.deepEqual(threads[4].last_activity, { created: 1070, seq: 0, author: ALICE, author_name: '' });
  const { boards } = h.viewJson('get_boards');
  assert.deepEqual(boards.map((b) => [b.cat, b.name, b.latest?.tid]), [[1, 'Two', 1], [0, 'One', 4], [2, 'Empty', undefined], [3, 'Last', undefined]]);
  assert.deepEqual(boards[0].latest.last_activity, last);
  assert.equal(boards[0].latest.author, ALICE);
  assert.deepEqual(h.kv, before);
});

test('activity skips hidden reply buckets and restores the opening post or newest visible reply', () => {
  const h = new MockHost();
  assert.equal(h.update(OWNER, 'init', ['Forum', '', 'One,Two']).code, 0);
  assert.equal(h.update(ALICE, 'create_thread', [0, 'First', 'Body', '']).code, 0);
  for (let i = 1; i <= 17; i++) {
    h.epoch++;
    assert.equal(h.update(BOB, 'create_reply', [1, 0, 'Reply', '']).code, 0);
    if (i === 16) assert.equal(h.update(ALICE, 'create_thread', [1, 'Second', 'Body', '']).code, 0);
  }
  const list = () => h.viewJson('get_threads', [-1, 1, 25]).threads;
  const boards = () => h.viewJson('get_boards').boards;
  assert.equal(list()[0].last_activity.seq, 17);
  assert.equal(boards()[0].cat, 0);
  for (let i = 17; i >= 1; i--) {
    assert.equal(h.update(OWNER, 'mod_action', ['hide', 1, i, '']).code, 0);
    assert.equal(list()[1].last_activity.seq, i - 1);
  }
  assert.deepEqual(list()[1].last_activity, { created: 1000, seq: 0, author: ALICE, author_name: '' });
  assert.deepEqual(boards().map((b) => b.cat), [1, 0]);
  assert.equal(h.update(OWNER, 'mod_action', ['unhide', 1, 17, '']).code, 0);
  assert.equal(boards()[0].latest.last_activity.seq, 17);
});

test('500 voters hash-sharded cleanly, flip and clear accurate', () => {
  const h = new MockHost();
  assert.equal(h.update(OWNER, 'init', ['Votes', '', 'General']).code, 0);
  assert.equal(h.update(ALICE, 'create_thread', [0, 'Viral', 'Post', '']).code, 0);
  for (let i = 100; i < 600; i++) {
    const voter = mkAddr(i);
    const r = h.update(voter, 'vote', [0, 1, 0, 1]);
    assert.equal(r.code, 0);
    assert.equal(r.value, 1);
  }
  assert.equal(h.viewJson('get_thread', [1]).score, 500);
  assert.equal(h.viewJson('get_user', [ALICE]).rep, 500);
  const v0 = mkAddr(100);
  assert.equal(h.view('get_vote', [0, 1, 0, v0]).value, 1);
  assert.equal(h.update(v0, 'vote', [0, 1, 0, -1]).value, -2);
  assert.equal(h.viewJson('get_thread', [1]).score, 498);
  assert.equal(h.update(v0, 'vote', [0, 1, 0, 0]).value, 1);
  assert.equal(h.viewJson('get_thread', [1]).score, 499);
  assert.equal(h.view('get_vote', [0, 1, 0, v0]).value, 0);

  const legAddr = mkAddr(777);
  const legBuf = Buffer.concat([Buffer.from([1, 0, 47, 0]), Buffer.from(legAddr, 'utf8'), Buffer.from([1])]);
  h.kv.set('v0:1:0', legBuf);
  assert.equal(h.view('get_vote', [0, 1, 0, legAddr]).value, 1);
  assert.equal(h.update(legAddr, 'vote', [0, 1, 0, -1]).value, -2);
  assert.equal(h.kv.has('v0:1:0'), false);
  assert.equal(h.view('get_vote', [0, 1, 0, legAddr]).value, -1);
});

test('tip transfer happens before KV writes, rollback on failure, owner sweep', () => {
  const h = new MockHost();
  assert.equal(h.update(OWNER, 'init', ['Tips', '', 'General']).code, 0);
  assert.equal(h.update(ALICE, 'create_thread', [0, 'TipMe', 'Body', '']).code, 0);

  h.failTransfer = true;
  assert.equal(h.update(BOB, 'tip', [0, 1, 0], 50000).code, 177);
  assert.equal(h.viewJson('get_thread', [1]).tips, 0);
  assert.equal(h.viewJson('get_user', [ALICE]).tips_in, 0);
  assert.equal(h.viewJson('get_user', [BOB]).tips_out, 0);

  h.failTransfer = false;
  assert.equal(h.update(BOB, 'tip', [0, 1, 0], 50000).code, 0);
  assert.equal(h.viewJson('get_thread', [1]).tips, 50000);
  assert.equal(h.viewJson('get_user', [ALICE]).tips_in, 50000);
  assert.equal(h.viewJson('get_user', [BOB]).tips_out, 50000);
  assert.deepEqual(h.transfers[0], { to: ALICE, amount: 50000 });

  assert.equal(h.update(BOB, 'sweep', [BOB, 10000]).code, 190);
  assert.equal(h.update(OWNER, 'sweep', [OWNER, 10000]).code, 0);
  assert.deepEqual(h.transfers[1], { to: OWNER, amount: 10000 });
});

test('author-only post edits, mod log, role ban hierarchy, zero storage drift, corrupt bucket abort', () => {
  const h = new MockHost();
  assert.equal(h.update(OWNER, 'init', ['Mod', '', 'General']).code, 0);
  assert.equal(h.update(OWNER, 'set_role', [ADMIN, 2]).code, 0);
  assert.equal(h.update(OWNER, 'set_role', [MOD1, 1]).code, 0);
  assert.equal(h.update(OWNER, 'set_role', [MOD2, 1]).code, 0);
  assert.equal(h.update(ALICE, 'create_thread', [0, 'Orig', 'Body', '']).code, 0);
  assert.equal(h.update(ALICE, 'create_reply', [1, 0, 'Reply1', '']).code, 0);

  assert.equal(h.update(MOD1, 'edit_post', [0, 1, 0, '', 'Moderated body', '']).code, 152);
  assert.equal(h.update(ADMIN, 'edit_post', [0, 1, 0, '', 'Admin body', '']).code, 152);
  assert.equal(h.update(OWNER, 'edit_post', [1, 1, 1, '', 'Owner reply edit', '']).code, 152);
  assert.equal(h.update(ALICE, 'edit_post', [0, 1, 0, '', 'Author edited body', '']).code, 0);
  assert.equal(h.update(ALICE, 'edit_post', [1, 1, 1, '', 'Author edited reply', '']).code, 0);
  assert.equal(h.update(MOD1, 'mod_action', ['pin', 1, 0, 'featured']).code, 0);
  const logs = h.viewJson('get_mod_log', [0, 10]).logs;
  assert.equal(logs[0].action, 'pin');
  assert.equal(logs[0].target, '1');

  assert.equal(h.update(MOD1, 'set_ban', [MOD2, 1, 'peer']).code, 212);
  assert.equal(h.update(ADMIN, 'set_ban', [MOD2, 1, 'ok']).code, 0);
  assert.equal(h.update(ADMIN, 'set_ban', [ADMIN, 1, 'self']).code, 212);

  const before = h.viewJson('get_meta');
  for (let i = 0; i < 5; i++) {
    assert.equal(h.update(OWNER, 'set_member', [ALICE, 1]).code, 0);
    assert.equal(h.update(OWNER, 'set_member', [ALICE, 0]).code, 0);
  }
  const after = h.viewJson('get_meta');
  assert.equal(h.kv.has('a' + ALICE), false);
  assert.ok(after.kv_entries <= before.kv_entries + 1, `kv_entries drifted: ${before.kv_entries} -> ${after.kv_entries}`);

  h.kv.set('p1:0', Buffer.from([5, 0, 1, 2]));
  assert.equal(h.update(MOD1, 'mod_action', ['hide', 1, 1, '']).code, 62);
});

test('E2E2 AAD interoperability and tamper rejection between CLI and WebCrypto', async () => {
  const { deriveForumKey, e2eEncrypt, e2eDecrypt } = await import('../cli/forum.mjs');
  const salt = '0123456789abcdef0123456789abcdef';
  const pass = 'super-strong-test-passphrase-123';
  const aad = `octra:e2e2:${CHILD}:${ALICE}:body`;
  const wrongAad = `octra:e2e2:${CHILD}:${BOB}:body`;

  const cliKey = deriveForumKey(pass, salt);
  const ct = e2eEncrypt('Hello 🌍 onchain!', cliKey, aad);
  assert.ok(ct.startsWith('E2E2:'));
  assert.equal(e2eDecrypt(ct, cliKey, aad), 'Hello 🌍 onchain!');
  assert.equal(e2eDecrypt(ct, cliKey, wrongAad), '[encrypted]');

  const enc = new TextEncoder();
  const mat = await crypto.subtle.importKey('raw', enc.encode(pass), 'PBKDF2', false, ['deriveKey']);
  const webKey = await crypto.subtle.deriveKey(
    { name: 'PBKDF2', salt: enc.encode(`octra:forum:e2e:v1:${salt}`), iterations: 120000, hash: 'SHA-256' },
    mat, { name: 'AES-GCM', length: 256 }, false, ['encrypt', 'decrypt']
  );
  const raw = Buffer.from(ct.slice(5), 'base64');
  const plain = await crypto.subtle.decrypt(
    { name: 'AES-GCM', iv: raw.subarray(0, 12), additionalData: enc.encode(aad) },
    webKey, raw.subarray(12)
  );
  assert.equal(new TextDecoder().decode(plain), 'Hello 🌍 onchain!');
  await assert.rejects(() => crypto.subtle.decrypt(
    { name: 'AES-GCM', iv: raw.subarray(0, 12), additionalData: enc.encode(wrongAad) },
    webKey, raw.subarray(12)
  ));
});

test('atomic successor read_only lock and exact rollover reconciliation', () => {
  const h = new MockHost();
  const PARENT = mkAddr(500);
  assert.equal(h.update(OWNER, 'init', ['Child', 'Desc', 'General', PARENT, 2, 0, 1, '']).code, 0);
  const m = h.viewJson('get_meta');
  assert.equal(m.version, 'forum-wasm/2.10');
  assert.equal(m.read_only, true);
  const hPub = new MockHost();
  assert.equal(hPub.update(OWNER, 'init', ['PubChild', 'Desc', 'General', PARENT, 2, 0, 0, '']).code, 0);
  assert.equal(hPub.viewJson('get_meta').read_only, true);
  assert.equal(hPub.update(ALICE, 'register_account', ['squat', 'V2:' + 'A'.repeat(120), '', '']).code, 250);
  assert.equal(hPub.update(ALICE, 'create_thread', [0, 'No', 'Blocked', '']).code, 250);

  const vA = `${OWNER}\ntx1\nV2:${'A'.repeat(120)}`;
  const vB = `${OWNER}\ntx2\nV2:${'B'.repeat(120)}`;
  assert.equal(h.update(OWNER, 'import_user', [ALICE, 8, 5, 1, 'AliceOld', 'OldBio', 'name1', vA]).code, 0);
  assert.equal(h.update(OWNER, 'import_user', [BOB, 8, 0, 0, 'BobOld', 'BobBio', '', '']).code, 0);
  assert.equal(h.view('get_member', [ALICE]).value, true);
  assert.equal(h.view('get_member', [BOB]).value, true);
  assert.equal(h.viewJson('get_account', ['name1']).poster, ALICE);

  assert.equal(h.update(OWNER, 'import_user', [BOB, 8, 1, 1, 'BobNew', '', 'name1', vB]).code, 0);
  assert.equal(h.update(OWNER, 'import_user', [ALICE, 0, 6, 2, '', '', 'name2', vA]).code, 0);

  assert.equal(h.viewJson('get_account', ['name1']).poster, BOB);
  assert.equal(h.viewJson('get_account', ['name2']).poster, ALICE);
  assert.equal(h.viewJson('get_account', [ALICE]).handle, 'name2');
  assert.equal(h.viewJson('get_account', [BOB]).handle, 'name1');
  assert.equal(h.view('get_member', [ALICE]).value, false);
  assert.equal(h.view('get_member', [BOB]).value, true);
  const uA = h.viewJson('get_user', [ALICE]);
  assert.equal(uA.name, '');
  assert.equal(uA.bio, '');
  assert.equal(h.viewJson('get_user', [BOB]).bio, '');
});

test('chunked index_boards blocks concurrent create_thread and prevents duplicate board entries', () => {
  const h = new MockHost();
  assert.equal(h.update(OWNER, 'init', ['Boards', '', 'General,Dev,Meta']).code, 0);
  assert.equal(h.update(OWNER, 'create_thread', [0, 'T1', 'Body', '']).code, 0);
  assert.equal(h.update(OWNER, 'create_thread', [2, 'T2', 'Body', '']).code, 0);
  assert.equal(h.update(OWNER, 'create_thread', [2, 'T3', 'Body', '']).code, 0);
  assert.equal(h.update(OWNER, 'set_config', ['Boards', '', 'General']).code, 0);
  assert.equal(h.update(OWNER, 'index_boards', [1, 2]).code, 0);
  assert.equal(h.update(OWNER, 'create_thread', [2, 'T4', 'MidRebuild', '']).code, 259);
  assert.equal(h.update(OWNER, 'index_boards', [2, 2]).code, 259);
  assert.equal(h.update(OWNER, 'index_boards', [3, 2]).code, 0);
  assert.equal(h.update(OWNER, 'set_config', ['Boards', '', 'General,Dev,Meta']).code, 0);
  assert.equal(h.update(OWNER, 'create_thread', [2, 'T4', 'AfterRebuild', '']).code, 0);
  const b = h.viewJson('get_boards').boards.sort((a, b) => a.cat - b.cat);
  assert.equal(b[0].count, 1);
  assert.equal(b[2].count, 3);
  const metaThreads = h.viewJson('get_threads', [2, 1, 20]).threads;
  assert.deepEqual(metaThreads.map((t) => t.tid), [4, 3, 2]);
});

test('CLI rollover completion guard and strict OCT amount parsing', async () => {
  const { classifyRolloverTarget, parseOctRaw } = await import('../cli/forum.mjs');
  const P = mkAddr(601);
  const C = mkAddr(602);

  const prevNormal = { archived: true, next_circle: C, read_only: false };
  const childEmergRo = { prev_circle: P, read_only: true, mod_count: 1, thread_count: 0 };
  assert.equal(classifyRolloverTarget(C, childEmergRo, prevNormal, '').mode, 'normal_tip');
  assert.equal(classifyRolloverTarget(C, childEmergRo, prevNormal, C).mode, 'refuse_completed');
  assert.equal(classifyRolloverTarget(C, childEmergRo, prevNormal, C, true).mode, 'resume_sealed');

  const childLive = { prev_circle: P, read_only: false, mod_count: 1, thread_count: 5 };
  assert.equal(classifyRolloverTarget(C, childLive, prevNormal, C).mode, 'already_complete');
  assert.equal(classifyRolloverTarget(C, childLive, prevNormal, '').mode, 'normal_tip');

  const prevRo = { archived: true, next_circle: C, read_only: true };
  const childUnfinished = { prev_circle: P, read_only: true, mod_count: 0, thread_count: 0 };
  assert.deepEqual(classifyRolloverTarget(C, childUnfinished, prevRo, ''), { mode: 'resume_sealed', parentCircle: P, nextId: C });
  assert.deepEqual(classifyRolloverTarget(C, childUnfinished, prevRo, C), { mode: 'resume_sealed', parentCircle: P, nextId: C });

  assert.equal(parseOctRaw('1', false), '1000000');
  assert.equal(parseOctRaw('500', false), '500000000');
  assert.equal(parseOctRaw('1000', false), '1000000000');
  assert.equal(parseOctRaw('0.05', false), '50000');
  assert.equal(parseOctRaw('50000', true), '50000');
  assert.throws(() => parseOctRaw('0.0000001', false));
});

test('mainnet opening-mode OCE1 transaction signing and historical devnet compatibility', async () => {
  const { formatTimestamp, oce1Frame, txSigningPayload } = await import('../cli/forum.mjs');
  assert.equal(formatTimestamp(1798430563), '1798430563.0');
  assert.equal(formatTimestamp(1798430563.25), '1798430563.25');
  const circleTx = {
    from: ALICE, to_: CHILD, amount: '0', nonce: 1, ou: '2000',
    timestamp: 1798430563, op_type: 'circle_call', encrypted_data: 'create_thread', message: '[0,"a","b",""]'
  };
  const stdTx = {
    from: ALICE, to_: BOB, amount: '1000000', nonce: 2, ou: '1125',
    timestamp: 1798430563.5, op_type: 'standard'
  };
  const hist = txSigningPayload(circleTx, { chain_id: 'octra-devnet-9871-cluster' });
  assert.ok(hist.toString('utf8').startsWith('{"from":') && hist.toString('utf8').includes('"timestamp":1798430563.0'));
  const rtMain = { chain_id: 'octra-mainnet', tx_signing: { mode: 'opening', domain: 'octra-mainnet' } };
  const openCircle = txSigningPayload(circleTx, rtMain);
  assert.deepEqual(openCircle, oce1Frame(['octra:transaction:circle', 'octra-mainnet', 'octra-mainnet', hist.toString('utf8')]));
  const openStd = txSigningPayload(stdTx, rtMain);
  const stdBody = txSigningPayload(stdTx, null).toString('utf8');
  assert.deepEqual(openStd, oce1Frame(['octra:transaction:network', 'octra-mainnet', stdBody]));
  const rtScoped = { chain_id: 'octra-mainnet', tx_signing: { mode: 'opening', domain: 'custom-domain' } };
  assert.deepEqual(txSigningPayload(stdTx, rtScoped), oce1Frame(['octra:transaction:scope', 'octra-mainnet', 'custom-domain', stdBody]));
  assert.deepEqual(txSigningPayload(circleTx, rtScoped), oce1Frame(['octra:transaction:circle', 'octra-mainnet', 'custom-domain', hist.toString('utf8')]));
});

test('CSP origins in mirror/_headers and mirror/index.html match mirror/forum.config.json', () => {
  const cfg = JSON.parse(fs.readFileSync(path.join(ROOT, 'mirror', 'forum.config.json'), 'utf8'));
  const hdr = fs.readFileSync(path.join(ROOT, 'mirror', '_headers'), 'utf8');
  const html = fs.readFileSync(path.join(ROOT, 'mirror', 'index.html'), 'utf8');
  for (const u of [...(cfg.rpc_urls || []), ...(cfg.upstream_rpc_urls || []), cfg.rpc_url].filter(Boolean)) {
    if (!/^https?:\/\//i.test(String(u))) continue;
    const origin = new URL(u).origin;
    assert.ok(hdr.includes(origin), `_headers missing ${origin}`);
    assert.ok(html.includes(origin), `index.html meta CSP missing ${origin}`);
  }
  assert.ok(html.includes('property="og:image"'), 'index.html missing og:image');
  assert.ok(html.includes('name="twitter:card" content="summary_large_image"'), 'index.html missing twitter:card');
  assert.ok(hdr.includes('/assets/og-card.png') && hdr.includes('Cross-Origin-Resource-Policy: cross-origin'), '_headers missing cross-origin CORP for og-card.png');
  assert.ok(hdr.includes('/assets/style.css') && hdr.includes('max-age=31536000, immutable'), '_headers missing immutable cache for style.css');
  const css = fs.readFileSync(path.join(ROOT, 'mirror', 'assets', 'style.css'), 'utf8');
  assert.ok(!/\bfont\s*:[^;{}]*\binherit\b/.test(css), 'style.css must not use invalid font shorthand with inherit');
  assert.ok(css.includes('td:nth-child(1):not([colspan])'), 'style.css must not hide colspan empty cells on mobile');
  assert.ok(css.includes('.post-media-slot'), 'style.css must reserve aspect-ratio media slot');
  assert.ok(css.includes('body.modal-open'), 'style.css must lock background scroll when modal is open');
  assert.ok(css.includes('.cat-bar > *'), 'style.css must wrap long flex children in cat-bar');
  assert.ok(css.includes('table.board th.num, .num'), 'style.css must right-align numeric table headers');
  assert.ok(css.includes('summary.field-label { display: list-item;'), 'style.css must preserve native disclosure arrows on details summaries');
  assert.ok(css.includes('.board-filters'), 'style.css must define equal-width mobile board filter grid');
  assert.ok(css.includes('.acct-btn-name') && css.includes('.acct-btn-bal'), 'style.css must keep signed-in header balance visible and truncate long handles without overflow');
  assert.ok(css.includes('text-wrap: balance') && css.includes('.post-actions-mod:has(> :nth-child(2):last-child)') && css.includes('table.users-table-mod, .users-table-mod thead'), 'style.css must include narrow-screen nav, post-action, and admin users rules');
  assert.ok(css.includes('.toast-dock') && css.includes('button[data-act="vote"] { min-width:'), 'style.css must render status toasts without shifting layout and stabilize vote button width');
  assert.ok(!/\/\*[\s\S]*?\*\//.test(css), 'style.css must not contain CSS comments');
  const appJs = fs.readFileSync(path.join(ROOT, 'mirror', 'assets', 'app.js'), 'utf8');
  const release = JSON.parse(fs.readFileSync(path.join(ROOT, 'mirror', 'version.json'), 'utf8'));
  const build = release.commit ? `${release.version} (${release.commit})` : release.version;
  assert.ok(html.includes(`data-build="${build}" data-wasm="${release.wasm_sha256.slice(0, 16)}"`));
  assert.ok(!appJs.includes("fetch('/version.json')"), 'reader should use the stamped build');
  assert.ok(appJs.includes('let navGen = 0;') && appJs.includes('if (!isGen(gen)) return;'), 'app.js must guard async renders with monotonic navGen');
  assert.ok(!appJs.includes('sortTopicRows(') && !appJs.includes('sortBoardRows('), 'app.js must not reorder visible rows during background hydration');
  assert.ok(appJs.includes('Number.isFinite(quote.price) && quote.price > 0') && appJs.includes('history.state?.scrollY'), 'app.js must preserve fractional oracle prices and restore scroll on reload');
  assert.ok(appJs.includes('BOOT_STORE_KEY') && appJs.includes('flushSnapSave()') && appJs.includes("item.status = 'refreshing'"), 'app.js must warm-boot without loading flash and distinguish receipt confirmation from score repaint');
  const accountJs = fs.readFileSync(path.join(ROOT, 'mirror', 'assets', 'account.js'), 'utf8');
  assert.ok(accountJs.includes('rg-unlock-pw') && appJs.includes("tx.op_type === 'standard'") && appJs.includes('BigInt(bigStr(tx.amount_raw)) >= minRaw'), 'account and reader must isolate non-persistent pending keys and enforce standard minimum funding proofs');
  const stamps = release.assets;
  for (const file of ['app', 'pages', 'account']) {
    const body = fs.readFileSync(path.join(ROOT, 'mirror', 'assets', file + '.js'));
    const hash = createHash('sha256').update(body).digest('hex').slice(0, 8);
    const url = '/assets/' + file + '.js?v=' + hash;
    assert.equal(stamps[file + '_js'], hash);
    assert.ok((file === 'app' ? html : appJs).includes(url), 'missing stamp for ' + file);
    if (file !== 'app') assert.ok(!html.includes('/assets/' + file + '.js'), 'unexpected eager script');
  }
  assert.ok(appJs.includes('bootClient(') && appJs.includes('boot-retry-btn'), 'app.js must provide retryable boot recovery');
  assert.ok(appJs.includes('isWrite ? Math.max(1, urls.length)') && appJs.includes("headers['X-Fresh'] = '1'"), 'app.js must fail over writes across RPC endpoints and scope X-Fresh to caching proxies');
  assert.ok(appJs.includes('activateModal(') && appJs.includes("e.key === 'Escape'") && appJs.includes("setAttribute('inert', '')") && appJs.includes('details:not([open])'), 'app.js must trap modal focus across closed details, mark background inert, and handle Escape');
});

test('social preview edge function renders dynamic metadata, protects E2E privacy, and scopes media proxy', async () => {
  const { onRequest } = await import('../functions/[[path]].js');
  const cfgRaw = fs.readFileSync(path.join(ROOT, 'mirror', 'forum.config.json'), 'utf8');
  const cfg = JSON.parse(cfgRaw);
  const idxHtml = fs.readFileSync(path.join(ROOT, 'mirror', 'index.html'), 'utf8');
  const verRaw = fs.readFileSync(path.join(ROOT, 'mirror', 'version.json'), 'utf8');
  const rootCircle = cfg.root_circle;
  const foreignCircle = 'oct22222222222222222222222222222222222222222222';
  const tinyWebpB64 = 'UklGRh4AAABXRUJQVlA4TBEAAAAvAAAAAAfQ//73v/+BiOh/AAA=';

  const mockAssets = {
    async fetch(req) {
      const p = new URL(req.url).pathname;
      if (p === '/forum.config.json') return new Response(cfgRaw, { status: 200, headers: { 'Content-Type': 'application/json' } });
      if (p === '/version.json') return new Response(verRaw, { status: 200, headers: { 'Content-Type': 'application/json' } });
      if (p === '/index.html') return new Response(idxHtml, { status: 200, headers: { 'Content-Type': 'text/html; charset=utf-8' } });
      return new Response('Not found', { status: 404 });
    }
  };

  let privacyMode = 0;
  const origFetch = globalThis.fetch;
  globalThis.fetch = async (url, init) => {
    const body = JSON.parse(init.body);
    const [cid, method, params] = body.params;
    if (cid !== rootCircle) return new Response(JSON.stringify({ jsonrpc: '2.0', id: 1, error: { code: -32000, message: 'unknown' } }), { status: 200 });
    if (method === 'get_meta') {
      return new Response(JSON.stringify({
        jsonrpc: '2.0', id: 1,
        result: { result: JSON.stringify({ shard_index: 1, title: 'Octra Forum', categories: ['General', 'Dev'], privacy_mode: privacyMode, thread_count: 5, post_count: 12, next_circle: '' }) }
      }), { status: 200 });
    }
    if (method === 'get_thread' && params[0] === 2) {
      return new Response(JSON.stringify({
        jsonrpc: '2.0', id: 1,
        result: { result: JSON.stringify({ tid: 2, cat: 1, author: ALICE, author_name: 'lambda0xe', created: 2924018, edited: 0, replies: 7, hidden: false, title: 'Price $& <test> HFHE RPC Octra', body: '```py\nprint(1)\n```\nHello world', media: '/kv/1' }) }
      }), { status: 200 });
    }
    if (method === 'get_thread' && params[0] === 4) {
      return new Response(JSON.stringify({
        jsonrpc: '2.0', id: 1,
        result: { result: JSON.stringify({ tid: 4, cat: 1, author: ALICE, author_name: 'lambda0xe', created: 2924603, edited: 0, replies: 1, hidden: false, title: 'Migration topic', body: 'Brief summary text', media: '' }) }
      }), { status: 200 });
    }
    if (method === 'get_thread' && params[0] === 5) {
      return new Response(JSON.stringify({
        jsonrpc: '2.0', id: 1,
        result: { result: JSON.stringify({ tid: 5, cat: 0, author: BOB, author_name: 'lambda0xe', created: 2924650, edited: 0, replies: 0, hidden: false, title: 'Spoof attempt', body: 'Impersonation test', media: '' }) }
      }), { status: 200 });
    }
    const spoofAddr = 'oct44444444444444444444444444444444444444444444';
    if (method === 'get_thread' && params[0] === 6) {
      return new Response(JSON.stringify({
        jsonrpc: '2.0', id: 1,
        result: { result: JSON.stringify({ tid: 6, cat: 0, author: spoofAddr, author_name: 'l\u0430mbda0xe', created: 2924660, edited: 0, replies: 0, hidden: false, title: 'Homoglyph spoof', body: 'Cyrillic a test', media: '' }) }
      }), { status: 200 });
    }
    if (method === 'get_account' && params[0] === ALICE) {
      return new Response(JSON.stringify({
        jsonrpc: '2.0', id: 1,
        result: { result: JSON.stringify({ exists: true, poster: ALICE, handle: 'lambda0xe' }) }
      }), { status: 200 });
    }
    if (method === 'get_account' && params[0] === BOB) {
      return new Response(JSON.stringify({
        jsonrpc: '2.0', id: 1,
        result: { result: JSON.stringify({ exists: true, poster: BOB, handle: 'realbob' }) }
      }), { status: 200 });
    }
    if (method === 'get_account' && String(params[0]).toLowerCase() === 'lambda0xe') {
      return new Response(JSON.stringify({
        jsonrpc: '2.0', id: 1,
        result: { result: JSON.stringify({ exists: true, poster: ALICE, handle: 'lambda0xe' }) }
      }), { status: 200 });
    }
    if (method === 'get_thread' && params[0] === 9) {
      return new Response(JSON.stringify({
        jsonrpc: '2.0', id: 1,
        result: { result: JSON.stringify({ tid: 9, cat: 0, author: ALICE, author_name: 'alice', created: 2924700, edited: 0, replies: 0, hidden: false, title: 'E2E2:ciphertext', body: 'E2E2:secretbody', media: '/kv/1' }) }
      }), { status: 200 });
    }
    if (method === 'get_media' && params[0] === 1) {
      return new Response(JSON.stringify({ jsonrpc: '2.0', id: 1, result: { result: `image/webp\n${tinyWebpB64}` } }), { status: 200 });
    }
    if (method === 'get_media' && params[0] === 2) {
      return new Response(JSON.stringify({ jsonrpc: '2.0', id: 1, result: { result: 'image/svg+xml\nPHN2Zz48L3N2Zz4=' } }), { status: 200 });
    }
    return new Response(JSON.stringify({ jsonrpc: '2.0', id: 1, result: { result: '{}' } }), { status: 200 });
  };

  try {
    const botReq = new Request('https://octra.forum/t/2', { headers: { 'User-Agent': 'TelegramBot (like TwitterBot)' } });
    const botRes = await onRequest({ request: botReq, env: { ASSETS: mockAssets } });
    assert.equal(botRes.status, 200);
    assert.ok(botRes.headers.get('Content-Security-Policy').includes('https://octra.network'));
    assert.equal(botRes.headers.get('X-Frame-Options'), 'DENY');
    const botHtml = await botRes.text();
    assert.ok(botHtml.includes('<title>price $&amp; &lt;test&gt; HFHE RPC octra | octra forum</title>'));
    assert.ok(botHtml.includes(`property="og:image" content="https://octra.forum/og/media/${rootCircle}/1.webp"`));
    assert.ok(botHtml.includes('property="og:type" content="article"'));
    assert.ok(!botHtml.includes('property="og:image:width"'));

    const bot4Res = await onRequest({ request: new Request('https://octra.forum/t/4', { headers: { 'User-Agent': 'TelegramBot (like TwitterBot)' } }), env: { ASSETS: mockAssets } });
    const bot4Html = await bot4Res.text();
    assert.ok(bot4Html.includes('property="og:image" content="https://octra.forum/og/card/t/4.png?v='));
    assert.ok(bot4Html.includes('property="og:image:width" content="1200"'));
    assert.ok(bot4Html.includes('by @lambda0xe'));

    const bot5Res = await onRequest({ request: new Request('https://octra.forum/t/5', { headers: { 'User-Agent': 'TelegramBot (like TwitterBot)' } }), env: { ASSETS: mockAssets } });
    const bot5Html = await bot5Res.text();
    assert.ok(bot5Html.includes('by @realbob'), 'edge preview should show canonical @handle instead of spoofed display name');
    assert.ok(!bot5Html.includes('@lambda0xe'), 'edge preview leaked spoofed handle');

    const bot6Res = await onRequest({ request: new Request('https://octra.forum/t/6', { headers: { 'User-Agent': 'TelegramBot (like TwitterBot)' } }), env: { ASSETS: mockAssets } });
    const bot6Html = await bot6Res.text();
    assert.ok(!bot6Html.includes('l\u0430mbda0xe'), 'edge preview leaked Cyrillic homoglyph spoof');
    assert.ok(bot6Html.includes('oct444444...44444'), 'edge preview should fall back to short address on homoglyph spoof');

    const cardRes = await onRequest({ request: new Request('https://octra.forum/og/card/t/4.png?v=test'), env: { ASSETS: mockAssets } });
    assert.equal(cardRes.status, 200);
    assert.equal(cardRes.headers.get('Content-Type'), 'image/png');
    assert.equal(cardRes.headers.get('Cross-Origin-Resource-Policy'), 'cross-origin');
    const cardBytes = new Uint8Array(await cardRes.arrayBuffer());
    assert.deepEqual(Array.from(cardBytes.subarray(0, 8)), [137, 80, 78, 71, 13, 10, 26, 10]);
    const dv = new DataView(cardBytes.buffer, cardBytes.byteOffset, cardBytes.byteLength);
    assert.equal(dv.getUint32(16, false), 1200);
    assert.equal(dv.getUint32(20, false), 630);

    const e2eCardRes = await onRequest({ request: new Request('https://octra.forum/og/card/t/9.png?v=test'), env: { ASSETS: mockAssets } });
    assert.equal(e2eCardRes.status, 200);
    assert.equal(e2eCardRes.headers.get('Content-Type'), 'image/png');

    const e2eRes = await onRequest({ request: new Request('https://octra.forum/t/9', { headers: { 'User-Agent': 'Twitterbot/1.0' } }), env: { ASSETS: mockAssets } });
    const e2eHtml = await e2eRes.text();
    assert.ok(e2eHtml.includes('encrypted topic | octra forum'));
    assert.ok(!e2eHtml.includes('ciphertext') && !e2eHtml.includes('secretbody'));
    assert.ok(e2eHtml.includes('/assets/og-card.png'));

    const humanRes = await onRequest({
      request: new Request('https://octra.forum/t/2', { headers: { 'User-Agent': 'Mozilla/5.0 Chrome/130.0', 'Sec-Fetch-Dest': 'document' } }),
      env: { ASSETS: mockAssets }
    });
    assert.equal(humanRes.status, 200);
    assert.ok(humanRes.headers.get('Content-Security-Policy').includes("default-src 'none'"));
    const humanHtml = await humanRes.text();
    assert.ok(humanHtml.includes('<title>octra forum</title>'));

    const okMedia = await onRequest({ request: new Request(`https://octra.forum/og/media/${rootCircle}/1.webp`), env: { ASSETS: mockAssets } });
    assert.equal(okMedia.status, 200);
    assert.equal(okMedia.headers.get('Content-Type'), 'image/webp');
    assert.equal(okMedia.headers.get('Cross-Origin-Resource-Policy'), 'cross-origin');
    assert.equal((await okMedia.arrayBuffer()).byteLength, Buffer.from(tinyWebpB64, 'base64').length);

    const badCircle = await onRequest({ request: new Request(`https://octra.forum/og/media/${foreignCircle}/1.webp`), env: { ASSETS: mockAssets } });
    assert.equal(badCircle.status, 404);

    const badSvg = await onRequest({ request: new Request(`https://octra.forum/og/media/${rootCircle}/2.png`), env: { ASSETS: mockAssets } });
    assert.equal(badSvg.status, 404);

    const privCircle = 'oct33333333333333333333333333333333333333333333';
    const privCfgRaw = JSON.stringify({ ...cfg, root_circle: privCircle });
    const privAssets = {
      async fetch(req) {
        if (new URL(req.url).pathname === '/forum.config.json') return new Response(privCfgRaw, { status: 200, headers: { 'Content-Type': 'application/json' } });
        return mockAssets.fetch(req);
      }
    };
    const prevFetch = globalThis.fetch;
    globalThis.fetch = async (url, init) => {
      const body = JSON.parse(init.body);
      const [cid, method] = body.params;
      if (cid === privCircle && method === 'get_meta') {
        return new Response(JSON.stringify({
          jsonrpc: '2.0', id: 1,
          result: { result: JSON.stringify({ shard_index: 1, title: 'Private Forum', categories: ['General'], privacy_mode: 1, thread_count: 1, post_count: 0, next_circle: '' }) }
        }), { status: 200 });
      }
      return prevFetch(url, init);
    };
    const privMedia = await onRequest({ request: new Request(`https://octra.forum/og/media/${privCircle}/1.webp`), env: { ASSETS: privAssets } });
    assert.equal(privMedia.status, 404);
  } finally {
    globalThis.fetch = origFetch;
  }
});

test('edge /rpc proxy enforces allowlist, caches reads, uses private upstream with token, and fails over cleanly', async () => {
  const { onRequest } = await import('../functions/[[path]].js');
  const cfgRaw = fs.readFileSync(path.join(ROOT, 'mirror', 'forum.config.json'), 'utf8');
  const mockAssets = {
    async fetch(req) {
      if (new URL(req.url).pathname === '/forum.config.json') {
        return new Response(cfgRaw, { status: 200, headers: { 'Content-Type': 'application/json' } });
      }
      return new Response('Not found', { status: 404 });
    }
  };
  const calls = [];
  let failPrimary = false;
  let failAll = false;
  let busyAll = false;
  const origFetch = globalThis.fetch;
  globalThis.fetch = async (url, init) => {
    const body = JSON.parse(init.body);
    const tok = init.headers?.['X-RPC-Token'] || '';
    calls.push({ url, method: body.method, tok });
    if (failAll) return new Response('bad gateway', { status: 502 });
    if (busyAll) return new Response(JSON.stringify({ jsonrpc: '2.0', id: 1, error: { code: -32005, message: 'Program view busy' } }), { status: 200 });
    if (url === 'https://rpc.example.internal/rpc' && failPrimary) {
      return new Response('bad gateway', { status: 502 });
    }
    if (body.method === 'octra_balance') {
      return new Response(JSON.stringify({ jsonrpc: '2.0', id: 1, result: { balance_raw: '1000000', nonce: 5, pending_nonce: 5 } }), { status: 200 });
    }
    if (body.method === 'circle_view') {
      return new Response(JSON.stringify({ jsonrpc: '2.0', id: 1, result: { result: '{"ok":true}' } }), { status: 200 });
    }
    if (body.method === 'octra_programCall') {
      return new Response(JSON.stringify({ jsonrpc: '2.0', id: 1, result: { result: '1467862' } }), { status: 200 });
    }
    if (body.method === 'octra_transaction') {
      return new Response(JSON.stringify({ jsonrpc: '2.0', id: 1, result: { status: 'confirmed', from: ALICE, to: BOB, amount_raw: '1000000' } }), { status: 200 });
    }
    if (body.method === 'octra_submit') {
      return new Response(JSON.stringify({ jsonrpc: '2.0', id: 1, result: { tx_hash: 'deadbeef' } }), { status: 200 });
    }
    if (body.method === 'octra_submitBatch') {
      const list = Array.isArray(body.params?.[0]) ? body.params[0] : [];
      return new Response(JSON.stringify({
        jsonrpc: '2.0',
        id: 1,
        result: {
          total: list.length,
          accepted: list.length,
          rejected: 0,
          results: list.map((tx, i) => ({ status: 'accepted', tx_hash: `batchhash${i}`, nonce: tx.nonce || i + 1 }))
        }
      }), { status: 200 });
    }
    return new Response(JSON.stringify({ jsonrpc: '2.0', id: 1, result: {} }), { status: 200 });
  };

  const env = {
    ASSETS: mockAssets,
    FORUM_RPC_UPSTREAM: 'https://rpc.example.internal/rpc',
    FORUM_RPC_TOKEN: 'secret-token-xyz'
  };

  try {
    const blocked = await onRequest({
      request: new Request('https://octra.forum/rpc', {
        method: 'POST',
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify({ jsonrpc: '2.0', id: 1, method: 'admin_shutdown', params: [] })
      }),
      env
    });
    assert.equal(blocked.status, 403);

    const r1 = await onRequest({
      request: new Request('https://octra.forum/rpc', {
        method: 'POST',
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify({ jsonrpc: '2.0', id: 7, method: 'circle_view', params: [CHILD, 'get_boards', []] })
      }),
      env
    });
    assert.equal(r1.status, 200);
    assert.equal(r1.headers.get('X-RPC-Cache'), 'MISS');
    const r1Fetched = Number(r1.headers.get('X-RPC-Fetched') || 0);
    assert.ok(r1Fetched > 0, 'MISS should report X-RPC-Fetched timestamp');
    assert.equal((await r1.json()).id, 7);
    assert.equal(calls.length, 1);
    assert.equal(calls[0].url, 'https://rpc.example.internal/rpc');
    assert.equal(calls[0].tok, 'secret-token-xyz');

    const r2 = await onRequest({
      request: new Request('https://octra.forum/rpc', {
        method: 'POST',
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify({ jsonrpc: '2.0', id: 8, method: 'circle_view', params: [CHILD, 'get_boards', []] })
      }),
      env
    });
    assert.equal(r2.status, 200);
    assert.equal(r2.headers.get('X-RPC-Cache'), 'HIT-MEM');
    assert.equal(Number(r2.headers.get('X-RPC-Fetched') || 0), r1Fetched);
    assert.equal((await r2.json()).id, 8);
    assert.equal(calls.length, 1);

    const r2Fresh = await onRequest({
      request: new Request('https://octra.forum/rpc', {
        method: 'POST',
        headers: { 'Content-Type': 'application/json', 'X-Fresh': '1' },
        body: JSON.stringify({ jsonrpc: '2.0', id: 81, method: 'circle_view', params: [CHILD, 'get_boards', []] })
      }),
      env
    });
    assert.equal(r2Fresh.status, 200);
    assert.equal(r2Fresh.headers.get('X-RPC-Cache'), 'MISS');
    assert.ok(Number(r2Fresh.headers.get('X-RPC-Fetched') || 0) >= r1Fetched);
    assert.equal(calls.length, 2);

    failPrimary = true;
    const r3 = await onRequest({
      request: new Request('https://octra.forum/rpc', {
        method: 'POST',
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify({ jsonrpc: '2.0', id: 9, method: 'octra_transaction', params: ['tx123'] })
      }),
      env
    });
    assert.equal(r3.status, 200);
    assert.equal((await r3.json()).result.status, 'confirmed');
    const fallbackCall = calls.find((c) => c.url === 'https://octra.network/rpc');
    assert.ok(fallbackCall, 'should fail over to public upstream when primary fails');
    assert.equal(fallbackCall.tok, '', 'must never send private token to public fallback upstream');

    const sub = await onRequest({
      request: new Request('https://octra.forum/rpc', {
        method: 'POST',
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify({ jsonrpc: '2.0', id: 10, method: 'octra_submit', params: [{}] })
      }),
      env
    });
    assert.equal(sub.status, 200);
    assert.equal(sub.headers.get('X-RPC-Cache'), 'MISS');
    assert.equal((await sub.json()).result.tx_hash, 'deadbeef');

    const batch = await onRequest({
      request: new Request('https://octra.forum/rpc', {
        method: 'POST',
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify({ jsonrpc: '2.0', id: 11, method: 'octra_submitBatch', params: [[{ nonce: 1 }, { nonce: 2 }, { nonce: 3 }]] })
      }),
      env
    });
    assert.equal(batch.status, 200);
    assert.equal(batch.headers.get('X-RPC-Cache'), 'MISS');
    const batchBody = await batch.json();
    assert.equal(batchBody.result.accepted, 3);
    assert.equal(batchBody.result.results[2].tx_hash, 'batchhash2');

    failPrimary = false;
    const b1 = await onRequest({
      request: new Request('https://octra.forum/rpc', {
        method: 'POST',
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify({ jsonrpc: '2.0', id: 12, method: 'octra_balance', params: [ALICE] })
      }),
      env
    });
    assert.equal(b1.status, 200);
    assert.equal(b1.headers.get('X-RPC-Cache'), 'MISS');

    failAll = true;
    const bFreshFail = await onRequest({
      request: new Request('https://octra.forum/rpc', {
        method: 'POST',
        headers: { 'Content-Type': 'application/json', 'X-Fresh': '1' },
        body: JSON.stringify({ jsonrpc: '2.0', id: 13, method: 'octra_balance', params: [ALICE] })
      }),
      env
    });
    assert.equal(bFreshFail.status, 502);
    assert.equal(bFreshFail.headers.get('X-RPC-Cache'), 'ERR');

    failAll = false;
    const cvTs = Date.now();
    const cv1 = await onRequest({
      request: new Request('https://octra.forum/rpc', {
        method: 'POST',
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify({ jsonrpc: '2.0', id: 14, method: 'circle_view', params: [CHILD, 'get_meta', []] })
      }),
      env
    });
    assert.equal(cv1.status, 200);
    assert.equal(cv1.headers.get('X-RPC-Cache'), 'MISS');

    busyAll = true;
    const bFreshBusy = await onRequest({
      request: new Request('https://octra.forum/rpc', {
        method: 'POST',
        headers: { 'Content-Type': 'application/json', 'X-Fresh': '1' },
        body: JSON.stringify({ jsonrpc: '2.0', id: 15, method: 'circle_view', params: [CHILD, 'get_meta', []] })
      }),
      env
    });
    assert.equal(bFreshBusy.headers.get('X-RPC-Cache'), 'MISS-ERR');
    assert.equal((await bFreshBusy.json()).error.code, -32005);

    const waitStale = Math.max(0, 4100 - (Date.now() - cvTs));
    if (waitStale > 0) await new Promise((r) => setTimeout(r, waitStale));
    const bStale = await onRequest({
      request: new Request('https://octra.forum/rpc', {
        method: 'POST',
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify({ jsonrpc: '2.0', id: 16, method: 'circle_view', params: [CHILD, 'get_meta', []] })
      }),
      env
    });
    assert.equal(bStale.status, 200);
    assert.equal(bStale.headers.get('X-RPC-Cache'), 'STALE');
    busyAll = false;

    const cfgObj = JSON.parse(cfgRaw);
    const oracleProg = cfgObj.price_oracle?.program;
    assert.ok(oracleProg, 'forum.config.json should define price_oracle.program');

    const badProg = await onRequest({
      request: new Request('https://octra.forum/rpc', {
        method: 'POST',
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify({ jsonrpc: '2.0', id: 16, method: 'octra_programCall', params: [CHILD, 'get_price', ['oct-usd', 60]] })
      }),
      env
    });
    assert.equal(badProg.status, 403);

    const badFn = await onRequest({
      request: new Request('https://octra.forum/rpc', {
        method: 'POST',
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify({ jsonrpc: '2.0', id: 17, method: 'octra_programCall', params: [oracleProg, 'vote_price', ['oct-usd', 1]] })
      }),
      env
    });
    assert.equal(badFn.status, 403);

    const p1 = await onRequest({
      request: new Request('https://octra.forum/rpc', {
        method: 'POST',
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify({ jsonrpc: '2.0', id: 18, method: 'octra_programCall', params: [oracleProg, 'get_price', ['oct-usd', 60]] })
      }),
      env
    });
    assert.equal(p1.status, 200);
    assert.equal(p1.headers.get('X-RPC-Cache'), 'MISS');
    assert.equal((await p1.json()).result.result, '1467862');

    const p2 = await onRequest({
      request: new Request('https://octra.forum/rpc', {
        method: 'POST',
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify({ jsonrpc: '2.0', id: 19, method: 'octra_programCall', params: [oracleProg, 'get_price', ['oct-usd', 60]] })
      }),
      env
    });
    assert.equal(p2.status, 200);
    assert.equal(p2.headers.get('X-RPC-Cache'), 'HIT-MEM');
    assert.equal((await p2.json()).result.result, '1467862');
  } finally {
    globalThis.fetch = origFetch;
  }
});

test('dynamic circle_call effort scaling covers mainnet storage growth and tip headroom', async () => {
  const { estimateCircleCallWork, Rpc } = await import('../cli/forum.mjs');
  const liveMeta = { kv_entries: 82, kv_bytes: 125056 };
  const bigMeta = { kv_entries: 250, kv_bytes: 350000 };
  const hugeMeta = { kv_entries: 5000, kv_bytes: 10000000 };

  const liveVote = estimateCircleCallWork('vote', liveMeta, 24);
  const liveMedia = estimateCircleCallWork('put_media', liveMeta, 60000);
  const liveTip = estimateCircleCallWork('tip', liveMeta, 16);
  assert.ok(liveVote >= 2000000n && liveVote < 3000000n, `unexpected liveVote=${liveVote}`);
  assert.ok(liveMedia > liveVote && liveMedia >= 2200000n, `unexpected liveMedia=${liveMedia}`);
  assert.ok(liveTip >= 3600000n, `live tip work ${liveTip} lacks 2x headroom over 1.82M mainnet effort`);
  assert.ok(estimateCircleCallWork('tip', bigMeta, 16) > 6500000n);
  assert.equal(estimateCircleCallWork('tip', hugeMeta, 16), 20000000n);

  const origFetch = globalThis.fetch;
  globalThis.fetch = async (url, init) => {
    const body = JSON.parse(init.body);
    if (body.method === 'octra_runtimeVersion') {
      return new Response(JSON.stringify({ jsonrpc: '2.0', id: 1, result: { chain_id: 'octra-mainnet', tx_signing: { mode: 'opening', domain: 'octra-mainnet' } } }), { status: 200 });
    }
    if (body.method === 'octra_recommendedFee') {
      return new Response(JSON.stringify({ jsonrpc: '2.0', id: 1, result: { minimum: '1000', recommended: '1125', limit: '100000', work_per_raw: '1000', work_cap: '154000000' } }), { status: 200 });
    }
    return new Response(JSON.stringify({ jsonrpc: '2.0', id: 1, result: {} }), { status: 200 });
  };
  try {
    const rpc = new Rpc('https://octra.network/rpc');
    const voteOu = Number(await rpc.resolveFee('circle_call', 10000, 0, { method: 'vote', meta: liveMeta, payloadBytes: 24 }));
    const tipOu = Number(await rpc.resolveFee('circle_call', 10000, 0, { method: 'tip', meta: liveMeta, payloadBytes: 16 }));
    const bigTipOu = Number(await rpc.resolveFee('circle_call', 10000, 0, { method: 'tip', meta: bigMeta, payloadBytes: 16 }));
    assert.ok(voteOu >= 2080 && voteOu < 3000, `voteOu=${voteOu}`);
    assert.ok(tipOu >= 3700 && tipOu < 5000, `tipOu=${tipOu}`);
    assert.ok(bigTipOu >= 7000 && bigTipOu <= 20000, `bigTipOu=${bigTipOu}`);
  } finally {
    globalThis.fetch = origFetch;
  }
});

test('v2.10 supports 16 KB topics and spillover replies with zero storage drift', () => {
  const h = new MockHost();
  assert.equal(h.update(OWNER, 'init', ['Forum', 'Board', 'General']).code, 0);
  const longTitle = 'T'.repeat(200);
  const longTopic = 'A'.repeat(16384);
  assert.equal(h.update(ALICE, 'create_thread', [0, 'T'.repeat(201), 'ok', '']).code, 131);
  assert.equal(h.update(ALICE, 'create_thread', [0, longTitle, 'A'.repeat(16385), '']).code, 131);
  assert.equal(h.update(ALICE, 'create_thread', [0, longTitle, longTopic, '']).code, 0);
  const th = h.viewJson('get_thread', [1]);
  assert.equal(th.title, longTitle);
  assert.equal(th.body, longTopic);

  const shortReply = 'short reply';
  const longReply1 = 'R'.repeat(16384);
  const longReply2 = 'E'.repeat(9000);
  assert.equal(h.update(BOB, 'create_reply', [1, 0, 'X'.repeat(16385), '']).code, 140);
  assert.equal(h.update(BOB, 'create_reply', [1, 0, shortReply, '']).code, 0);
  assert.equal(h.update(ALICE, 'create_reply', [1, 0, longReply1, '']).code, 0);

  let rp = h.viewJson('get_replies', [1, 0, 50]);
  assert.equal(rp.replies.length, 2);
  assert.equal(rp.replies[0].body, shortReply);
  assert.equal(rp.replies[1].body, longReply1);
  assert.ok(h.kv.has('b1:2'), 'spilled reply body key must exist');
  assert.ok(!h.kv.has('b1:1'), 'short reply stays inline');

  const threads = h.viewJson('get_threads', [-1, 1, 20]);
  assert.equal(threads.threads[0].last_activity.seq, 2);
  assert.equal(threads.threads[0].last_activity.author, ALICE);

  assert.equal(h.update(OWNER, 'mod_action', ['hide', 1, 2, 'mod hide']).code, 0);
  rp = h.viewJson('get_replies', [1, 0, 50]);
  assert.equal(rp.replies[1].hidden, true);
  assert.equal(rp.replies[1].body, '');
  assert.equal(h.update(OWNER, 'mod_action', ['unhide', 1, 2, 'restore']).code, 0);
  rp = h.viewJson('get_replies', [1, 0, 50]);
  assert.equal(rp.replies[1].hidden, false);
  assert.equal(rp.replies[1].body, longReply1);

  assert.equal(h.update(ALICE, 'edit_post', [1, 1, 2, '', longReply2, '']).code, 0);
  assert.equal(h.viewJson('get_replies', [1, 0, 50]).replies[1].body, longReply2);
  assert.equal(h.update(ALICE, 'edit_post', [1, 1, 2, '', 'trimmed', '']).code, 0);
  assert.ok(!h.kv.has('b1:2'), 'shrinking spilled reply deletes spillover key');
  assert.equal(h.viewJson('get_replies', [1, 0, 50]).replies[1].body, 'trimmed');

  assert.equal(h.update(BOB, 'edit_post', [1, 1, 1, '', longReply2, '']).code, 0);
  assert.ok(h.kv.has('b1:1'), 'growing short reply allocates spillover key');
  assert.equal(h.viewJson('get_replies', [1, 0, 50]).replies[0].body, longReply2);

  const meta = h.viewJson('get_meta', []);
  assert.equal(meta.version, 'forum-wasm/2.10');
  let actualEntries = 0;
  let actualBytes = 0;
  for (const [k, v] of h.kv.entries()) {
    if (k === 'm') continue;
    actualEntries++;
    actualBytes += Buffer.byteLength(k) + v.length;
  }
  assert.equal(meta.kv_entries, actualEntries);
  assert.equal(meta.kv_bytes, actualBytes);

  assert.equal(h.update(OWNER, 'set_gate', [0, 1, 'aa'.repeat(16)]).code, 0);
  const ctTitle = 'E2E2:' + 'A'.repeat(240);
  const ctBody = 'E2E2:' + 'B'.repeat(24570);
  assert.equal(h.update(ALICE, 'create_thread', [0, ctTitle, ctBody, '']).code, 0);
  assert.equal(h.update(BOB, 'create_reply', [2, 0, ctBody, '']).code, 0);
  assert.equal(h.viewJson('get_replies', [2, 0, 10]).replies[0].body, ctBody);
});
