#!/usr/bin/env node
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
            JSON.parse(req.params[0].val); // verifies valid JSON payload!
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

test('manifest includes v2.7 methods and binary stays ultra-compact', () => {
  assert.ok(WASM_BYTES.length <= 28000, `wasm size ${WASM_BYTES.length} > 28000`);
  const m = new MockHost().manifest();
  const names = new Set(m.methods.map((x) => x.name));
  for (const req of ['get_boards', 'import_user', 'sweep', 'index_boards', 'spawn_next', 'seal_next', 'set_policy']) {
    assert.ok(names.has(req), `missing manifest method ${req}`);
  }
});

test('C1 & H10 & L11: two-phase owner-only rollover, archived moderation, and corrupt meta protection (M14)', () => {
  const h = new MockHost();
  assert.equal(h.update(OWNER, 'init', ['Test Forum', 'Desc', 'General,Dev,Meta']).code, 0);
  assert.equal(h.update(ALICE, 'init', ['Hijack', '', 'General']).code, 110);
  assert.equal(h.update(OWNER, 'set_role', [ADMIN, 2]).code, 0);
  assert.equal(h.update(OWNER, 'set_role', [MOD1, 1]).code, 0);
  assert.equal(h.update(ALICE, 'create_thread', [0, 'Hello', 'World', '']).code, 0);

  // Non-owner admin cannot spawn_next or seal_next (H10)
  assert.equal(h.update(ADMIN, 'spawn_next', ['AAAA'.repeat(8)]).code, 190);
  assert.equal(h.update(ADMIN, 'seal_next', [CHILD]).code, 190);

  // N1: spawn_next rejects short payload (<16) and succeeds fast with real ~36KB base64 WASM payload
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

  // Phase 2: owner seals parent
  assert.equal(h.update(OWNER, 'seal_next', [CHILD]).code, 0);
  meta = h.viewJson('get_meta');
  assert.equal(meta.archived, true);
  assert.equal(meta.next_circle, CHILD);

  // Archived circle blocks new threads & pin/lock, ALLOWS hide/unhide/ban/sweep/re-seal (H10)
  assert.equal(h.update(ALICE, 'create_thread', [0, 'Blocked', 'Body', '']).code, 101);
  assert.equal(h.update(MOD1, 'mod_action', ['pin', 1, 0, '']).code, 101);
  assert.equal(h.update(MOD1, 'mod_action', ['hide', 1, 0, 'illegal']).code, 0);
  assert.equal(h.viewJson('get_thread', [1]).hidden, true);
  assert.equal(h.update(MOD1, 'set_ban', [ALICE, 1, 'spam']).code, 0);
  assert.equal(h.update(OWNER, 'seal_next', [mkAddr(1000)]).code, 0);

  // M14: corrupt meta key 'm' fails closed (61) and blocks re-init
  h.kv.set('m', Buffer.from([1, 0, 2]));
  assert.equal(h.update(ALICE, 'init', ['Takeover', '', 'General']).code, 61);
});

test('C3 & H1(Codex): import_user migrates roles, bans, allowlist, rep, handles, and vaults', () => {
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
  // Hijacking migrated handle fails
  assert.equal(h.update(ADMIN, 'register_account', ['alice', 'V2:' + 'B'.repeat(120), '', '']).code, 119);

  // N10: imported users have joined=0 so reg_cd NEVER locks them out after rollover
  assert.equal(h.viewJson('get_user', [ALICE]).joined, 0);
  assert.equal(h.update(OWNER, 'set_policy', [5000, 0, 0, 0, 0, 0, 60]).code, 0);
  assert.equal(h.update(ALICE, 'create_thread', [0, 'Migrated', 'Still works!', '']).code, 0);
});

test('R2-H1: same-value legacy vote (1 -> 1 -> 1) persists V bucket and cannot double-vote', () => {
  const h = new MockHost();
  assert.equal(h.update(OWNER, 'init', ['Votes', '', 'General']).code, 0);
  assert.equal(h.update(ALICE, 'create_thread', [0, 'Legacy', 'Post', '']).code, 0);
  const legAddr = mkAddr(888);
  const legBuf = Buffer.concat([Buffer.from([1, 0, 47, 0]), Buffer.from(legAddr, 'utf8'), Buffer.from([1])]);
  h.kv.set('v0:1:0', legBuf);
  // Repeat same vote 1 -> 1: migrates legacy v0:1:0 into sharded V bucket, diff=0, score stays 0
  const r1 = h.update(legAddr, 'vote', [0, 1, 0, 1]);
  assert.equal(r1.code, 0);
  assert.equal(r1.value, 0);
  assert.equal(h.kv.has('v0:1:0'), false);
  assert.equal(h.view('get_vote', [0, 1, 0, legAddr]).value, 1);
  // Repeating again must still return diff=0 (no +1 double-vote!)
  const r2 = h.update(legAddr, 'vote', [0, 1, 0, 1]);
  assert.equal(r2.code, 0);
  assert.equal(r2.value, 0);
  assert.equal(h.viewJson('get_thread', [1]).score, 0);
  assert.equal(h.viewJson('get_user', [ALICE]).rep, 0);
});

test('Codex H1/N2 & L2: membership-only users indexed for rollover; non-owner admin cannot demote peer admin', () => {
  const h = new MockHost();
  assert.equal(h.update(OWNER, 'init', ['Gated', '', 'General', '', 1, 0, 1, '']).code, 0);
  const ADMIN2 = mkAddr(77);
  const MEMBER_ONLY = mkAddr(78);
  assert.equal(h.update(OWNER, 'set_role', [ADMIN, 2]).code, 0);
  assert.equal(h.update(OWNER, 'set_role', [ADMIN2, 2]).code, 0);
  // L2: Admin cannot demote peer Admin, Owner can
  assert.equal(h.update(ADMIN, 'set_role', [ADMIN2, 0]).code, 201);
  assert.equal(h.update(OWNER, 'set_role', [ADMIN2, 1]).code, 0);
  // Codex H1: set_member(MEMBER_ONLY, 1) indexes user in get_users even before they post
  assert.equal(h.update(OWNER, 'set_member', [MEMBER_ONLY, 1]).code, 0);
  const users = h.viewJson('get_users', [1, 50]).users;
  assert.ok(users.some((u) => u.addr === MEMBER_ONLY), 'membership-only user missing from get_users');
});

test('Codex H3 & N9: index_boards clears removed+restored boards and supports chunked reindex', () => {
  const h = new MockHost();
  assert.equal(h.update(OWNER, 'init', ['Boards', '', 'General,Dev,Meta']).code, 0);
  assert.equal(h.update(OWNER, 'create_thread', [0, 'T1', 'Body', '']).code, 0);
  assert.equal(h.update(OWNER, 'create_thread', [2, 'T2', 'Body', '']).code, 0);
  assert.equal(h.update(OWNER, 'create_thread', [2, 'T3', 'Body', '']).code, 0);
  // Shrink categories to 1, reindex (must clear board 2 even though cat_count=1!), then restore 3 boards and chunk-reindex
  assert.equal(h.update(OWNER, 'set_config', ['Boards', '', 'General']).code, 0);
  assert.equal(h.update(OWNER, 'index_boards', [1, 2]).code, 0);
  assert.equal(h.update(OWNER, 'index_boards', [3, 2]).code, 0);
  assert.equal(h.update(OWNER, 'set_config', ['Boards', '', 'General,Dev,Meta']).code, 0);
  const b = h.viewJson('get_boards').boards;
  assert.equal(b[0].count, 1);
  assert.equal(b[2].count, 2);
  const metaThreads = h.viewJson('get_threads', [2, 1, 20]).threads;
  assert.deepEqual(metaThreads.map((t) => t.tid), [3, 2]);
});

test('H1: private mode 1 rejects plaintext threads, replies, edits, and raster media', () => {
  const h = new MockHost();
  assert.equal(h.update(OWNER, 'init', ['Secret', 'E2E', 'General', '', 1, 1, 0, 'deadbeef']).code, 0);
  assert.equal(h.update(ALICE, 'create_thread', [0, 'Plain Title', 'Plain Body', '']).code, 133);
  assert.equal(h.update(ALICE, 'put_media', ['image/webp', 'AAAA'.repeat(10)]).code, 245);
  assert.equal(h.update(ALICE, 'put_media', ['application/octet-stream', 'AAAA'.repeat(10)]).code, 0);
  const ct = 'E2E2:' + 'A'.repeat(40);
  assert.equal(h.update(ALICE, 'create_thread', [0, ct, ct, '/kv/1']).code, 0);
  assert.equal(h.update(ALICE, 'create_reply', [1, 0, 'Plain reply', '']).code, 133);
  assert.equal(h.update(ALICE, 'create_reply', [1, 0, ct, '']).code, 0);
  assert.equal(h.update(ALICE, 'edit_post', [0, 1, 0, ct, 'Plain edit', '']).code, 133);
  assert.equal(h.update(ALICE, 'edit_post', [0, 1, 0, ct, 'E2E1:' + 'B'.repeat(40), '']).code, 0);
});

test('H2: reg_paused, reg_cd, and post_cd block unseen callers without breaking media+post flow', () => {
  const h = new MockHost();
  assert.equal(h.update(OWNER, 'init', ['Guarded', '', 'General']).code, 0);
  assert.equal(h.update(OWNER, 'create_thread', [0, 'Seed', 'Seed body', '']).code, 0);
  // Enable reg_paused (flags=2)
  assert.equal(h.update(OWNER, 'set_policy', [0, 0, 0, 0, 0, 2, 60]).code, 0);
  assert.equal(h.update(ALICE, 'create_thread', [0, 'A', 'B', '']).code, 251);
  assert.equal(h.update(ALICE, 'put_media', ['image/webp', 'AAAA'.repeat(5)]).code, 251);
  assert.equal(h.update(ALICE, 'vote', [0, 1, 0, 1]).code, 251);
  assert.equal(h.update(ALICE, 'set_profile', ['Alice', 'Hi']).code, 251);

  // Unpause reg, enable reg_cd=50 and post_cd=10
  assert.equal(h.update(OWNER, 'set_policy', [50, 10, 0, 0, 0, 0, 60]).code, 0);
  // Unseen caller blocked by reg_cd on thread/media/vote
  assert.equal(h.update(ALICE, 'create_thread', [0, 'A', 'B', '']).code, 252);
  assert.equal(h.update(ALICE, 'put_media', ['image/webp', 'AAAA'.repeat(5)]).code, 252);
  assert.equal(h.update(ALICE, 'vote', [0, 1, 0, 1]).code, 252);
  // Register Alice at epoch 1000
  assert.equal(h.update(ALICE, 'register_account', ['alice', 'V2:' + 'C'.repeat(120), '', '']).code, 0);
  h.epoch = 1049;
  assert.equal(h.update(ALICE, 'create_thread', [0, 'TooSoon', 'Body', '']).code, 252);
  h.epoch = 1050;
  // Upload image then immediately post thread in same epoch: succeeds!
  assert.equal(h.update(ALICE, 'put_media', ['image/webp', 'AAAA'.repeat(5)]).code, 0);
  assert.equal(h.update(ALICE, 'create_thread', [0, 'WithImg', 'Body', '/kv/1']).code, 0);
  // Second upload or post within post_cd=10 blocked!
  assert.equal(h.update(ALICE, 'put_media', ['image/webp', 'AAAA'.repeat(5)]).code, 253);
  assert.equal(h.update(ALICE, 'create_reply', [2, 0, 'Fast', '']).code, 253);
  assert.equal(h.update(ALICE, 'flag', [0, 1, 0, 'spam']).code, 253);
  h.epoch = 1060;
  assert.equal(h.update(ALICE, 'create_reply', [2, 0, 'Allowed', '']).code, 0);
});

test('M5: reserved names, leetspeak, Cyrillic homoglyphs, and invisible chars blocked', () => {
  const h = new MockHost();
  assert.equal(h.update(OWNER, 'init', ['Forum', '', 'General']).code, 0);
  for (const bad of ['octra', 'Octra_Labs', '0ctra', 'Octra Team', 'lambda0xe', 'octralex', 'Octra!', 'Оctra', 'оctrа', 'octrаlеx']) {
    assert.equal(h.update(ALICE, 'set_profile', [bad, '']).code, 121, `should reject ${bad}`);
  }
  assert.equal(h.update(ALICE, 'set_profile', ['Ali\u200bce', '']).code, 120);
  assert.equal(h.update(ALICE, 'set_profile', ['Ali\u00adce', '']).code, 120);
  assert.equal(h.update(ALICE, 'set_profile', ['Ali\u2060ce', '']).code, 120);
  assert.equal(h.update(ALICE, 'set_profile', ['Alice', 'Clean bio']).code, 0);
});

test('H3(Codex) & M6 & H3(Claude): indexed boards beyond 400 threads, get_boards, UTF-8 preview, bounded replies', () => {
  const h = new MockHost();
  assert.equal(h.update(OWNER, 'init', ['Big', '', 'General,Dev,Meta']).code, 0);
  // Put 10 threads in board 0, then 420 threads in board 1
  for (let i = 0; i < 10; i++) {
    assert.equal(h.update(OWNER, 'create_thread', [0, `Gen ${i}`, '🔥'.repeat(100), '']).code, 0);
  }
  for (let i = 0; i < 420; i++) {
    assert.equal(h.update(OWNER, 'create_thread', [1, `Dev ${i}`, 'Body', '']).code, 0);
  }
  const boards = h.viewJson('get_boards');
  assert.equal(boards.boards.length, 3);
  assert.equal(boards.boards[0].count, 10);
  assert.equal(boards.boards[0].latest.tid, 10);
  assert.equal(boards.boards[1].count, 420);
  assert.equal(boards.boards[2].count, 0);
  assert.equal(boards.boards[2].latest, null);

  // Board 0 threads are >400 behind latest tid, yet fully visible with exact total!
  const g0 = h.viewJson('get_threads', [0, 1, 20]);
  assert.equal(g0.total, 10);
  assert.equal(g0.threads.length, 10);
  // Preview truncated safely without splitting UTF-8 4-byte emoji
  assert.ok(Buffer.byteLength(g0.threads[0].body, 'utf8') <= 256);
  assert.ok(!g0.threads[0].body.includes('\uFFFD'));
  // Full thread keeps full 400-byte emoji body
  assert.equal(h.viewJson('get_thread', [10]).body, '🔥'.repeat(100));
  // Out-of-range page returns empty array cleanly
  assert.deepEqual(h.viewJson('get_threads', [0, 99999999, 20]).threads, []);

  // Bounded get_replies with next_offset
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

test('H4: 500 voters hash-sharded cleanly, flip & clear accurate', () => {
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

  // Legacy single-key v0:1:0 voter read + migration
  const legAddr = mkAddr(777);
  const legBuf = Buffer.concat([Buffer.from([1, 0, 47, 0]), Buffer.from(legAddr, 'utf8'), Buffer.from([1])]);
  h.kv.set('v0:1:0', legBuf);
  assert.equal(h.view('get_vote', [0, 1, 0, legAddr]).value, 1);
  assert.equal(h.update(legAddr, 'vote', [0, 1, 0, -1]).value, -2);
  assert.equal(h.kv.has('v0:1:0'), false);
  assert.equal(h.view('get_vote', [0, 1, 0, legAddr]).value, -1);
});

test('H8 & Codex M5: tip transfer happens before KV writes, rollback on failure, owner sweep', () => {
  const h = new MockHost();
  assert.equal(h.update(OWNER, 'init', ['Tips', '', 'General']).code, 0);
  assert.equal(h.update(ALICE, 'create_thread', [0, 'TipMe', 'Body', '']).code, 0);

  // Failed oct_transfer must leave tip counters untouched
  h.failTransfer = true;
  assert.equal(h.update(BOB, 'tip', [0, 1, 0], 50000).code, 177);
  assert.equal(h.viewJson('get_thread', [1]).tips, 0);
  assert.equal(h.viewJson('get_user', [ALICE]).tips_in, 0);
  assert.equal(h.viewJson('get_user', [BOB]).tips_out, 0);

  // Successful transfer updates all totals
  h.failTransfer = false;
  assert.equal(h.update(BOB, 'tip', [0, 1, 0], 50000).code, 0);
  assert.equal(h.viewJson('get_thread', [1]).tips, 50000);
  assert.equal(h.viewJson('get_user', [ALICE]).tips_in, 50000);
  assert.equal(h.viewJson('get_user', [BOB]).tips_out, 50000);
  assert.deepEqual(h.transfers[0], { to: ALICE, amount: 50000 });

  // Owner sweep rescues stuck OCT; non-owner blocked
  assert.equal(h.update(BOB, 'sweep', [BOB, 10000]).code, 190);
  assert.equal(h.update(OWNER, 'sweep', [OWNER, 10000]).code, 0);
  assert.deepEqual(h.transfers[1], { to: OWNER, amount: 10000 });
});

test('M1, M15, L1, L2: mod edit logging, role ban hierarchy, zero storage drift, corrupt bucket abort', () => {
  const h = new MockHost();
  assert.equal(h.update(OWNER, 'init', ['Mod', '', 'General']).code, 0);
  assert.equal(h.update(OWNER, 'set_role', [ADMIN, 2]).code, 0);
  assert.equal(h.update(OWNER, 'set_role', [MOD1, 1]).code, 0);
  assert.equal(h.update(OWNER, 'set_role', [MOD2, 1]).code, 0);
  assert.equal(h.update(ALICE, 'create_thread', [0, 'Orig', 'Body', '']).code, 0);
  assert.equal(h.update(ALICE, 'create_reply', [1, 0, 'Reply1', '']).code, 0);

  // M1: mod editing Alice's post logs 'edit' in mod_log
  assert.equal(h.update(MOD1, 'edit_post', [0, 1, 0, '', 'Moderated body', '']).code, 0);
  const logs = h.viewJson('get_mod_log', [0, 10]).logs;
  assert.equal(logs[0].action, 'edit');
  assert.equal(logs[0].target, '1');

  // L2: mod cannot ban peer mod; admin can ban mod; admin cannot ban admin
  assert.equal(h.update(MOD1, 'set_ban', [MOD2, 1, 'peer']).code, 212);
  assert.equal(h.update(ADMIN, 'set_ban', [MOD2, 1, 'ok']).code, 0);
  assert.equal(h.update(ADMIN, 'set_ban', [ADMIN, 1, 'self']).code, 212);

  // L1: repeated member add/del does not drift kv_entries or kv_bytes
  const before = h.viewJson('get_meta');
  for (let i = 0; i < 5; i++) {
    assert.equal(h.update(OWNER, 'set_member', [ALICE, 1]).code, 0);
    assert.equal(h.update(OWNER, 'set_member', [ALICE, 0]).code, 0);
  }
  const after = h.viewJson('get_meta');
  // Only mod_log bucket grew; a<ALICE> entry was deleted and accounted cleanly
  assert.equal(h.kv.has('a' + ALICE), false);
  assert.ok(after.kv_entries <= before.kv_entries + 1, `kv_entries drifted: ${before.kv_entries} -> ${after.kv_entries}`);

  // M15: corrupt reply bucket aborts write with err(62)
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

  // Decrypt CLI E2E2 ciphertext via browser WebCrypto API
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

test('R3-H1 & R3-H2: atomic successor read_only lock and exact rollover reconciliation (handle swap, revocation, cleared bio)', () => {
  const h = new MockHost();
  const PARENT = mkAddr(500);
  // R3-H2: initializing a successor with non-empty prev_circle atomically enters read_only=true!
  assert.equal(h.update(OWNER, 'init', ['Child', 'Desc', 'General', PARENT, 2, 0, 1, '']).code, 0);
  const m = h.viewJson('get_meta');
  assert.equal(m.version, 'forum-wasm/2.7');
  assert.equal(m.read_only, true);
  // Even an allowlisted user or ungated successor blocks writes with 250 immediately after init!
  const hPub = new MockHost();
  assert.equal(hPub.update(OWNER, 'init', ['PubChild', 'Desc', 'General', PARENT, 2, 0, 0, '']).code, 0);
  assert.equal(hPub.viewJson('get_meta').read_only, true);
  assert.equal(hPub.update(ALICE, 'register_account', ['squat', 'V2:' + 'A'.repeat(120), '', '']).code, 250);
  assert.equal(hPub.update(ALICE, 'create_thread', [0, 'No', 'Blocked', '']).code, 250);

  // Pass 1: Alice has handle name1, bio 'OldBio', allowlisted; Bob has no account yet, allowlisted
  const vA = `${OWNER}\ntx1\nV2:${'A'.repeat(120)}`;
  const vB = `${OWNER}\ntx2\nV2:${'B'.repeat(120)}`;
  assert.equal(h.update(OWNER, 'import_user', [ALICE, 8, 5, 1, 'AliceOld', 'OldBio', 'name1', vA]).code, 0);
  assert.equal(h.update(OWNER, 'import_user', [BOB, 8, 0, 0, 'BobOld', 'BobBio', '', '']).code, 0);
  assert.equal(h.view('get_member', [ALICE]).value, true);
  assert.equal(h.view('get_member', [BOB]).value, true);
  assert.equal(h.viewJson('get_account', ['name1']).poster, ALICE);

  // Mid-migration on parent: Alice renames name1->name2, clears bio, AND loses allowlist; Bob takes handle name1!
  // Reconcile Bob BEFORE Alice (newest-first order, the exact stress case Claude flagged!):
  assert.equal(h.update(OWNER, 'import_user', [BOB, 8, 1, 1, 'BobNew', '', 'name1', vB]).code, 0);
  assert.equal(h.update(OWNER, 'import_user', [ALICE, 0, 6, 2, '', '', 'name2', vA]).code, 0);

  // Exact parity verified: name1->Bob (not clobbered by Alice's cleanup!), name2->Alice, Alice bio cleared, Alice revoked!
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

test('R3-M1: chunked index_boards blocks concurrent create_thread (259) and prevents duplicate board entries', () => {
  const h = new MockHost();
  assert.equal(h.update(OWNER, 'init', ['Boards', '', 'General,Dev,Meta']).code, 0);
  assert.equal(h.update(OWNER, 'create_thread', [0, 'T1', 'Body', '']).code, 0);
  assert.equal(h.update(OWNER, 'create_thread', [2, 'T2', 'Body', '']).code, 0);
  assert.equal(h.update(OWNER, 'create_thread', [2, 'T3', 'Body', '']).code, 0);
  // Start chunked rebuild: chunk 1 indexes tids 1..2, leaving tid 3 pending
  assert.equal(h.update(OWNER, 'set_config', ['Boards', '', 'General']).code, 0);
  assert.equal(h.update(OWNER, 'index_boards', [1, 2]).code, 0);
  // Concurrent create_thread (even by Owner!) blocked with 259 while rebuild is incomplete; out-of-order chunk also 259
  assert.equal(h.update(OWNER, 'create_thread', [2, 'T4', 'MidRebuild', '']).code, 259);
  assert.equal(h.update(OWNER, 'index_boards', [2, 2]).code, 259);
  // Finish chunk 2 (tid 3): clears rebuild lock
  assert.equal(h.update(OWNER, 'index_boards', [3, 2]).code, 0);
  assert.equal(h.update(OWNER, 'set_config', ['Boards', '', 'General,Dev,Meta']).code, 0);
  // Now new topic creation works normally with ZERO duplicates!
  assert.equal(h.update(OWNER, 'create_thread', [2, 'T4', 'AfterRebuild', '']).code, 0);
  const b = h.viewJson('get_boards').boards;
  assert.equal(b[0].count, 1);
  assert.equal(b[2].count, 3);
  const metaThreads = h.viewJson('get_threads', [2, 1, 20]).threads;
  assert.deepEqual(metaThreads.map((t) => t.tid), [4, 3, 2]);
});

test('CLI rollover completion guard & strict OCT amount parsing', async () => {
  const { classifyRolloverTarget, parseOctRaw } = await import('../cli/forum.mjs');
  const P = mkAddr(601);
  const C = mkAddr(602);

  // 1. Live completed circle later placed in emergency read_only (mod_count >= 1)
  const prevNormal = { archived: true, next_circle: C, read_only: false };
  const childEmergRo = { prev_circle: P, read_only: true, mod_count: 1, thread_count: 0 };
  assert.equal(classifyRolloverTarget(C, childEmergRo, prevNormal, '').mode, 'normal_tip');
  assert.equal(classifyRolloverTarget(C, childEmergRo, prevNormal, C).mode, 'refuse_completed');
  assert.equal(classifyRolloverTarget(C, childEmergRo, prevNormal, C, true).mode, 'resume_sealed');

  // 2. Completed unlocked child: re-running --next returns already_complete (never re-imports!)
  const childLive = { prev_circle: P, read_only: false, mod_count: 1, thread_count: 5 };
  assert.equal(classifyRolloverTarget(C, childLive, prevNormal, C).mode, 'already_complete');
  assert.equal(classifyRolloverTarget(C, childLive, prevNormal, '').mode, 'normal_tip');

  // 3. Unfinished post-seal child (read_only && mod_count===0 && thread_count===0) resumes EVEN if parent was read_only!
  const prevRo = { archived: true, next_circle: C, read_only: true };
  const childUnfinished = { prev_circle: P, read_only: true, mod_count: 0, thread_count: 0 };
  assert.deepEqual(classifyRolloverTarget(C, childUnfinished, prevRo, ''), { mode: 'resume_sealed', parentCircle: P, nextId: C });
  assert.deepEqual(classifyRolloverTarget(C, childUnfinished, prevRo, C), { mode: 'resume_sealed', parentCircle: P, nextId: C });

  // 4. Strict parseOctRaw: unambiguous OCT vs raw, rejects >6 decimal places
  assert.equal(parseOctRaw('1', false), '1000000');
  assert.equal(parseOctRaw('500', false), '500000000');
  assert.equal(parseOctRaw('1000', false), '1000000000');
  assert.equal(parseOctRaw('0.05', false), '50000');
  assert.equal(parseOctRaw('50000', true), '50000');
  assert.throws(() => parseOctRaw('0.0000001', false));
});

test('CSP origins in mirror/_headers and mirror/index.html match mirror/forum.config.json', () => {
  const cfg = JSON.parse(fs.readFileSync(path.join(ROOT, 'mirror', 'forum.config.json'), 'utf8'));
  const hdr = fs.readFileSync(path.join(ROOT, 'mirror', '_headers'), 'utf8');
  const html = fs.readFileSync(path.join(ROOT, 'mirror', 'index.html'), 'utf8');
  for (const u of (cfg.rpc_urls || [cfg.rpc_url])) {
    const origin = new URL(u).origin;
    assert.ok(hdr.includes(origin), `_headers missing ${origin}`);
    assert.ok(html.includes(origin), `index.html meta CSP missing ${origin}`);
  }
});
