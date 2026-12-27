#![no_std]

use core::ptr;
use core::slice;

const REQ_MAGIC: &[u8; 5] = b"OCWR1";
const RES_MAGIC: &[u8; 5] = b"OCWS1";
const REPLY_BUCKET: u32 = 16;
const FLAG_BUCKET: u32 = 32;
const MOD_BUCKET: u32 = 32;
const USER_BUCKET: u32 = 64;
const CAT_BUCKET: u32 = 64;
const MAX_VOTERS_BUCKET: u16 = 128;

const MANIFEST: &[u8] = concat!(
    r#"{"methods":["#,
    r#"{"name":"get_meta","view":true},"#,
    r#"{"name":"get_boards","view":true},"#,
    r#"{"name":"get_threads","view":true},"#,
    r#"{"name":"get_thread","view":true},"#,
    r#"{"name":"get_replies","view":true},"#,
    r#"{"name":"get_user","view":true},"#,
    r#"{"name":"get_users","view":true},"#,
    r#"{"name":"get_vote","view":true},"#,
    r#"{"name":"get_flags","view":true},"#,
    r#"{"name":"get_mod_log","view":true},"#,
    r#"{"name":"get_member","view":true},"#,
    r#"{"name":"get_account","view":true},"#,
    r#"{"name":"get_media","view":true},"#,
    r#"{"name":"init","view":false},"#,
    r#"{"name":"set_profile","view":false},"#,
    r#"{"name":"register_account","view":false},"#,
    r#"{"name":"put_media","view":false},"#,
    r#"{"name":"create_thread","view":false},"#,
    r#"{"name":"create_reply","view":false},"#,
    r#"{"name":"edit_post","view":false},"#,
    r#"{"name":"vote","view":false},"#,
    r#"{"name":"tip","view":false},"#,
    r#"{"name":"flag","view":false},"#,
    r#"{"name":"mod_action","view":false},"#,
    r#"{"name":"set_role","view":false},"#,
    r#"{"name":"set_ban","view":false},"#,
    r#"{"name":"set_config","view":false},"#,
    r#"{"name":"set_policy","view":false},"#,
    r#"{"name":"index_users","view":false},"#,
    r#"{"name":"index_boards","view":false},"#,
    r#"{"name":"import_user","view":false},"#,
    r#"{"name":"sweep","view":false},"#,
    r#"{"name":"set_member","view":false},"#,
    r#"{"name":"set_gate","view":false},"#,
    r#"{"name":"seal_next","view":false},"#,
    r#"{"name":"spawn_next","view":false}"#,
    r#"]}"#
).as_bytes();

#[link(wasm_import_module = "octra")]
extern "C" {
    fn host_response_reset() -> i32;
    fn host_response_write(ptr: i32, len: i32) -> i32;
    fn host_response_finish(status: i32) -> i32;
    fn host_kv_get_len(key_ptr: i32, key_len: i32) -> i32;
    fn host_kv_get(key_ptr: i32, key_len: i32, out_ptr: i32, out_cap: i32) -> i32;
    fn host_kv_put(key_ptr: i32, key_len: i32, val_ptr: i32, val_len: i32) -> i32;
    fn host_kv_del(key_ptr: i32, key_len: i32) -> i32;
    fn host_epoch() -> i64;
    fn host_caller_len() -> i32;
    fn host_caller_read(out_ptr: i32, out_cap: i32) -> i32;
    fn host_emit_event(topic_ptr: i32, topic_len: i32, data_ptr: i32, data_len: i32) -> i32;
    fn host_circle_invoke(req_ptr: i32, req_len: i32, out_ptr: i32, out_cap: i32) -> i32;
}

static mut HEAP_POS: usize = 0;
static mut HEAP_END: usize = 0;

#[inline(never)]
fn bump_alloc(size: usize) -> *mut u8 {
    unsafe {
        if HEAP_END == 0 {
            HEAP_POS = core::arch::wasm32::memory_size(0) * 65536;
            HEAP_END = HEAP_POS;
        }
        let start = (HEAP_POS + 7) & !7;
        let next = start.wrapping_add(if size == 0 { 1 } else { size });
        if next < start { core::arch::wasm32::unreachable(); }
        if next > HEAP_END {
            let pages = (next - HEAP_END + 65535) / 65536;
            let prev = core::arch::wasm32::memory_grow(0, pages);
            if prev == usize::MAX { core::arch::wasm32::unreachable(); }
            HEAP_END = (prev + pages) * 65536;
        }
        HEAP_POS = next;
        start as *mut u8
    }
}

#[panic_handler]
fn panic(_: &core::panic::PanicInfo) -> ! { core::arch::wasm32::unreachable() }

#[no_mangle]
pub extern "C" fn octra_alloc(len: i32) -> i32 {
    if len < 0 { -1 } else { bump_alloc(len as usize) as usize as i32 }
}

#[no_mangle]
pub extern "C" fn octra_manifest(_ptr: i32, _len: i32) -> i32 {
    unsafe {
        host_response_reset();
        host_response_write(MANIFEST.as_ptr() as i32, MANIFEST.len() as i32);
        host_response_finish(0);
    }
    0
}

#[no_mangle]
pub extern "C" fn octra_query(ptr: i32, len: i32) -> i32 { run_entry(ptr, len, true) }

#[no_mangle]
pub extern "C" fn octra_update(ptr: i32, len: i32) -> i32 { run_entry(ptr, len, false) }

// Packed non-null slice: ptr in low 32 bits (always >= 1), len in high 32 bits -> branchless unpack!
type Sl = u64;
const EMPTY_SL: Sl = 1;
#[inline(always)]
fn sl_pack(s: &[u8]) -> Sl { (s.as_ptr() as usize as u64) | ((s.len() as u64) << 32) }
#[inline(always)]
fn sl_from_raw(p: *const u8, len: usize) -> Sl {
    let a = if len == 0 { 1 } else { p as usize };
    (a as u64) | ((len as u64) << 32)
}
#[inline(always)]
fn sl_as(v: Sl) -> &'static [u8] {
    unsafe { slice::from_raw_parts((v as u32) as usize as *const u8, (v >> 32) as usize) }
}
#[inline(never)]
fn sub_sl(s: &[u8], a: usize, b: usize) -> Sl {
    let e = b.min(s.len());
    let st = a.min(e);
    unsafe { sl_from_raw(s.as_ptr().add(st), e - st) }
}
#[inline(always)]
fn sub(s: &[u8], a: usize, b: usize) -> &'static [u8] { sl_as(sub_sl(s, a, b)) }
#[inline(never)]
fn eq_bytes(a: &[u8], b: &[u8]) -> bool {
    if a.len() != b.len() { return false; }
    let mut i = 0;
    while i < a.len() {
        if unsafe { *a.as_ptr().add(i) != *b.as_ptr().add(i) } { return false; }
        i += 1;
    }
    true
}

static mut W_PTR: *mut u8 = ptr::null_mut();
static mut W_LEN: usize = 0;
static mut W_CAP: usize = 0;

#[inline(never)]
fn w_reset(cap: usize) {
    unsafe { W_PTR = bump_alloc(cap); W_LEN = 0; W_CAP = cap; }
}
#[inline(never)]
fn w_reserve(add: usize) {
    unsafe {
        let need = W_LEN + add;
        if need <= W_CAP { return; }
        let mut nc = if W_CAP == 0 { 64 } else { W_CAP * 2 };
        while nc < need { nc *= 2; }
        let np = bump_alloc(nc);
        if W_LEN > 0 { ptr::copy_nonoverlapping(W_PTR, np, W_LEN); }
        W_PTR = np; W_CAP = nc;
    }
}
#[inline(never)]
fn w_u8(v: u8) {
    w_reserve(1);
    unsafe { *W_PTR.add(W_LEN) = v; W_LEN += 1; }
}
#[inline(never)]
fn w_ext(s: &[u8]) {
    if s.is_empty() { return; }
    w_reserve(s.len());
    unsafe { ptr::copy_nonoverlapping(s.as_ptr(), W_PTR.add(W_LEN), s.len()); W_LEN += s.len(); }
}
#[inline(always)]
fn w_sl() -> &'static [u8] {
    unsafe { slice::from_raw_parts(if W_LEN == 0 { 1 as *const u8 } else { W_PTR }, W_LEN) }
}
#[inline(never)]
fn w_u16(v: u16) { w_ext(&v.to_le_bytes()); }
#[inline(never)]
fn w_u32(v: u32) { w_ext(&v.to_le_bytes()); }
fn w_i32(v: i32) { w_u32(v as u32); }
#[inline(never)]
fn w_u64(v: u64) { w_ext(&v.to_le_bytes()); }
#[inline(always)]
fn sl_empty(v: Sl) -> bool { (v >> 32) == 0 }
#[inline(never)]
fn w_bstr(s: &[u8]) { let n = s.len().min(65535); w_u16(n as u16); w_ext(sub(s, 0, n)); }
#[inline(never)]
fn w_dec(mut v: u64) {
    if v == 0 { w_u8(b'0'); return; }
    let mut t = [0u8; 20]; let mut i = 20;
    while v > 0 { i -= 1; unsafe { *t.as_mut_ptr().add(i) = b'0' + (v % 10) as u8; } v /= 10; }
    w_ext(sub(&t, i, 20));
}
#[inline(never)]
fn w_idec(v: i64) { if v < 0 { w_u8(b'-'); w_dec(v.unsigned_abs()); } else { w_dec(v as u64); } }

#[inline(never)]
fn w_jstr(s: &[u8]) {
    w_u8(b'"');
    let mut start = 0;
    for (i, &b) in s.iter().enumerate() {
        if b < 0x20 || b == b'"' || b == b'\\' {
            if i > start { w_ext(sub(s, start, i)); }
            match b {
                b'"' => w_ext(b"\\\""),
                b'\\' => w_ext(b"\\\\"),
                b'\n' => w_ext(b"\\n"),
                b'\r' => w_ext(b"\\r"),
                b'\t' => w_ext(b"\\t"),
                _ => {
                    w_ext(b"\\u00");
                    let hi = b >> 4; let lo = b & 0xf;
                    w_u8(if hi < 10 { b'0' + hi } else { b'a' + hi - 10 });
                    w_u8(if lo < 10 { b'0' + lo } else { b'a' + lo - 10 });
                }
            }
            start = i + 1;
        }
    }
    if start < s.len() { w_ext(sub(s, start, s.len())); }
    w_u8(b'"');
}

#[inline(never)]
fn w_jkey(k: &[u8]) {
    unsafe {
        if W_LEN > 0 {
            let last = *W_PTR.add(W_LEN - 1);
            if last != b'{' && last != b'[' { w_u8(b','); }
        }
    }
    w_u8(b'"'); w_ext(k); w_ext(b"\":");
}
#[inline(never)]
fn w_ju(k: &[u8], v: u64) { w_jkey(k); w_dec(v); }
#[inline(never)]
fn w_ji(k: &[u8], v: i64) { w_jkey(k); w_idec(v); }
#[inline(never)]
fn w_js(k: &[u8], v: &[u8]) { w_jkey(k); w_jstr(v); }
#[inline(never)]
fn w_jb(k: &[u8], v: bool) { w_jkey(k); w_ext(if v { b"true" } else { b"false" }); }

static mut R_PTR: *const u8 = ptr::null();
static mut R_LEN: usize = 0;
static mut R_I: usize = 0;
static mut R_OK: bool = true;

#[inline(never)]
fn r_init(s: &[u8]) { unsafe { R_PTR = s.as_ptr(); R_LEN = s.len(); R_I = 0; R_OK = true; } }
#[inline(never)]
fn r_take(n: usize) -> Sl {
    unsafe {
        if !R_OK || R_I + n > R_LEN { R_OK = false; return EMPTY_SL; }
        let p = R_PTR.add(R_I); R_I += n;
        sl_from_raw(p, n)
    }
}
#[inline(never)]
fn r_u8() -> u8 {
    unsafe {
        if !R_OK || R_I >= R_LEN { R_OK = false; return 0; }
        let v = *R_PTR.add(R_I); R_I += 1; v
    }
}
#[inline(never)]
fn r_u16() -> u16 { let s = sl_as(r_take(2)); if s.len() < 2 { 0 } else { unsafe { u16::from_le_bytes([*s.as_ptr(), *s.as_ptr().add(1)]) } } }
#[inline(never)]
fn r_u32() -> u32 { let s = sl_as(r_take(4)); if s.len() < 4 { 0 } else { unsafe { ptr::read_unaligned(s.as_ptr() as *const u32) } } }
fn r_i32() -> i32 { r_u32() as i32 }
#[inline(never)]
fn r_u64() -> u64 { let s = sl_as(r_take(8)); if s.len() < 8 { 0 } else { unsafe { ptr::read_unaligned(s.as_ptr() as *const u64) } } }
#[inline(never)]
fn r_bstr_sl() -> Sl { let n = r_u16() as usize; r_take(n) }
#[inline(always)]
fn r_bstr() -> &'static [u8] { sl_as(r_bstr_sl()) }
#[inline(always)]
fn r_ok() -> bool { unsafe { R_OK } }

static mut KBUF: [u8; 96] = [0; 96];
static mut KLEN: usize = 0;

#[inline(never)]
fn k_set(s: &[u8]) {
    let n = s.len().min(96);
    unsafe { ptr::copy_nonoverlapping(s.as_ptr(), ptr::addr_of_mut!(KBUF) as *mut u8, n); KLEN = n; }
}
#[inline(never)]
fn k_pref(p: u8, s: &[u8]) {
    let n = s.len().min(95);
    unsafe {
        let kp = ptr::addr_of_mut!(KBUF) as *mut u8;
        *kp = p;
        ptr::copy_nonoverlapping(s.as_ptr(), kp.add(1), n);
        KLEN = 1 + n;
    }
}
#[inline(never)]
fn k_ids(p: u8, a: u32, b: u32, c: u32, d: u32, cnt: u8) {
    let vals = [a, b, c, d];
    unsafe {
        let kp = ptr::addr_of_mut!(KBUF) as *mut u8;
        *kp = p; let mut pos = 1usize;
        let lim = (cnt as usize).min(4);
        let mut idx = 0;
        while idx < lim {
            if pos > 1 { *kp.add(pos) = b':'; pos += 1; }
            let mut v = *vals.as_ptr().add(idx);
            if v == 0 { *kp.add(pos) = b'0'; pos += 1; } else {
                let mut t = [0u8; 10]; let mut j = 10;
                while v > 0 { j -= 1; *t.as_mut_ptr().add(j) = b'0' + (v % 10) as u8; v /= 10; }
                let n = 10 - j;
                ptr::copy_nonoverlapping(t.as_ptr().add(j), kp.add(pos), n);
                pos += n;
            }
            idx += 1;
        }
        KLEN = pos;
    }
}
#[inline(never)]
fn k_num(p: u8, a: u32) { k_ids(p, a, 0, 0, 0, 1); }
#[inline(never)]
fn k_pair(p: u8, a: u32, b: u32) { k_ids(p, a, b, 0, 0, 2); }
#[inline(never)]
fn k_vote_legacy(tt: u8, tid: u32, seq: u32) { k_ids(b'v', tt as u32, tid, seq, 0, 3); }
#[inline(never)]
fn k_vote_b(tt: u8, tid: u32, seq: u32, h: u32) { k_ids(b'V', tt as u32, tid, seq, h, 4); }

#[inline(never)]
fn voter_bucket(addr: &[u8]) -> u32 {
    let mut h: u32 = 2166136261;
    for &b in addr { h = h.wrapping_mul(16777619) ^ (b as u32); }
    h & 31
}

#[inline(never)]
fn k_get_raw() -> u64 {
    unsafe {
        let kp = ptr::addr_of!(KBUF) as *const u8 as i32;
        let kl = KLEN as i32;
        let len = host_kv_get_len(kp, kl);
        if len < 0 { return 0; }
        if len == 0 { return 1 | (1u64 << 32); }
        let ptr = bump_alloc(len as usize);
        let r = host_kv_get(kp, kl, ptr as i32, len);
        if r < 0 { 0 } else { (ptr as usize as u64) | (((r as u64) + 1) << 32) }
    }
}
#[inline(never)]
fn r_kv() -> bool {
    let v = k_get_raw();
    if v == 0 { return false; }
    let len = ((v >> 32) - 1) as usize;
    unsafe {
        R_PTR = (v as u32) as usize as *const u8;
        R_LEN = len; R_I = 0; R_OK = true;
    }
    true
}
#[inline(always)]
fn k_get_opt() -> Option<&'static [u8]> {
    let v = k_get_raw();
    if v == 0 { None } else {
        Some(unsafe { slice::from_raw_parts((v as u32) as usize as *const u8, ((v >> 32) - 1) as usize) })
    }
}
#[inline(never)]
fn k_put_bytes(val: &[u8], tracked: bool) -> bool {
    unsafe {
        let kp = ptr::addr_of!(KBUF) as *const u8 as i32;
        let kl = KLEN as i32;
        if tracked {
            let m = meta_mut();
            let prev = host_kv_get_len(kp, kl);
            if prev < 0 {
                m.kv_entries = m.kv_entries.saturating_add(1);
                m.kv_bytes = m.kv_bytes.saturating_add((KLEN + val.len()) as u64);
            } else {
                let old = prev as u64; let new = val.len() as u64;
                m.kv_bytes = if new >= old { m.kv_bytes.saturating_add(new - old) } else { m.kv_bytes.saturating_sub(old - new) };
            }
        }
        if host_kv_put(kp, kl, val.as_ptr() as i32, val.len() as i32) == 0 { true } else { ERR = 60; false }
    }
}
#[inline(never)]
fn k_put_w() -> bool { k_put_bytes(w_sl(), true) }
#[inline(never)]
fn k_del_tracked() {
    unsafe {
        let kp = ptr::addr_of!(KBUF) as *const u8 as i32;
        let kl = KLEN as i32;
        let prev = host_kv_get_len(kp, kl);
        if prev >= 0 && host_kv_del(kp, kl) == 0 {
            let m = meta_mut();
            m.kv_entries = m.kv_entries.saturating_sub(1);
            m.kv_bytes = m.kv_bytes.saturating_sub((KLEN as u64).saturating_add(prev as u64));
        }
    }
}

static mut REQ_METH: Sl = EMPTY_SL;
static mut REQ_PTAG: [u8; 8] = [0; 8];
static mut REQ_PDAT: [Sl; 8] = [EMPTY_SL; 8];
static mut REQ_PCNT: usize = 0;
static mut ERR: i32 = 0;

#[inline(never)]
fn parse_request(raw: &[u8]) -> bool {
    if raw.len() < 9 || !eq_bytes(sub(raw, 0, 5), REQ_MAGIC) { return false; }
    let p = raw.as_ptr();
    let mlen = unsafe { u16::from_be_bytes([*p.add(5), *p.add(6)]) as usize };
    let mut off = 7;
    if off + mlen + 2 > raw.len() { return false; }
    unsafe { REQ_METH = sub_sl(raw, off, off + mlen); }
    off += mlen;
    let pcnt = unsafe { u16::from_be_bytes([*p.add(off), *p.add(off + 1)]) as usize };
    off += 2;
    if pcnt > 8 { return false; }
    unsafe { REQ_PCNT = pcnt; }
    let mut i = 0;
    while i < pcnt {
        if off + 5 > raw.len() { return false; }
        let tag = unsafe { *p.add(off) };
        let plen = unsafe { u32::from_be_bytes([*p.add(off + 1), *p.add(off + 2), *p.add(off + 3), *p.add(off + 4)]) as usize };
        off += 5;
        if off + plen > raw.len() { return false; }
        unsafe { *(ptr::addr_of_mut!(REQ_PTAG) as *mut u8).add(i) = tag; *(ptr::addr_of_mut!(REQ_PDAT) as *mut Sl).add(i) = sub_sl(raw, off, off + plen); }
        off += plen; i += 1;
    }
    off == raw.len()
}

#[inline(never)]
fn find_z(list: &[u8], m: &[u8]) -> i32 {
    let mut idx = 0i32;
    let mut pos = 0usize;
    while pos < list.len() {
        let start = pos;
        while pos < list.len() && unsafe { *list.as_ptr().add(pos) != 0 } { pos += 1; }
        if eq_bytes(sub(list, start, pos), m) { return idx; }
        pos += 1; idx += 1;
    }
    -1
}

#[inline(never)]
fn next_part(s: &[u8], pos: &mut usize, sep2: u8) -> Sl {
    if *pos > s.len() { return EMPTY_SL; }
    let start = *pos;
    let mut i = start;
    while i < s.len() {
        let b = unsafe { *s.as_ptr().add(i) };
        if b == b'\n' || b == sep2 { break; }
        i += 1;
    }
    *pos = i + 1;
    sub_sl(s, start, i)
}

#[inline(never)]
fn p_bytes_sl(idx: usize) -> Sl {
    unsafe {
        if idx >= REQ_PCNT { ERR = 10; return EMPTY_SL; }
        match REQ_PTAG[idx] { 4 => REQ_PDAT[idx], 0 => EMPTY_SL, _ => { ERR = 10; EMPTY_SL } }
    }
}
#[inline(always)]
fn p_bytes(idx: usize) -> &'static [u8] { sl_as(p_bytes_sl(idx)) }
#[inline(never)]
fn p_opt_sl(idx: usize) -> Sl { unsafe { if idx < REQ_PCNT && REQ_PTAG[idx] == 4 { REQ_PDAT[idx] } else { EMPTY_SL } } }
#[inline(always)]
fn p_opt(idx: usize) -> &'static [u8] { sl_as(p_opt_sl(idx)) }

#[inline(never)]
fn trim_sl(s: &[u8]) -> Sl {
    let mut a = 0; let mut b = s.len();
    while a < b && matches!(unsafe { *s.as_ptr().add(a) }, b' ' | b'\t' | b'\r' | b'\n') { a += 1; }
    while b > a && matches!(unsafe { *s.as_ptr().add(b - 1) }, b' ' | b'\t' | b'\r' | b'\n') { b -= 1; }
    sub_sl(s, a, b)
}
#[inline(always)]
fn trim_ws(s: &[u8]) -> &'static [u8] { sl_as(trim_sl(s)) }
#[inline(never)]
fn p_trim_sl(idx: usize) -> Sl { trim_sl(p_bytes(idx)) }
#[inline(always)]
fn p_trim(idx: usize) -> &'static [u8] { sl_as(p_trim_sl(idx)) }
#[inline(never)]
fn p_opt_trim_sl(idx: usize) -> Sl { trim_sl(p_opt(idx)) }
#[inline(always)]
fn p_opt_trim(idx: usize) -> &'static [u8] { sl_as(p_opt_trim_sl(idx)) }

#[inline(never)]
fn parse_i64_err(s: &[u8]) -> i64 {
    if s.is_empty() { err(11); return 0; }
    let (neg, st) = if unsafe { *s.as_ptr() } == b'-' { (true, 1) } else { (false, 0) };
    if st >= s.len() { err(11); return 0; }
    let mut acc: i64 = 0;
    for &b in sub(s, st, s.len()) {
        if !b.is_ascii_digit() { err(11); return 0; }
        let d = (b - b'0') as i64;
        let Some(m) = acc.checked_mul(10) else { err(11); return 0; };
        let Some(n) = (if neg { m.checked_sub(d) } else { m.checked_add(d) }) else { err(11); return 0; };
        acc = n;
    }
    acc
}

#[inline(never)]
fn p_i64(idx: usize) -> i64 {
    unsafe {
        if idx >= REQ_PCNT { ERR = 11; return 0; }
        let t = REQ_PTAG[idx];
        if t == 3 || t == 4 { parse_i64_err(sl_as(REQ_PDAT[idx])) } else { ERR = 11; 0 }
    }
}
#[inline(never)]
fn p_u32(idx: usize) -> u32 {
    let v = p_i64(idx);
    if !ok() { return 0; }
    if v < 0 || v > u32::MAX as i64 { err(12); 0 } else { v as u32 }
}
#[inline(never)]
fn p_opt_i64(idx: usize, def: i64) -> i64 {
    unsafe {
        if idx >= REQ_PCNT { return def; }
        let t = REQ_PTAG[idx];
        if t != 3 && t != 4 { return def; }
        let prev = ERR; ERR = 0;
        let v = parse_i64_err(sl_as(REQ_PDAT[idx]));
        let good = ERR == 0; ERR = prev;
        if good { v } else { def }
    }
}
fn p_opt_u32(idx: usize, def: u32) -> u32 {
    let v = p_opt_i64(idx, def as i64);
    if v >= 0 && v <= u32::MAX as i64 { v as u32 } else { def }
}

#[inline(never)]
fn write_framed(tag: u8, payload: &[u8]) {
    let mut hdr = [0u8; 10];
    hdr[..5].copy_from_slice(RES_MAGIC);
    hdr[5] = tag;
    hdr[6..10].copy_from_slice(&(payload.len() as u32).to_be_bytes());
    unsafe {
        host_response_reset();
        host_response_write(hdr.as_ptr() as i32, 10);
        if !payload.is_empty() { host_response_write(payload.as_ptr() as i32, payload.len() as i32); }
        host_response_finish(0);
    }
}
#[inline(never)]
fn write_bool(v: bool) { write_framed(if v { 2 } else { 1 }, &[]); }
#[inline(never)]
fn write_i64(v: i64) { w_reset(24); w_idec(v); write_framed(3, w_sl()); }
#[inline(never)]
fn write_u64(v: u64) { w_reset(24); w_dec(v); write_framed(3, w_sl()); }
#[inline(never)]
fn write_str(s: &[u8]) { write_framed(4, s); }
#[inline(never)]
fn write_w() { write_framed(4, w_sl()); }

#[inline(never)]
fn caller_sl() -> Sl {
    let len = unsafe { host_caller_len() };
    if len <= 0 { return EMPTY_SL; }
    let ptr = bump_alloc(len as usize);
    let n = unsafe { host_caller_read(ptr as i32, len) };
    if n <= 0 { EMPTY_SL } else { sl_from_raw(ptr, n as usize) }
}
fn current_epoch() -> u64 { let e = unsafe { host_epoch() }; if e < 0 { 0 } else { e as u64 } }
#[inline(never)]
fn emit_event(topic: &[u8], data: &[u8]) {
    unsafe { host_emit_event(topic.as_ptr() as i32, topic.len() as i32, data.as_ptr() as i32, data.len() as i32); }
}

#[inline(never)]
fn is_valid_addr(b: &[u8]) -> bool {
    if b.len() != 47 || !eq_bytes(sub(b, 0, 3), b"oct") { return false; }
    for &c in sub(b, 3, 47) {
        let ok = (c >= b'1' && c <= b'9') || (c >= b'A' && c <= b'H')
            || (c >= b'J' && c <= b'N') || (c >= b'P' && c <= b'Z')
            || (c >= b'a' && c <= b'k') || (c >= b'm' && c <= b'z');
        if !ok { return false; }
    }
    true
}

#[inline(never)]
fn is_valid_b64(b: &[u8]) -> bool {
    if b.len() < 16 { return false; }
    for &c in b {
        if !(c.is_ascii_alphanumeric() || c == b'+' || c == b'/' || c == b'=') { return false; }
    }
    true
}

#[inline(never)]
fn is_e2e_ct(s: &[u8]) -> bool {
    let p = sub(s, 0, 5);
    s.len() > 24 && (eq_bytes(p, b"E2E1:") || eq_bytes(p, b"E2E2:"))
}

#[inline(never)]
fn utf8_prefix_sl(s: &[u8], max: usize) -> Sl {
    if s.len() <= max { return sl_pack(s); }
    let mut n = max;
    while n > 0 && (unsafe { *s.as_ptr().add(n) } & 0xc0) == 0x80 { n -= 1; }
    sub_sl(s, 0, n)
}

#[inline(never)]
fn is_valid_media(s: &[u8]) -> bool {
    if s.is_empty() { return true; }
    if s.len() > 256 { return false; }
    let mut prev = 0u8;
    for &b in s {
        if b < 0x20 || b == 0x7f || b == b'<' || b == b'>' || b == b'"' || b == b'\\' || (prev == b'.' && b == b'.') { return false; }
        prev = b;
    }
    let rest = if s.len() > 57 && eq_bytes(sub(s, 0, 6), b"oct://") && is_valid_addr(sub(s, 6, 53)) { sub(s, 53, s.len()) } else { s };
    (rest.len() > 7 && eq_bytes(sub(rest, 0, 7), b"/media/")) || (rest.len() > 4 && eq_bytes(sub(rest, 0, 4), b"/kv/"))
}

#[inline(never)]
fn has_ctrl_or_zw(s: &[u8]) -> bool {
    let (mut p2, mut p1) = (0u8, 0u8);
    for &b in s {
        if b < 0x20 || b == 0x7f { return true; }
        if (p2 == 0xe2 && p1 == 0x80 && ((b >= 0x8b && b <= 0x8f) || (b >= 0xaa && b <= 0xae)))
            || (p2 == 0xef && p1 == 0xbb && b == 0xbf) { return true; }
        p2 = p1; p1 = b;
    }
    false
}

#[inline(never)]
fn dup_sl(s: &[u8]) -> Sl {
    if s.is_empty() { return EMPTY_SL; }
    let p = bump_alloc(s.len());
    unsafe { ptr::copy_nonoverlapping(s.as_ptr(), p, s.len()); }
    sl_from_raw(p, s.len())
}
#[inline(always)]
fn dup(s: &[u8]) -> &'static [u8] { sl_as(dup_sl(s)) }

#[inline(never)]
fn w_bucket_start(extra: usize) -> bool {
    if let Some(raw) = k_get_opt() {
        if raw.len() < 2 { err(62); return false; }
        w_reset(raw.len() + extra);
        let cnt = unsafe { u16::from_le_bytes([*raw.as_ptr(), *raw.as_ptr().add(1)]) };
        w_u16(cnt.saturating_add(1));
        w_ext(sub(raw, 2, raw.len()));
        return true;
    }
    w_reset(extra); w_u16(1); true
}

#[inline(never)]
fn circle_invoke_sl(method: &[u8], p0_tag: u8, p0: &[u8], p1_tag: u8, p1: &[u8], pcnt: u16) -> Sl {
    w_reset(64 + p0.len() + p1.len());
    w_ext(REQ_MAGIC); w_ext(&(method.len() as u16).to_be_bytes()); w_ext(method); w_ext(&pcnt.to_be_bytes());
    if pcnt >= 1 { w_u8(p0_tag); w_ext(&(p0.len() as u32).to_be_bytes()); w_ext(p0); }
    if pcnt >= 2 { w_u8(p1_tag); w_ext(&(p1.len() as u32).to_be_bytes()); w_ext(p1); }
    let out = bump_alloc(112);
    let n = unsafe { host_circle_invoke(W_PTR as i32, W_LEN as i32, out as i32, 112) };
    let buf = unsafe { slice::from_raw_parts(out, 112) };
    if n < 10 || !eq_bytes(sub(buf, 0, 5), RES_MAGIC) { err(50); return EMPTY_SL; }
    let tag = unsafe { *out.add(5) };
    let plen = unsafe { u32::from_be_bytes([*out.add(6), *out.add(7), *out.add(8), *out.add(9)]) as usize };
    if 10 + plen != n as usize || plen > 96 { err(51); return EMPTY_SL; }
    unsafe { REQ_PTAG[7] = tag; }
    sub_sl(buf, 10, 10 + plen)
}

#[inline(never)]
fn transfer_oct(to: &[u8], amount: u64) -> Sl {
    w_reset(24); w_dec(amount);
    let amt_s = dup(w_sl());
    let _ = circle_invoke_sl(b"oct_transfer", 4, to, 3, amt_s, 2);
    if !ok() { return EMPTY_SL; }
    if unsafe { REQ_PTAG[7] } != 2 { err(177); return EMPTY_SL; }
    sl_pack(amt_s)
}

#[derive(Copy, Clone)]
struct Meta {
    initialized: bool, archived: bool, shard_index: u32,
    thread_count: u32, post_count: u32, flag_count: u32, mod_count: u32,
    user_count: u32, kv_entries: u32, kv_bytes: u64,
    owner: &'static [u8], title: &'static [u8], desc: &'static [u8],
    cats: &'static [u8], prev: &'static [u8], next: &'static [u8],
    privacy_mode: u8, gated: bool, salt: &'static [u8], media_count: u32,
}
const EMPTY_META: Meta = Meta {
    initialized: false, archived: false, shard_index: 1,
    thread_count: 0, post_count: 0, flag_count: 0, mod_count: 0,
    user_count: 0, kv_entries: 0, kv_bytes: 0,
    owner: &[], title: &[], desc: &[], cats: b"General",
    prev: &[], next: &[], privacy_mode: 0, gated: false, salt: &[], media_count: 0,
};
static mut META: Meta = EMPTY_META;
#[inline(always)]
fn meta_mut() -> &'static mut Meta { unsafe { &mut *ptr::addr_of_mut!(META) } }

#[inline(never)]
fn load_meta() -> bool {
    let m = meta_mut();
    *m = EMPTY_META;
    k_set(b"m");
    if !r_kv() { return true; }
    let (init, arch) = (r_u8(), r_u8());
    let (si, tc, pc, fc, mc, uc, ke, kb) = (r_u32(), r_u32(), r_u32(), r_u32(), r_u32(), r_u32(), r_u32(), r_u64());
    let (ow, ti, de, ca, pr, nx) = (r_bstr(), r_bstr(), r_bstr(), r_bstr(), r_bstr(), r_bstr());
    if !r_ok() { err(61); return false; }
    m.initialized = init != 0; m.archived = arch != 0; m.shard_index = si;
    m.thread_count = tc; m.post_count = pc; m.flag_count = fc; m.mod_count = mc;
    m.user_count = uc; m.kv_entries = ke; m.kv_bytes = kb;
    m.owner = ow; m.title = ti; m.desc = de; m.cats = ca; m.prev = pr; m.next = nx;
    if unsafe { R_I < R_LEN } {
        let (pm, gt, sa, md) = (r_u8(), r_u8(), r_bstr(), r_u32());
        if r_ok() { m.privacy_mode = pm; m.gated = gt != 0; m.salt = sa; m.media_count = md; }
    }
    true
}

#[inline(never)]
fn save_meta() -> bool {
    let m = meta_mut();
    w_reset(288);
    w_u8(m.initialized as u8); w_u8(m.archived as u8);
    w_u32(m.shard_index); w_u32(m.thread_count); w_u32(m.post_count);
    w_u32(m.flag_count); w_u32(m.mod_count); w_u32(m.user_count);
    w_u32(m.kv_entries); w_u64(m.kv_bytes);
    w_bstr(m.owner); w_bstr(m.title); w_bstr(m.desc);
    w_bstr(m.cats); w_bstr(m.prev); w_bstr(m.next);
    w_u8(m.privacy_mode); w_u8(m.gated as u8); w_bstr(m.salt); w_u32(m.media_count);
    k_set(b"m"); k_put_bytes(w_sl(), false)
}

#[inline(never)]
fn finish_bool() { if save_meta() { write_bool(true); } }

#[inline(never)]
fn cat_count() -> u32 {
    let cats = meta_mut().cats;
    let mut pos = 0; let mut cnt = 0u32;
    while pos <= cats.len() { if !sl_empty(next_part(cats, &mut pos, b'\n')) { cnt += 1; } }
    cnt
}

#[inline(never)]
fn k_get_u32() -> u32 {
    if let Some(raw) = k_get_opt() {
        if raw.len() >= 4 { return unsafe { ptr::read_unaligned(raw.as_ptr() as *const u32) }; }
    }
    0
}
#[inline(never)]
fn cat_index_count(cat: u32) -> u32 { k_num(b'C', cat); k_get_u32() }
#[inline(never)]
fn user_index_count() -> u32 { k_set(b"uc"); k_get_u32() }

#[inline(never)]
fn append_cat_index(cat: u32, tid: u32) -> bool {
    let idx = cat_index_count(cat);
    k_pair(b'c', cat, idx / CAT_BUCKET);
    if let Some(raw) = k_get_opt() { w_reset(raw.len() + 4); w_ext(raw); } else { w_reset(16); }
    w_u32(tid);
    if !k_put_w() { return false; }
    k_num(b'C', cat); k_put_bytes(&(idx + 1).to_le_bytes(), true)
}

#[inline(never)]
fn cat_tid_at(cat: u32, idx: u32) -> u32 {
    k_pair(b'c', cat, idx / CAT_BUCKET);
    if let Some(raw) = k_get_opt() {
        let off = (idx % CAT_BUCKET) as usize * 4;
        if off + 4 <= raw.len() { return unsafe { ptr::read_unaligned(raw.as_ptr().add(off) as *const u32) }; }
    }
    0
}

#[derive(Copy, Clone)]
struct Policy {
    reg_cd: u32, post_cd: u32, min_rep_topic: i32, min_rep_media: i32,
    min_rep_vote: i32, flags: u8, max_media_kb: u16,
}
const EMPTY_POL: Policy = Policy {
    reg_cd: 0, post_cd: 0, min_rep_topic: 0, min_rep_media: 0, min_rep_vote: 0, flags: 0, max_media_kb: 0,
};
static mut POL: Policy = EMPTY_POL;
#[inline(always)]
fn pol_mut() -> &'static mut Policy { unsafe { &mut *ptr::addr_of_mut!(POL) } }

#[inline(never)]
fn load_policy() {
    let p = pol_mut();
    *p = EMPTY_POL;
    k_set(b"cfg");
    if r_kv() {
        let (a, b, c, d, e, f, g) = (r_u32(), r_u32(), r_i32(), r_i32(), r_i32(), r_u8(), r_u16());
        if r_ok() {
            p.reg_cd = a; p.post_cd = b; p.min_rep_topic = c; p.min_rep_media = d;
            p.min_rep_vote = e; p.flags = f; p.max_media_kb = g;
        }
    }
}

#[inline(never)]
fn save_policy() -> bool {
    let p = pol_mut();
    w_reset(24);
    w_u32(p.reg_cd); w_u32(p.post_cd);
    w_i32(p.min_rep_topic); w_i32(p.min_rep_media); w_i32(p.min_rep_vote);
    w_u8(p.flags); w_u16(p.max_media_kb);
    k_set(b"cfg"); k_put_w()
}

fn eff_media_kb() -> u16 { let v = pol_mut().max_media_kb; if v == 0 { 60 } else { v.clamp(8, 60) } }

#[derive(Copy, Clone)]
struct User {
    exists: bool, role: u8, banned: bool, indexed: bool,
    joined: u64, last_post: u64, last_media: u64, rep: i32, posts: u32,
    tips_in: u64, tips_out: u64, name: &'static [u8], bio: &'static [u8],
}
const EMPTY_USER: User = User {
    exists: false, role: 0, banned: false, indexed: false,
    joined: 0, last_post: 0, last_media: 0, rep: 0, posts: 0, tips_in: 0, tips_out: 0, name: &[], bio: &[],
};
static mut USR: User = EMPTY_USER;
static mut USR2: User = EMPTY_USER;

#[inline(never)]
fn append_user_index(addr: &[u8]) -> bool {
    if !is_valid_addr(addr) { return true; }
    let idx = user_index_count();
    k_num(b'U', idx / USER_BUCKET);
    if let Some(raw) = k_get_opt() { w_reset(raw.len() + 47); w_ext(raw); } else { w_reset(64); }
    w_ext(addr);
    if !k_put_w() { return false; }
    k_set(b"uc"); k_put_bytes(&(idx + 1).to_le_bytes(), true)
}

#[inline(never)]
fn load_user_into(addr: &[u8], dst: &mut User) {
    *dst = EMPTY_USER;
    k_pref(b'u', addr);
    if !r_kv() { return; }
    let (role, uf, joined, rep, posts, ti, to) = (r_u8(), r_u8(), r_u64(), r_i32(), r_u32(), r_u64(), r_u64());
    let (name, bio) = (r_bstr(), r_bstr());
    if !r_ok() { return; }
    let lp = if unsafe { R_I + 8 <= R_LEN } { r_u64() } else { 0 };
    let lm = if unsafe { R_I + 8 <= R_LEN } { r_u64() } else { 0 };
    dst.exists = true; dst.role = role; dst.banned = (uf & 1) != 0; dst.indexed = (uf & 2) != 0;
    dst.joined = joined; dst.last_post = lp; dst.last_media = lm; dst.rep = rep; dst.posts = posts;
    dst.tips_in = ti; dst.tips_out = to; dst.name = name; dst.bio = bio;
}

#[inline(never)]
fn save_user(u: &mut User, addr: &[u8], ep: u64) -> bool {
    let m = meta_mut();
    if !u.exists { u.exists = true; u.joined = ep; m.user_count = m.user_count.saturating_add(1); }
    if !u.indexed && is_valid_addr(addr) { u.indexed = true; if !append_user_index(addr) { return false; } }
    w_reset(80 + u.name.len() + u.bio.len());
    w_u8(u.role); w_u8((u.banned as u8) | ((u.indexed as u8) << 1));
    w_u64(u.joined); w_i32(u.rep); w_u32(u.posts);
    w_u64(u.tips_in); w_u64(u.tips_out);
    w_bstr(u.name); w_bstr(u.bio); w_u64(u.last_post); w_u64(u.last_media);
    k_pref(b'u', addr); k_put_w()
}

#[inline(never)]
fn save_acct_kv(addr: &[u8], handle: &[u8], ma: &[u8], ptx: &[u8], vlt: &[u8], check_old: bool) -> bool {
    let lh_sl = norm_handle_sl(handle);
    if sl_empty(lh_sl) || is_reserved_name(handle) { err(121); return false; }
    if (!ma.is_empty() && !is_valid_addr(ma)) || ptx.len() > 96 || (!vlt.is_empty() && (vlt.len() < 16 || vlt.len() > 320)) { err(118); return false; }
    let lh = sl_as(lh_sl);
    k_pref(b'h', lh);
    if let Some(ow) = k_get_opt() { if !eq_bytes(ow, addr) { err(119); return false; } }
    if check_old {
        k_pref(b'k', addr);
        if let Some(old_raw) = k_get_opt() {
            r_init(old_raw); let old_h = r_bstr();
            if r_ok() {
                let old_lh = norm_handle_sl(old_h);
                if !sl_empty(old_lh) && !eq_bytes(sl_as(old_lh), lh) { k_pref(b'h', sl_as(old_lh)); k_del_tracked(); }
            }
        }
    }
    if !vlt.is_empty() {
        w_reset(64 + vlt.len()); w_bstr(handle); w_bstr(ma); w_bstr(ptx); w_bstr(vlt);
        k_pref(b'k', addr); if !k_put_w() { return false; }
    }
    k_pref(b'h', lh); k_put_bytes(addr, true)
}

#[inline(never)]
fn enforce_policy(u: &User, ep: u64, kind: u8, has_media: bool) -> bool {
    load_policy();
    let p = pol_mut();
    if (p.flags & 4) != 0 && u.role < 2 { err(250); return false; }
    if kind == 4 { if (p.flags & 2) != 0 && u.role < 2 { err(251); return false; } return true; }
    if u.role >= 1 { return true; }
    if kind <= 3 || kind == 6 {
        if !u.exists {
            if (p.flags & 2) != 0 { err(251); return false; }
            if p.reg_cd > 0 { err(252); return false; }
        } else if p.reg_cd > 0 && ep < u.joined.saturating_add(p.reg_cd as u64) {
            err(252); return false;
        }
    }
    let last_t = if kind == 2 { u.last_media } else { u.last_post };
    if (kind <= 2 || kind == 6) && p.post_cd > 0 && last_t > 0 && ep < last_t.saturating_add(p.post_cd as u64) {
        err(253); return false;
    }
    if kind == 0 && u.rep < p.min_rep_topic { err(254); return false; }
    if kind == 2 || has_media {
        if (p.flags & 1) != 0 { err(256); return false; }
        if u.rep < p.min_rep_media { err(255); return false; }
    }
    if kind == 3 && u.rep < p.min_rep_vote { err(257); return false; }
    true
}

struct Thread {
    tid: u32, cat: u16, created: u64, edited: u64, flags: u8,
    score: i32, tips: u64, replies: u32,
    author: &'static [u8], title: &'static [u8], body: &'static [u8], media: &'static [u8],
}
static mut THR: Thread = Thread {
    tid: 0, cat: 0, created: 0, edited: 0, flags: 0, score: 0, tips: 0, replies: 0,
    author: &[], title: &[], body: &[], media: &[],
};
#[inline(always)]
fn thr_mut() -> &'static mut Thread { unsafe { &mut *ptr::addr_of_mut!(THR) } }

#[inline(never)]
fn load_thread(tid: u32) -> bool {
    k_num(b't', tid);
    if !r_kv() { return false; }
    let t = thr_mut();
    t.tid = r_u32(); t.cat = r_u16(); t.created = r_u64(); t.edited = r_u64();
    t.flags = r_u8(); t.score = r_i32(); t.tips = r_u64(); t.replies = r_u32();
    t.author = r_bstr(); t.title = r_bstr(); t.body = r_bstr(); t.media = r_bstr();
    r_ok()
}

#[inline(never)]
fn save_thread() -> bool {
    let t = thr_mut();
    w_reset(128 + t.title.len() + t.body.len());
    w_u32(t.tid); w_u16(t.cat); w_u64(t.created); w_u64(t.edited);
    w_u8(t.flags); w_i32(t.score); w_u64(t.tips); w_u32(t.replies);
    w_bstr(t.author); w_bstr(t.title); w_bstr(t.body); w_bstr(t.media);
    k_num(b't', t.tid); k_put_w()
}

#[derive(Copy, Clone)]
struct Reply {
    seq: u32, parent: u32, created: u64, edited: u64, hidden: bool,
    score: i32, tips: u64, author: &'static [u8], body: &'static [u8], media: &'static [u8],
}
const EMPTY_REPLY: Reply = Reply {
    seq: 0, parent: 0, created: 0, edited: 0, hidden: false,
    score: 0, tips: 0, author: &[], body: &[], media: &[],
};
static mut REPLIES: [Reply; 16] = [EMPTY_REPLY; 16];
fn replies_slice(cnt: usize) -> &'static [Reply] {
    unsafe { slice::from_raw_parts(ptr::addr_of!(REPLIES) as *const Reply, cnt) }
}
fn replies_mut(cnt: usize) -> &'static mut [Reply] {
    unsafe { slice::from_raw_parts_mut(ptr::addr_of_mut!(REPLIES) as *mut Reply, cnt) }
}

#[inline(never)]
fn load_replies_bucket(tid: u32, bucket: u32) -> i32 {
    k_pair(b'p', tid, bucket);
    if !r_kv() { return 0; }
    let n = r_u16() as usize;
    if !r_ok() || n > 16 { err(62); return -1; }
    for it in replies_mut(n).iter_mut() {
        *it = Reply {
            seq: r_u32(), parent: r_u32(), created: r_u64(), edited: r_u64(),
            hidden: r_u8() != 0, score: r_i32(), tips: r_u64(),
            author: r_bstr(), body: r_bstr(), media: r_bstr(),
        };
        if !r_ok() { err(62); return -1; }
    }
    n as i32
}

#[inline(never)]
fn save_replies_bucket(tid: u32, bucket: u32, cnt: usize) -> bool {
    w_reset(256); w_u16(cnt as u16);
    for it in replies_slice(cnt) {
        w_u32(it.seq); w_u32(it.parent); w_u64(it.created); w_u64(it.edited);
        w_u8(it.hidden as u8); w_i32(it.score); w_u64(it.tips);
        w_bstr(it.author); w_bstr(it.body); w_bstr(it.media);
    }
    k_pair(b'p', tid, bucket); k_put_w()
}

#[inline(never)]
fn target_author_sl(tt: u32, tid: u32, seq: u32) -> Sl {
    if tt == 0 {
        if !load_thread(tid) { err(161); return EMPTY_SL; }
        return sl_pack(thr_mut().author);
    }
    if tt == 1 && seq > 0 {
        let cnt = load_replies_bucket(tid, (seq - 1) / REPLY_BUCKET);
        if cnt < 0 { return EMPTY_SL; }
        for it in replies_slice(cnt as usize) { if it.seq == seq { return sl_pack(it.author); } }
        err(163); return EMPTY_SL;
    }
    err(164); EMPTY_SL
}

fn is_member_allowed(actor: &[u8], role: u8) -> bool {
    let m = meta_mut();
    if !m.gated || role >= 1 || actor == m.owner { return true; }
    k_pref(b'a', actor);
    matches!(k_get_opt(), Some(v) if !v.is_empty() && v[0] != 0)
}

#[inline(never)]
fn require_actor(actor: &[u8], allow_arch: bool) -> bool {
    let m = meta_mut();
    if !m.initialized { err(100); return false; }
    if !allow_arch && m.archived { err(101); return false; }
    if !is_valid_addr(actor) { err(102); return false; }
    let u = unsafe { &mut *ptr::addr_of_mut!(USR) };
    load_user_into(actor, u);
    if u.banned { err(103); return false; }
    if !is_member_allowed(actor, u.role) { err(104); return false; }
    true
}
#[inline(never)]
fn require_open(actor: &[u8]) -> bool { require_actor(actor, false) }

#[inline(never)]
fn require_role(caller: &[u8], min_role: u8, allow_arch: bool) -> bool {
    if !require_actor(caller, allow_arch) { return false; }
    if unsafe { USR.role } < min_role { err(190); return false; }
    true
}

#[inline(never)]
fn require_owner(caller: &[u8], allow_arch: bool) -> bool {
    if !require_actor(caller, allow_arch) { return false; }
    if caller != meta_mut().owner { err(190); return false; }
    true
}

#[inline(never)]
fn load_pins(out: &mut [u32; 16]) -> usize {
    k_set(b"pins");
    if !r_kv() { return 0; }
    let n = (r_u16() as usize).min(16);
    if !r_ok() { return 0; }
    let mut got = 0;
    while got < n { let tid = r_u32(); if !r_ok() { break; } unsafe { *out.as_mut_ptr().add(got) = tid; } got += 1; }
    got
}

#[inline(never)]
fn clean_cats_sl(raw: &[u8]) -> Sl {
    if raw.len() > 512 { err(21); return EMPTY_SL; }
    w_reset(raw.len() + 1);
    let mut pos = 0; let mut cnt = 0usize;
    while pos <= raw.len() {
        let t = trim_ws(sl_as(next_part(raw, &mut pos, b',')));
        if t.is_empty() { continue; }
        if t.len() > 32 || cnt >= 16 || has_ctrl_or_zw(t) { err(22); return EMPTY_SL; }
        if unsafe { W_LEN } > 0 { w_u8(b'\n'); }
        w_ext(t); cnt += 1;
    }
    if cnt == 0 { err(23); return EMPTY_SL; }
    sl_pack(w_sl())
}

const RESERVED_NAMES: &[u8] = b"octra\0octralabs\0octralex\0lambdaoxe\0octrateam\0octraadmin\0octraofficial\0octrasupport";

#[inline(never)]
fn is_reserved_name(s: &[u8]) -> bool {
    let mut buf = [0u8; 24];
    let mut n = 0usize;
    for &c in s {
        let lo = if (b'A'..=b'Z').contains(&c) { c + 32 } else { c };
        let mapped = match lo {
            b'a'..=b'z' => lo,
            b'0' => b'o',
            b'1' => b'l',
            b'3' => b'e',
            b'4' => b'a',
            b'5' => b's',
            b'2'..=b'9' => lo,
            _ => continue,
        };
        if n >= 24 { return false; }
        unsafe { *buf.as_mut_ptr().add(n) = mapped; } n += 1;
    }
    find_z(RESERVED_NAMES, sub(&buf, 0, n)) >= 0
}

#[inline(never)]
fn norm_handle_sl(s: &[u8]) -> Sl {
    if s.len() < 3 || s.len() > 32 { return EMPTY_SL; }
    let p = bump_alloc(s.len());
    for (i, &c) in s.iter().enumerate() {
        let lo = if (b'A'..=b'Z').contains(&c) { c + 32 } else { c };
        if !(lo.is_ascii_lowercase() || lo.is_ascii_digit() || lo == b'_' || lo == b'-') { return EMPTY_SL; }
        unsafe { *p.add(i) = lo; }
    }
    sl_from_raw(p, s.len())
}

#[inline(never)]
fn append_mod_log(ep: u64, action: &[u8], target: &[u8], actor: &[u8], note: &[u8]) -> bool {
    let m = meta_mut();
    m.mod_count = m.mod_count.saturating_add(1);
    let mid = m.mod_count;
    k_num(b'l', (mid - 1) / MOD_BUCKET);
    if !w_bucket_start(256) { return false; }
    w_u32(mid); w_u64(ep); w_bstr(action); w_bstr(target); w_bstr(actor); w_bstr(note);
    if !k_put_w() { return false; }
    w_reset(64); w_dec(mid as u64); w_u8(b':'); w_ext(action); w_u8(b':'); w_ext(target);
    emit_event(b"ModAction", w_sl());
    true
}

#[inline(never)]
fn w_user_json(addr: &[u8], u: &User) {
    let handle = { k_pref(b'k', addr); if r_kv() { let h = r_bstr(); if r_ok() { h } else { &[] } } else { &[] } };
    w_u8(b'{');
    w_js(b"addr", addr); w_jb(b"exists", u.exists); w_js(b"handle", handle);
    w_ju(b"role", u.role as u64); w_jb(b"banned", u.banned);
    w_ju(b"joined", u.joined); w_ju(b"last_post", u.last_post);
    w_ji(b"rep", u.rep as i64); w_ju(b"posts", u.posts as u64);
    w_ju(b"tips_in", u.tips_in); w_ju(b"tips_out", u.tips_out);
    w_js(b"name", u.name); w_js(b"bio", u.bio);
    w_u8(b'}');
}

#[inline(never)]
fn w_thread_json(preview: bool) {
    let t = thr_mut();
    let au = unsafe { &mut *ptr::addr_of_mut!(USR2) };
    load_user_into(t.author, au);
    let body = if preview {
        if meta_mut().privacy_mode == 1 { &[] } else { sl_as(utf8_prefix_sl(t.body, 256)) }
    } else { t.body };
    w_u8(b'{');
    w_ju(b"tid", t.tid as u64); w_ju(b"cat", t.cat as u64);
    w_js(b"author", t.author); w_js(b"author_name", au.name); w_ju(b"author_role", au.role as u64);
    w_ju(b"created", t.created); w_ju(b"edited", t.edited);
    w_jb(b"locked", (t.flags & 1) != 0); w_jb(b"pinned", (t.flags & 2) != 0); w_jb(b"hidden", (t.flags & 4) != 0);
    w_ji(b"score", t.score as i64); w_ju(b"tips", t.tips); w_ju(b"replies", t.replies as u64);
    w_js(b"title", t.title); w_js(b"body", body); w_js(b"media", t.media);
    w_u8(b'}');
}

#[inline(never)]
fn w_reply_json(rp: &Reply) {
    let au = unsafe { &mut *ptr::addr_of_mut!(USR2) };
    load_user_into(rp.author, au);
    w_u8(b'{');
    w_ju(b"seq", rp.seq as u64); w_ju(b"parent", rp.parent as u64);
    w_js(b"author", rp.author); w_js(b"author_name", au.name); w_ju(b"author_role", au.role as u64);
    w_ju(b"created", rp.created); w_ju(b"edited", rp.edited); w_jb(b"hidden", rp.hidden);
    w_ji(b"score", rp.score as i64); w_ju(b"tips", rp.tips);
    w_js(b"body", rp.body); w_js(b"media", rp.media);
    w_u8(b'}');
}

const U_METHODS: &[u8] = b"init\0register_account\0set_profile\0create_thread\0create_reply\0edit_post\0vote\0tip\0flag\0mod_action\0set_role\0set_ban\0set_config\0set_member\0set_gate\0seal_next\0spawn_next\0put_media\0set_policy\0index_users\0import_user\0sweep\0index_boards";
const Q_METHODS: &[u8] = b"get_meta\0get_member\0get_account\0get_thread\0get_threads\0get_replies\0get_user\0get_vote\0get_flags\0get_mod_log\0get_media\0get_users\0get_boards";
const MOD_ACTS: &[u8] = b"lock\0unlock\0pin\0unpin\0hide\0unhide\0resolve\0dismiss";
const IMG_CTS: &[u8] = b"image/webp\0image/jpeg\0image/png\0image/gif";

fn ok() -> bool { unsafe { ERR == 0 } }
fn err(c: i32) { unsafe { ERR = c; } }

fn run_entry(ptr: i32, len: i32, is_view: bool) -> i32 {
    if ptr < 0 || len < 0 { return 1; }
    unsafe { ERR = 0; }
    let raw = unsafe { slice::from_raw_parts(ptr as usize as *const u8, len as usize) };
    if !parse_request(raw) { return 2; }
    if !load_meta() { return unsafe { ERR }; }
    if is_view { handle_query(); } else { handle_update(); }
    unsafe { ERR }
}

#[inline(never)]
fn handle_update() {
    let ep = current_epoch();
    let caller = sl_as(caller_sl());
    let m = meta_mut();
    let u = unsafe { &mut *ptr::addr_of_mut!(USR) };

    match find_z(U_METHODS, sl_as(unsafe { REQ_METH })) {
        0 => {
            if m.initialized || !is_valid_addr(caller) { return err(110); }
            let (title, desc, cats_raw, prev) = (p_trim(0), p_opt_trim(1), p_opt(2), p_opt_trim(3));
            let (si, pmode, gated, salt) = (p_opt_u32(4, 1), p_opt_u32(5, 0), p_opt_u32(6, 0) != 0, p_opt_trim(7));
            if !ok() { return; }
            if title.is_empty() || title.len() > 80 || desc.len() > 280 || si == 0 || pmode > 2 || salt.len() > 64 { return err(111); }
            if !prev.is_empty() && !is_valid_addr(prev) { return err(112); }
            let cats = if trim_ws(cats_raw).is_empty() { b"General\nDevelopment\nMeta".as_slice() } else {
                let s = clean_cats_sl(cats_raw); if !ok() { return; } sl_as(s)
            };
            m.initialized = true; m.archived = false; m.shard_index = si;
            m.owner = caller; m.title = dup(title); m.desc = dup(desc);
            m.cats = cats; m.prev = dup(prev); m.privacy_mode = pmode as u8; m.gated = gated; m.salt = dup(salt);
            load_user_into(caller, u); u.role = 2;
            if save_user(u, caller, ep) { emit_event(b"ForumInit", title); finish_bool(); }
        }

        1 => {
            if !require_open(caller) { return; }
            let (handle, vault, main_addr, proof_tx) = (p_trim(0), p_trim(1), p_opt_trim(2), p_opt_trim(3));
            if !ok() { return; }
            if vault.len() < 16 { return err(118); }
            k_pref(b'k', caller);
            let is_upd = k_get_opt().is_some();
            if !enforce_policy(u, ep, if is_upd { 5 } else { 4 }, false) { return; }
            if !save_acct_kv(caller, handle, main_addr, proof_tx, vault, is_upd) { return; }
            if u.name.is_empty() { u.name = dup(handle); }
            if save_user(u, caller, ep) { emit_event(b"AccountRegistered", handle); finish_bool(); }
        }

        2 => {
            if !require_open(caller) { return; }
            if !enforce_policy(u, ep, if u.exists { 5 } else { 4 }, false) { return; }
            let (name, bio) = (p_trim(0), p_opt_trim(1));
            if !ok() { return; }
            if name.len() > 48 || bio.len() > 200 || has_ctrl_or_zw(name) || has_ctrl_or_zw(bio) { return err(120); }
            if is_reserved_name(name) { return err(121); }
            u.name = dup(name); u.bio = dup(bio);
            if save_user(u, caller, ep) { emit_event(b"ProfileUpdated", caller); finish_bool(); }
        }

        3 => {
            if !require_open(caller) { return; }
            let (cat, title, body, media) = (p_u32(0), p_trim(1), p_trim(2), p_opt_trim(3));
            if !ok() || !enforce_policy(u, ep, 0, !media.is_empty()) { return; }
            if cat >= cat_count() { return err(130); }
            let (mt, mb) = if m.privacy_mode == 1 { (512, 6144) } else { (140, 4096) };
            if title.is_empty() || title.len() > mt || body.is_empty() || body.len() > mb { return err(131); }
            if m.privacy_mode == 1 && (!is_e2e_ct(title) || !is_e2e_ct(body)) { return err(133); }
            if !is_valid_media(media) { return err(132); }
            m.thread_count = m.thread_count.saturating_add(1);
            let tid = m.thread_count;
            *thr_mut() = Thread { tid, cat: cat as u16, created: ep, edited: 0, flags: 0, score: 0, tips: 0, replies: 0, author: caller, title: dup(title), body: dup(body), media: dup(media) };
            u.posts = u.posts.saturating_add(1); u.last_post = ep;
            if save_thread() && append_cat_index(cat, tid) && save_user(u, caller, ep) && save_meta() {
                w_reset(16); w_dec(tid as u64); emit_event(b"ThreadCreated", w_sl()); write_u64(tid as u64);
            }
        }

        4 => {
            if !require_open(caller) { return; }
            let (tid, parent, body, media) = (p_u32(0), p_u32(1), p_trim(2), p_opt_trim(3));
            if !ok() || !enforce_policy(u, ep, 1, !media.is_empty()) { return; }
            let mb = if m.privacy_mode == 1 { 3200 } else { 2048 };
            if body.is_empty() || body.len() > mb || !is_valid_media(media) { return err(140); }
            if m.privacy_mode == 1 && !is_e2e_ct(body) { return err(133); }
            if !load_thread(tid) { return err(141); }
            let t = thr_mut();
            if (t.flags & 5) != 0 { return err(142); }
            if parent > t.replies { return err(143); }
            t.replies = t.replies.saturating_add(1);
            let seq = t.replies;
            m.post_count = m.post_count.saturating_add(1);
            k_pair(b'p', tid, (seq - 1) / REPLY_BUCKET);
            if !w_bucket_start(128 + body.len()) { return; }
            w_u32(seq); w_u32(parent); w_u64(ep); w_u64(0); w_u8(0); w_i32(0); w_u64(0);
            w_bstr(caller); w_bstr(body); w_bstr(media);
            u.posts = u.posts.saturating_add(1); u.last_post = ep;
            if k_put_w() && save_thread() && save_user(u, caller, ep) && save_meta() {
                w_reset(24); w_dec(tid as u64); w_u8(b':'); w_dec(seq as u64);
                emit_event(b"ReplyCreated", w_sl()); write_u64(seq as u64);
            }
        }

        5 => {
            if !require_open(caller) { return; }
            let (tt, tid, seq) = (p_u32(0), p_u32(1), p_u32(2));
            let (title, body, media) = (p_opt_trim(3), p_trim(4), p_opt_trim(5));
            if !ok() || !enforce_policy(u, ep, 5, !media.is_empty()) { return; }
            if !is_valid_media(media) { return err(150); }
            let is_mod = u.role >= 1;
            let mut mod_edited = false;
            if tt == 0 {
                if !load_thread(tid) { return err(151); }
                let t = thr_mut();
                if t.author != caller && !is_mod { return err(152); }
                if (t.flags & 5) != 0 && !is_mod { return err(153); }
                let (mt, mb) = if m.privacy_mode == 1 { (512, 6144) } else { (140, 4096) };
                if body.is_empty() || body.len() > mb || (!title.is_empty() && title.len() > mt) { return err(154); }
                if m.privacy_mode == 1 && (!is_e2e_ct(body) || (!title.is_empty() && !is_e2e_ct(title))) { return err(133); }
                mod_edited = t.author != caller;
                if !title.is_empty() { t.title = dup(title); }
                t.body = dup(body); t.media = dup(media); t.edited = ep;
                if !save_thread() { return; }
            } else if tt == 1 && seq > 0 {
                let mb = if m.privacy_mode == 1 { 3200 } else { 2048 };
                if body.is_empty() || body.len() > mb { return err(155); }
                if m.privacy_mode == 1 && !is_e2e_ct(body) { return err(133); }
                if !load_thread(tid) { return err(151); }
                if (thr_mut().flags & 5) != 0 && !is_mod { return err(153); }
                let bucket = (seq - 1) / REPLY_BUCKET;
                let cnt = load_replies_bucket(tid, bucket);
                if cnt < 0 { return; }
                let mut found = false;
                for it in replies_mut(cnt as usize).iter_mut() {
                    if it.seq == seq {
                        if it.author != caller && !is_mod { return err(152); }
                        if it.hidden && !is_mod { return err(153); }
                        mod_edited = it.author != caller;
                        it.body = dup(body); it.media = dup(media); it.edited = ep; found = true; break;
                    }
                }
                if !found { return err(156); }
                if !save_replies_bucket(tid, bucket, cnt as usize) { return; }
            } else { return err(157); }
            if mod_edited {
                w_reset(24); w_dec(tid as u64);
                if tt == 1 { w_u8(b':'); w_dec(seq as u64); }
                let tgt = dup(w_sl());
                if !append_mod_log(ep, b"edit", tgt, caller, &[]) { return; }
            }
            emit_event(b"PostEdited", caller); finish_bool();
        }

        6 => do_vote(caller, ep),
        7 => do_tip(caller, ep),

        8 => {
            if !require_open(caller) || !enforce_policy(u, ep, 6, false) { return; }
            let (tt, tid, seq, reason) = (p_u32(0), p_u32(1), p_u32(2), p_trim(3));
            if !ok() { return; }
            if reason.is_empty() || reason.len() > 200 { return err(180); }
            if sl_empty(target_author_sl(tt, tid, seq)) { return; }
            m.flag_count = m.flag_count.saturating_add(1);
            let fid = m.flag_count;
            k_num(b'f', (fid - 1) / FLAG_BUCKET);
            if !w_bucket_start(160 + reason.len()) { return; }
            w_u32(fid); w_u8(0); w_u8(tt as u8); w_u32(tid);
            w_u32(if tt == 0 { 0 } else { seq }); w_u64(ep);
            w_bstr(caller); w_bstr(reason); w_bstr(&[]);
            u.last_post = ep;
            if k_put_w() && save_user(u, caller, ep) && save_meta() {
                w_reset(16); w_dec(fid as u64); emit_event(b"Flagged", w_sl()); write_u64(fid as u64);
            }
        }

        9 => do_mod_action(caller, ep),

        10 => {
            if !require_role(caller, 2, false) { return; }
            let (target, role) = (p_bytes(0), p_u32(1));
            if !ok() { return; }
            if !is_valid_addr(target) || role > 2 || target == m.owner { return err(201); }
            let tu = unsafe { &mut *ptr::addr_of_mut!(USR2) };
            load_user_into(target, tu); tu.role = role as u8;
            let rb = [b'0' + role as u8];
            if save_user(tu, target, ep) && append_mod_log(ep, b"set_role", target, caller, &rb) { finish_bool(); }
        }

        11 => {
            if !require_role(caller, 1, true) { return; }
            let (target, ban, note) = (p_bytes(0), p_u32(1) != 0, p_opt_trim(2));
            if !ok() { return; }
            if !is_valid_addr(target) || target == m.owner || note.len() > 200 { return err(211); }
            let tu = unsafe { &mut *ptr::addr_of_mut!(USR2) };
            load_user_into(target, tu);
            if caller != m.owner && u.role <= tu.role { return err(212); }
            tu.banned = ban;
            if save_user(tu, target, ep) && append_mod_log(ep, if ban { b"ban" } else { b"unban" }, target, caller, note) { finish_bool(); }
        }

        12 => {
            if !require_role(caller, 2, false) { return; }
            let (title, desc, cats_raw) = (p_trim(0), p_opt_trim(1), p_opt(2));
            if !ok() { return; }
            if title.is_empty() || title.len() > 80 || desc.len() > 280 { return err(221); }
            m.title = dup(title); m.desc = dup(desc);
            if !trim_ws(cats_raw).is_empty() {
                let s = clean_cats_sl(cats_raw); if !ok() { return; } m.cats = sl_as(s);
            }
            emit_event(b"ConfigUpdated", title); finish_bool();
        }

        13 => {
            if !require_role(caller, 2, false) { return; }
            let (target, allow) = (p_bytes(0), p_u32(1) != 0);
            if !ok() { return; }
            if !is_valid_addr(target) { return err(226); }
            k_pref(b'a', target);
            if allow { if !k_put_bytes(&[1u8], true) { return; } } else { k_del_tracked(); }
            if append_mod_log(ep, if allow { b"member_add" } else { b"member_del" }, target, caller, &[]) { finish_bool(); }
        }

        14 => {
            if !require_role(caller, 2, false) { return; }
            let (gated, pmode, salt) = (p_u32(0) != 0, p_opt_u32(1, m.privacy_mode as u32), p_opt_trim(2));
            if !ok() { return; }
            if pmode > 2 || salt.len() > 64 { return err(228); }
            m.gated = gated; m.privacy_mode = pmode as u8;
            if !salt.is_empty() { m.salt = dup(salt); }
            emit_event(b"GateUpdated", caller); finish_bool();
        }

        15 => {
            if !require_owner(caller, true) { return; }
            let next = p_trim(0);
            if !ok() { return; }
            if !is_valid_addr(next) { return err(231); }
            m.next = dup(next); m.archived = true;
            if save_meta() { emit_event(b"ShardSealed", next); write_str(next); }
        }

        16 => {
            if !require_owner(caller, false) { return; }
            let code_b64 = p_trim(0);
            if !ok() { return; }
            if !is_valid_b64(code_b64) { return err(241); }
            w_reset(code_b64.len() + 340);
            w_ext(br#"{"runtime":"wasm_v1","privacy_class":""#);
            w_ext(if m.privacy_mode == 2 {
                br#"sealed","browser_mode":"native_sealed","resource_mode":"sealed_read"#
            } else {
                br#"public","browser_mode":"gateway_allowed","resource_mode":"public_resources"#
            });
            w_ext(br#"","code_b64":""#); w_ext(code_b64);
            w_ext(br#"","policy_hash":null,"members_root":null,"export_policy":null,"limits":{"max_stable_bytes":"33554432","max_assets_bytes":"33554432","max_inline_value":"65536","max_wasm_bytes":"33554432"}}"#);
            let spec = dup(w_sl());
            let s = circle_invoke_sl(b"circle_spawn", 4, spec, 4, b"caller", 2);
            if !ok() { return; }
            let next_id = sl_as(s);
            if unsafe { REQ_PTAG[7] } != 4 || !is_valid_addr(next_id) { return err(242); }
            emit_event(b"ShardSpawned", next_id); write_str(next_id);
        }

        17 => {
            if !require_open(caller) || !enforce_policy(u, ep, 2, true) { return; }
            let (ct, data) = (p_trim(0), p_bytes(1));
            if !ok() { return; }
            let ok_ct = if m.privacy_mode == 1 {
                ct == b"application/octet-stream"
            } else {
                find_z(IMG_CTS, ct) >= 0
            };
            if !ok_ct || data.is_empty() { return err(245); }
            if data.len() > (eff_media_kb() as usize) * 1000 { return err(258); }
            m.media_count = m.media_count.saturating_add(1);
            let mid = m.media_count;
            w_reset(ct.len() + data.len() + 8); w_bstr(ct); w_bstr(data);
            k_num(b'x', mid);
            u.last_media = ep;
            if k_put_w() && save_user(u, caller, ep) && save_meta() {
                w_reset(20); w_ext(b"/kv/"); w_dec(mid as u64);
                emit_event(b"MediaAdded", w_sl()); write_w();
            }
        }

        18 => {
            if !require_role(caller, 2, false) { return; }
            let p = pol_mut();
            p.reg_cd = p_opt_u32(0, 0).min(1_000_000);
            p.post_cd = p_opt_u32(1, 0).min(1_000_000);
            p.min_rep_topic = p_opt_i64(2, 0).clamp(-1000, 100_000) as i32;
            p.min_rep_media = p_opt_i64(3, 0).clamp(-1000, 100_000) as i32;
            p.min_rep_vote = p_opt_i64(4, 0).clamp(-1000, 100_000) as i32;
            p.flags = (p_opt_u32(5, 0) & 7) as u8;
            p.max_media_kb = p_opt_u32(6, 60).clamp(8, 60) as u16;
            if save_policy() && append_mod_log(ep, b"set_policy", caller, caller, &[]) { finish_bool(); }
        }

        19 => {
            if !require_role(caller, 2, false) { return; }
            let list = p_bytes(0);
            if !ok() { return; }
            let tu = unsafe { &mut *ptr::addr_of_mut!(USR2) };
            let mut added = 0u64;
            let mut pos = 0;
            while pos <= list.len() {
                let a = trim_ws(sl_as(next_part(list, &mut pos, b',')));
                if !is_valid_addr(a) { continue; }
                load_user_into(a, tu);
                if tu.exists && !tu.indexed { if !save_user(tu, a, ep) { return; } added += 1; }
            }
            if save_meta() { write_u64(added); }
        }

        20 => do_import_user(caller, ep),
        21 => {
            if !require_owner(caller, true) { return; }
            let (to, amt) = (p_bytes(0), p_i64(1));
            if !ok() { return; }
            if !is_valid_addr(to) || amt <= 0 { return err(171); }
            let amt_sl = transfer_oct(to, amt as u64);
            if !sl_empty(amt_sl) && append_mod_log(ep, b"sweep", to, caller, sl_as(amt_sl)) { finish_bool(); }
        }
        22 => do_index_boards(caller),

        _ => err(99),
    }
}

#[inline(never)]
fn do_import_user(caller: &'static [u8], ep: u64) {
    if !require_owner(caller, false) { return; }
    let (addr, rf, rep, posts) = (p_bytes(0), p_u32(1), p_opt_i64(2, 0), p_opt_u32(3, 0));
    let (name, bio, handle, packed) = (p_opt_trim(4), p_opt_trim(5), p_opt_trim(6), p_opt(7));
    if !ok() { return; }
    let role = (rf & 3) as u8;
    if !is_valid_addr(addr) || role > 2 || name.len() > 48 || bio.len() > 200 { return err(201); }
    let tu = unsafe { &mut *ptr::addr_of_mut!(USR2) };
    load_user_into(addr, tu);
    if addr == meta_mut().owner { tu.role = 2; tu.banned = false; } else { tu.role = role; tu.banned = (rf & 4) != 0; }
    tu.rep = rep.clamp(i32::MIN as i64, i32::MAX as i64) as i32;
    tu.posts = posts;
    if !name.is_empty() { tu.name = dup(name); }
    if !bio.is_empty() { tu.bio = dup(bio); }
    if (rf & 8) != 0 {
        k_pref(b'a', addr);
        if !k_put_bytes(&[1u8], true) { return; }
    }
    if !handle.is_empty() {
        let mut pos = 0;
        let ma = trim_ws(sl_as(next_part(packed, &mut pos, b'\n')));
        let ptx = trim_ws(sl_as(next_part(packed, &mut pos, b'\n')));
        let vlt = if pos <= packed.len() { trim_ws(sub(packed, pos, packed.len())) } else { &[] };
        if !save_acct_kv(addr, handle, ma, ptx, vlt, false) { return; }
    }
    if save_user(tu, addr, ep) { finish_bool(); }
}

#[inline(never)]
fn do_index_boards(caller: &'static [u8]) {
    if !require_role(caller, 2, false) { return; }
    let m = meta_mut();
    let cc = cat_count().min(16);
    let mut c = 0u32;
    while c < cc {
        let prev = cat_index_count(c);
        let bc = (prev + CAT_BUCKET - 1) / CAT_BUCKET;
        let mut b = 0u32;
        while b < bc { k_pair(b'c', c, b); k_del_tracked(); b += 1; }
        k_num(b'C', c); k_del_tracked();
        c += 1;
    }
    let mut added = 0u64;
    let mut tid = 1u32;
    while tid <= m.thread_count {
        if load_thread(tid) {
            if !append_cat_index(thr_mut().cat as u32, tid) { return; }
            added += 1;
        }
        tid += 1;
    }
    if save_meta() { write_u64(added); }
}

#[inline(never)]
fn rewrite_vote_list(actor: &[u8], new_val: i8, append: bool, out_prev: &mut i8, out_found: &mut bool) -> i32 {
    let mut new_cnt: u16 = 0;
    *out_found = false;
    w_reset(128); w_u16(0);
    if r_kv() {
        let cnt = r_u16() as usize;
        if !r_ok() { err(62); return -1; }
        for _ in 0..cnt {
            let (a, v) = (r_bstr(), r_u8());
            if !r_ok() { err(62); return -1; }
            if a == actor {
                *out_prev = v as i8; *out_found = true;
                if new_val != 0 { w_bstr(a); w_u8(new_val as u8); new_cnt += 1; }
            } else { w_bstr(a); w_u8(v); new_cnt += 1; }
        }
    }
    if append && !*out_found && new_val != 0 {
        if new_cnt >= MAX_VOTERS_BUCKET { err(166); return -1; }
        w_bstr(actor); w_u8(new_val as u8); new_cnt += 1;
    }
    new_cnt as i32
}

#[inline(never)]
fn put_or_del_vote_list(cnt: i32) -> bool {
    if cnt == 0 { k_del_tracked(); true } else {
        let cb = (cnt as u16).to_le_bytes();
        unsafe { *W_PTR = cb[0]; *W_PTR.add(1) = cb[1]; }
        k_put_w()
    }
}

#[inline(never)]
fn lookup_vote_in_k(addr: &[u8]) -> i32 {
    if !r_kv() { return -2; }
    let cnt = r_u16();
    if !r_ok() { return -2; }
    for _ in 0..cnt {
        let (a, v) = (r_bstr(), r_u8());
        if !r_ok() { break; }
        if a == addr { return (v as i8) as i32; }
    }
    -2
}

#[inline(never)]
fn do_vote(actor: &'static [u8], ep: u64) {
    let u = unsafe { &mut *ptr::addr_of_mut!(USR) };
    if !require_open(actor) || !enforce_policy(u, ep, 3, false) { return; }
    let (tt, tid, seq, delta) = (p_u32(0), p_u32(1), p_u32(2), p_i64(3));
    if !ok() { return; }
    if delta < -1 || delta > 1 { return err(160); }
    let author_sl = target_author_sl(tt, tid, seq);
    if sl_empty(author_sl) { return; }
    let author = sl_as(author_sl);
    if author == actor { return err(165); }

    let new_val = delta as i8;
    let ttype = tt as u8;
    let use_seq = if ttype == 0 { 0 } else { seq };
    let mut prev: i8 = 0;
    let mut found = false;

    k_vote_legacy(ttype, tid, use_seq);
    let leg_cnt = rewrite_vote_list(actor, 0, false, &mut prev, &mut found);
    if leg_cnt < 0 { return; }
    if found && !put_or_del_vote_list(leg_cnt) { return; }

    let hb = voter_bucket(actor);
    k_vote_b(ttype, tid, use_seq, hb);
    let new_cnt = rewrite_vote_list(actor, new_val, true, &mut prev, &mut found);
    if new_cnt < 0 { return; }
    let diff = (new_val as i32) - (prev as i32);
    if diff != 0 {
        k_vote_b(ttype, tid, use_seq, hb);
        if !put_or_del_vote_list(new_cnt) { return; }
        if ttype == 0 {
            if !load_thread(tid) { return err(161); }
            let t = thr_mut(); t.score = t.score.saturating_add(diff);
            if !save_thread() { return; }
        } else {
            let bucket = (seq - 1) / REPLY_BUCKET;
            let cnt = load_replies_bucket(tid, bucket);
            if cnt < 0 { return; }
            for it in replies_mut(cnt as usize).iter_mut() { if it.seq == seq { it.score = it.score.saturating_add(diff); break; } }
            if !save_replies_bucket(tid, bucket, cnt as usize) { return; }
        }
        let au = unsafe { &mut *ptr::addr_of_mut!(USR2) };
        load_user_into(author, au); au.rep = au.rep.saturating_add(diff);
        if !save_user(au, author, ep) { return; }
        if !u.exists && !save_user(u, actor, ep) { return; }
        if !save_meta() { return; }
        emit_event(b"Voted", author);
    }
    write_i64(diff as i64);
}

#[inline(never)]
fn do_tip(actor: &'static [u8], ep: u64) {
    let sender = unsafe { &mut *ptr::addr_of_mut!(USR) };
    if !require_open(actor) || !enforce_policy(sender, ep, 5, false) { return; }
    let (tt, tid, seq) = (p_u32(0), p_u32(1), p_u32(2));
    if !ok() { return; }
    let v_sl = circle_invoke_sl(b"call_value", 0, &[], 0, &[], 0);
    if !ok() { return; }
    if unsafe { REQ_PTAG[7] } != 3 { return err(170); }
    let v_i64 = parse_i64_err(sl_as(v_sl));
    if !ok() || v_i64 <= 0 { return err(171); }
    let amount = v_i64 as u64;

    let mut r_bucket: u32 = 0;
    let mut r_cnt: usize = 0;
    let mut r_idx: usize = 0;
    let recipient: &'static [u8] = if tt == 0 {
        if !load_thread(tid) { return err(172); }
        let t = thr_mut();
        if t.author == actor { return err(173); }
        if t.tips.checked_add(amount).is_none() { return err(178); }
        t.author
    } else if tt == 1 && seq > 0 {
        r_bucket = (seq - 1) / REPLY_BUCKET;
        let cnt = load_replies_bucket(tid, r_bucket);
        if cnt < 0 { return; }
        r_cnt = cnt as usize;
        let mut rec: &'static [u8] = &[];
        for (i, it) in replies_slice(r_cnt).iter().enumerate() {
            if it.seq == seq {
                if it.author == actor { return err(173); }
                if it.tips.checked_add(amount).is_none() { return err(178); }
                rec = it.author; r_idx = i; break;
            }
        }
        if rec.is_empty() { return err(175); }
        rec
    } else { return err(176); };

    let ru = unsafe { &mut *ptr::addr_of_mut!(USR2) };
    load_user_into(recipient, ru);
    let Some(new_in) = ru.tips_in.checked_add(amount) else { return err(178); };
    let Some(new_out) = sender.tips_out.checked_add(amount) else { return err(178); };

    let amt_sl = transfer_oct(recipient, amount);
    if sl_empty(amt_sl) { return; }

    if tt == 0 {
        thr_mut().tips += amount;
        if !save_thread() { return; }
    } else {
        replies_mut(r_cnt)[r_idx].tips += amount;
        if !save_replies_bucket(tid, r_bucket, r_cnt) { return; }
    }
    ru.tips_in = new_in;
    sender.tips_out = new_out;
    if save_user(ru, recipient, ep) && save_user(sender, actor, ep) && save_meta() {
        w_reset(72); w_ext(recipient); w_u8(b':'); w_ext(sl_as(amt_sl));
        emit_event(b"Tipped", w_sl()); write_u64(amount);
    }
}

#[inline(never)]
fn do_mod_action(caller: &'static [u8], ep: u64) {
    let (action, a1, a2, note) = (p_bytes(0), p_u32(1), p_opt_u32(2, 0), p_opt_trim(3));
    if !ok() { return; }
    let aid = find_z(MOD_ACTS, action);
    if aid < 0 { return err(196); }
    if !require_role(caller, 1, aid >= 4) { return; }
    if note.len() > 200 { return err(191); }
    w_reset(24); w_dec(a1 as u64);
    if a2 > 0 { w_u8(b':'); w_dec(a2 as u64); }
    let target = dup(w_sl());

    match aid {
        0 | 1 => {
            if !load_thread(a1) { return err(192); }
            let t = thr_mut();
            if aid == 0 { t.flags |= 1; } else { t.flags &= !1; }
            if !save_thread() { return; }
        }
        2 | 3 => {
            if !load_thread(a1) { return err(192); }
            let mut pins = [0u32; 16];
            let mut cnt = load_pins(&mut pins);
            let t = thr_mut();
            if aid == 2 {
                t.flags |= 2;
                let mut has = false;
                for &pid in &pins[..cnt] { if pid == a1 { has = true; break; } }
                if !has { if cnt >= 16 { return err(193); } pins[cnt] = a1; cnt += 1; }
            } else {
                t.flags &= !2;
                let mut w = 0;
                for i in 0..cnt { if pins[i] != a1 { pins[w] = pins[i]; w += 1; } }
                cnt = w;
            }
            w_reset(2 + cnt * 4); w_u16(cnt as u16);
            for &pid in &pins[..cnt] { w_u32(pid); }
            k_set(b"pins");
            if !k_put_w() || !save_thread() { return; }
        }
        4 | 5 => {
            let hide = aid == 4;
            if a2 == 0 {
                if !load_thread(a1) { return err(192); }
                let t = thr_mut();
                if hide { t.flags |= 4; } else { t.flags &= !4; }
                if !save_thread() { return; }
            } else {
                let bucket = (a2 - 1) / REPLY_BUCKET;
                let cnt = load_replies_bucket(a1, bucket);
                if cnt < 0 { return; }
                let mut found = false;
                for it in replies_mut(cnt as usize).iter_mut() { if it.seq == a2 { it.hidden = hide; found = true; break; } }
                if !found { return err(194); }
                if !save_replies_bucket(a1, bucket, cnt as usize) { return; }
            }
        }
        _ => {
            if a1 == 0 || a1 > meta_mut().flag_count { return err(195); }
            k_num(b'f', (a1 - 1) / FLAG_BUCKET);
            if !r_kv() { return err(195); }
            let cnt = r_u16();
            if !r_ok() { return err(195); }
            w_reset(unsafe { R_LEN } + 64); w_u16(cnt);
            let mut found = false;
            for _ in 0..cnt {
                let (fid, mut st, tt, tid, seq, fep, rep, reas, mut resv) =
                    (r_u32(), r_u8(), r_u8(), r_u32(), r_u32(), r_u64(), r_bstr(), r_bstr(), r_bstr());
                if !r_ok() { return err(195); }
                if fid == a1 { st = if aid == 6 { 1 } else { 2 }; resv = caller; found = true; }
                w_u32(fid); w_u8(st); w_u8(tt); w_u32(tid); w_u32(seq);
                w_u64(fep); w_bstr(rep); w_bstr(reas); w_bstr(resv);
            }
            if !found || !k_put_w() { return err(195); }
        }
    }
    if append_mod_log(ep, action, target, caller, note) { finish_bool(); }
}

#[inline(never)]
fn handle_query() {
    let m = meta_mut();
    match find_z(Q_METHODS, sl_as(unsafe { REQ_METH })) {
        0 => {
            load_policy();
            let p = pol_mut();
            w_reset(640); w_u8(b'{');
            w_js(b"version", b"forum-wasm/2.5");
            w_jb(b"initialized", m.initialized); w_jb(b"archived", m.archived);
            w_ju(b"shard_index", m.shard_index as u64);
            w_js(b"owner", m.owner); w_js(b"title", m.title); w_js(b"description", m.desc);
            w_jkey(b"categories"); w_u8(b'[');
            let mut pos = 0; let mut first = true;
            while pos <= m.cats.len() {
                let c = sl_as(next_part(m.cats, &mut pos, b'\n'));
                if c.is_empty() { continue; }
                if !first { w_u8(b','); } first = false; w_jstr(c);
            }
            w_u8(b']');
            w_js(b"prev_circle", m.prev); w_js(b"next_circle", m.next);
            w_ju(b"thread_count", m.thread_count as u64); w_ju(b"post_count", m.post_count as u64);
            w_ju(b"flag_count", m.flag_count as u64); w_ju(b"mod_count", m.mod_count as u64);
            w_ju(b"user_count", m.user_count as u64); w_ju(b"indexed_users", user_index_count() as u64);
            w_ju(b"kv_entries", m.kv_entries as u64); w_ju(b"kv_bytes", m.kv_bytes);
            w_ju(b"privacy_mode", m.privacy_mode as u64); w_jb(b"gated", m.gated);
            w_js(b"salt", m.salt); w_ju(b"media_count", m.media_count as u64);
            w_ju(b"reg_cooldown", p.reg_cd as u64); w_ju(b"post_cooldown", p.post_cd as u64);
            w_ji(b"min_rep_topic", p.min_rep_topic as i64); w_ji(b"min_rep_media", p.min_rep_media as i64);
            w_ji(b"min_rep_vote", p.min_rep_vote as i64);
            w_jb(b"media_enabled", (p.flags & 1) == 0); w_jb(b"reg_paused", (p.flags & 2) != 0);
            w_jb(b"read_only", (p.flags & 4) != 0); w_ju(b"max_media_kb", eff_media_kb() as u64);
            w_ju(b"epoch", current_epoch()); w_u8(b'}');
            write_w();
        }

        1 => {
            let addr = p_bytes(0); if !ok() { return; }
            let u = unsafe { &mut *ptr::addr_of_mut!(USR) };
            load_user_into(addr, u);
            write_bool(is_member_allowed(addr, u.role));
        }

        2 => {
            let q = p_trim(0); if !ok() { return; }
            let poster: Option<&[u8]> = if is_valid_addr(q) { Some(q) } else {
                let lh = norm_handle_sl(q);
                if !sl_empty(lh) { k_pref(b'h', sl_as(lh)); k_get_opt() } else { None }
            };
            if let Some(p) = poster {
                k_pref(b'k', p);
                if r_kv() {
                    let (handle, main_addr, proof_tx, vault) = (r_bstr(), r_bstr(), r_bstr(), r_bstr());
                    w_reset(160 + vault.len()); w_u8(b'{');
                    w_jb(b"exists", true); w_js(b"poster", p); w_js(b"handle", handle);
                    w_js(b"main_addr", main_addr); w_js(b"proof_tx", proof_tx); w_js(b"vault", vault);
                    w_u8(b'}'); write_w(); return;
                }
            }
            write_str(br#"{"exists":false}"#);
        }

        3 => {
            let tid = p_u32(0); if !ok() { return; }
            if !load_thread(tid) { write_str(b"null"); return; }
            w_reset(512); w_thread_json(false); write_w();
        }

        4 => query_threads(),

        5 => {
            let tid = p_u32(0); if !ok() { return; }
            let (offset, limit) = (p_opt_u32(1, 0), p_opt_u32(2, 50).clamp(1, 50));
            let total = if load_thread(tid) { thr_mut().replies } else { 0 };
            w_reset(2048); w_u8(b'{');
            w_ju(b"tid", tid as u64); w_ju(b"total", total as u64);
            w_ju(b"offset", offset as u64); w_ju(b"limit", limit as u64);
            w_jkey(b"replies"); w_u8(b'[');
            let mut next_off: u32 = 0;
            if total > 0 && offset < total {
                let first_seq = offset + 1;
                let last_seq = offset.saturating_add(limit).min(total);
                let mut first = true;
                let mut emitted: u32 = 0;
                let mut b = (first_seq - 1) / REPLY_BUCKET;
                let b_end = (last_seq - 1) / REPLY_BUCKET;
                'outer: while b <= b_end {
                    let cnt = load_replies_bucket(tid, b);
                    if cnt < 0 { break; }
                    for it in replies_slice(cnt as usize) {
                        if it.seq >= first_seq && it.seq <= last_seq {
                            if emitted > 0 && unsafe { W_LEN } >= 20480 {
                                next_off = offset.saturating_add(emitted);
                                break 'outer;
                            }
                            if !first { w_u8(b','); } first = false;
                            w_reply_json(it); emitted += 1;
                        }
                    }
                    b += 1;
                }
                if next_off == 0 && offset.saturating_add(emitted) < total {
                    next_off = offset.saturating_add(emitted);
                }
            }
            w_u8(b']'); w_ju(b"next_offset", next_off as u64); w_u8(b'}'); write_w();
        }

        6 => {
            let addr = p_bytes(0); if !ok() { return; }
            let u = unsafe { &mut *ptr::addr_of_mut!(USR) };
            load_user_into(addr, u);
            w_reset(256); w_user_json(addr, u); write_w();
        }

        7 => {
            let (tt, tid, seq, addr) = (p_u32(0), p_u32(1), p_u32(2), p_bytes(3));
            if !ok() { return; }
            let ttype = if tt == 0 { 0 } else { 1 };
            let use_seq = if tt == 0 { 0 } else { seq };
            k_vote_b(ttype, tid, use_seq, voter_bucket(addr));
            let mut v = lookup_vote_in_k(addr);
            if v == -2 {
                k_vote_legacy(ttype, tid, use_seq);
                v = lookup_vote_in_k(addr);
            }
            write_i64(if v == -2 { 0 } else { v as i64 });
        }

        8 => query_bucket_log(m.flag_count, FLAG_BUCKET, b'f', b"flags", true),
        9 => query_bucket_log(m.mod_count, MOD_BUCKET, b'l', b"logs", false),

        10 => {
            let mid = p_u32(0); if !ok() { return; }
            k_num(b'x', mid);
            if !r_kv() { write_str(b""); return; }
            let (ct, data) = (r_bstr(), r_bstr());
            if !r_ok() { write_str(b""); return; }
            w_reset(ct.len() + data.len() + 2); w_ext(ct); w_u8(b'\n'); w_ext(data); write_w();
        }

        11 => {
            let (page, limit) = (p_opt_u32(0, 1).max(1), p_opt_u32(1, 50).clamp(1, 50));
            let total = user_index_count();
            let offset = (page - 1).checked_mul(limit);
            w_reset(2048); w_u8(b'{');
            w_ju(b"total", total as u64); w_ju(b"page", page as u64); w_ju(b"limit", limit as u64);
            w_jkey(b"users"); w_u8(b'[');
            if let Some(off) = offset {
                if total > 0 && off < total {
                    let high = total - 1 - off;
                    let low = high.saturating_sub(limit - 1);
                    let mut first = true;
                    let mut cur_b = u32::MAX;
                    let mut cur_raw: &'static [u8] = &[];
                    let u = unsafe { &mut *ptr::addr_of_mut!(USR) };
                    let mut idx = high;
                    loop {
                        let b = idx / USER_BUCKET;
                        if b != cur_b { cur_b = b; k_num(b'U', b); cur_raw = k_get_opt().unwrap_or(&[]); }
                        let slot = (idx % USER_BUCKET) as usize * 47;
                        if slot + 47 <= cur_raw.len() {
                            let addr = sub(cur_raw, slot, slot + 47);
                            load_user_into(addr, u);
                            if !first { w_u8(b','); } first = false; w_user_json(addr, u);
                        }
                        if idx == low { break; }
                        idx -= 1;
                    }
                }
            }
            w_ext(b"]}"); write_w();
        }

        12 => query_boards(),

        _ => err(98),
    }
}

#[inline(never)]
fn query_threads() {
    let m = meta_mut();
    let (cat, page, limit) = (p_opt_i64(0, -1), p_opt_u32(1, 1).max(1), p_opt_u32(2, 20).clamp(1, 25));
    let mut pins = [0u32; 16];
    let pcnt = load_pins(&mut pins);
    let mut ids = [0u32; 25];
    let mut id_cnt = 0usize;
    let total: u32 = if cat < 0 { m.thread_count } else { cat_index_count(cat as u32) };

    if let Some(start) = (page - 1).checked_mul(limit) {
        let mut seen = 0u32;
        let lim = limit as usize;
        for &pid in pins[..pcnt].iter().rev() {
            if pid < 1 || pid > m.thread_count { continue; }
            if cat >= 0 && (!load_thread(pid) || thr_mut().cat != cat as u16) { continue; }
            if seen >= start && id_cnt < lim { ids[id_cnt] = pid; id_cnt += 1; }
            seen += 1;
            if id_cnt >= lim { break; }
        }
        let mut idx = total;
        while idx > 0 && id_cnt < lim {
            let tid = if cat < 0 { idx } else { cat_tid_at(cat as u32, idx - 1) };
            idx -= 1;
            if tid == 0 { continue; }
            let mut is_pin = false;
            for &pid in &pins[..pcnt] { if pid == tid { is_pin = true; break; } }
            if !is_pin {
                if seen >= start { ids[id_cnt] = tid; id_cnt += 1; }
                seen += 1;
            }
        }
    }

    w_reset(2048); w_u8(b'{');
    w_ju(b"shard_index", m.shard_index as u64); w_ju(b"total", total as u64);
    w_ju(b"page", page as u64); w_ju(b"limit", limit as u64);
    w_jkey(b"threads"); w_u8(b'[');
    let mut first = true;
    for &tid in &ids[..id_cnt] {
        if load_thread(tid) {
            if !first { w_u8(b','); } first = false; w_thread_json(true);
        }
    }
    w_ext(b"]}"); write_w();
}

#[inline(never)]
fn query_boards() {
    let m = meta_mut();
    let au = unsafe { &mut *ptr::addr_of_mut!(USR2) };
    w_reset(1024); w_u8(b'{');
    w_ju(b"shard_index", m.shard_index as u64);
    w_jkey(b"boards"); w_u8(b'[');
    let mut pos = 0; let mut ci = 0u32;
    while pos <= m.cats.len() {
        let name = sl_as(next_part(m.cats, &mut pos, b'\n'));
        if name.is_empty() { continue; }
        if ci > 0 { w_u8(b','); }
        let cnt = cat_index_count(ci);
        w_u8(b'{');
        w_ju(b"cat", ci as u64); w_js(b"name", name); w_ju(b"count", cnt as u64);
        w_jkey(b"latest");
        let tid = if cnt > 0 { cat_tid_at(ci, cnt - 1) } else { 0 };
        if tid > 0 && load_thread(tid) {
            let t = thr_mut();
            load_user_into(t.author, au);
            w_u8(b'{');
            w_ju(b"tid", t.tid as u64); w_js(b"title", t.title);
            w_js(b"author", t.author); w_js(b"author_name", au.name);
            w_ju(b"created", t.created); w_jb(b"hidden", (t.flags & 4) != 0);
            w_u8(b'}');
        } else {
            w_ext(b"null");
        }
        w_u8(b'}');
        ci += 1;
    }
    w_ext(b"]}"); write_w();
}

#[inline(never)]
fn query_bucket_log(total: u32, bsz: u32, pref: u8, field: &[u8], is_flag: bool) {
    let (offset, limit) = (p_opt_u32(0, 0), p_opt_u32(1, 30).clamp(1, 50));
    w_reset(1024); w_u8(b'{'); w_ju(b"total", total as u64); w_jkey(field); w_u8(b'[');
    if total > 0 && offset < total {
        let high = total - offset;
        let low = high.saturating_sub(limit - 1).max(1);
        let mut first = true;
        let mut b = (high - 1) / bsz;
        let b_low = (low - 1) / bsz;
        loop {
            k_num(pref, b);
            if r_kv() {
                let cnt = (r_u16() as usize).min(32);
                if r_ok() {
                    let mut offs = [0usize; 32];
                    let mut got = 0;
                    let mut k = 0;
                    while k < cnt {
                        let start_i = unsafe { R_I };
                        let id = r_u32();
                        if is_flag {
                            let _ = (r_u8(), r_u8(), r_u32(), r_u32(), r_u64(), r_bstr_sl(), r_bstr_sl(), r_bstr_sl());
                        } else {
                            let _ = (r_u64(), r_bstr_sl(), r_bstr_sl(), r_bstr_sl(), r_bstr_sl());
                        }
                        if !r_ok() { break; }
                        if id >= low && id <= high { unsafe { *offs.as_mut_ptr().add(got) = start_i; } got += 1; }
                        k += 1;
                    }
                    let mut i = got;
                    while i > 0 {
                        i -= 1;
                        unsafe { R_I = *offs.as_ptr().add(i); R_OK = true; }
                        let id = r_u32();
                        if !first { w_u8(b','); } first = false;
                        w_u8(b'{');
                        if is_flag {
                            let (st, tt, tid, seq, fep, rep, reas, resv) =
                                (r_u8(), r_u8(), r_u32(), r_u32(), r_u64(), r_bstr(), r_bstr(), r_bstr());
                            w_ju(b"fid", id as u64); w_ju(b"status", st as u64); w_ju(b"tt", tt as u64);
                            w_ju(b"tid", tid as u64); w_ju(b"seq", seq as u64); w_ju(b"epoch", fep);
                            w_js(b"reporter", rep); w_js(b"reason", reas); w_js(b"resolver", resv);
                        } else {
                            let (mep, act, tgt, actor, note) = (r_u64(), r_bstr(), r_bstr(), r_bstr(), r_bstr());
                            w_ju(b"mid", id as u64); w_ju(b"epoch", mep); w_js(b"action", act);
                            w_js(b"target", tgt); w_js(b"actor", actor); w_js(b"note", note);
                        }
                        w_u8(b'}');
                    }
                }
            }
            if b == b_low { break; }
            b -= 1;
        }
    }
    w_ext(b"]}"); write_w();
}
