#![no_std]

use core::ptr;
use core::slice;

const REQ_MAGIC: &[u8; 5] = b"OCWR1";
const RES_MAGIC: &[u8; 5] = b"OCWS1";
const REPLY_BUCKET: u32 = 16;
const FLAG_BUCKET: u32 = 32;
const MOD_BUCKET: u32 = 32;
const USER_BUCKET: u32 = 64;
const MAX_VOTERS: usize = 1000;

const MANIFEST: &[u8] = concat!(
    r#"{"methods":["#,
    r#"{"name":"get_meta","view":true},"#,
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

// Packed slice: (ptr | (len << 32))
type Sl = u64;
#[inline(always)]
fn sl_pack(s: &[u8]) -> Sl { (s.as_ptr() as usize as u64) | ((s.len() as u64) << 32) }
#[inline(always)]
fn sl_ptr(v: Sl) -> *const u8 { (v as u32) as usize as *const u8 }
#[inline(always)]
fn sl_len(v: Sl) -> usize { (v >> 32) as usize }
#[inline(always)]
fn sl_as(v: Sl) -> &'static [u8] {
    let n = sl_len(v);
    if n == 0 { &[] } else { unsafe { slice::from_raw_parts(sl_ptr(v), n) } }
}

// Global write buffer W — zero &mut Buf arg across all 250+ calls!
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
fn w_sl() -> &'static [u8] {
    unsafe { if W_LEN == 0 { &[] } else { slice::from_raw_parts(W_PTR, W_LEN) } }
}
#[inline(never)]
fn w_u16(v: u16) { w_ext(&v.to_le_bytes()); }
#[inline(never)]
fn w_u32(v: u32) { w_ext(&v.to_le_bytes()); }
fn w_i32(v: i32) { w_u32(v as u32); }
#[inline(never)]
fn w_u64(v: u64) { w_ext(&v.to_le_bytes()); }
#[inline(never)]
fn w_bstr(s: &[u8]) { let n = s.len().min(65535); w_u16(n as u16); w_ext(&s[..n]); }
#[inline(never)]
fn w_dec(mut v: u64) {
    if v == 0 { w_u8(b'0'); return; }
    let mut t = [0u8; 20]; let mut i = 20;
    while v > 0 { i -= 1; t[i] = b'0' + (v % 10) as u8; v /= 10; }
    w_ext(&t[i..]);
}
#[inline(never)]
fn w_idec(v: i64) { if v < 0 { w_u8(b'-'); w_dec(v.unsigned_abs()); } else { w_dec(v as u64); } }
#[inline(never)]
fn w_jstr(s: &[u8]) {
    w_u8(b'"');
    for &b in s {
        match b {
            b'"' => w_ext(b"\\\""),
            b'\\' => w_ext(b"\\\\"),
            b'\n' => w_ext(b"\\n"),
            b'\r' => w_ext(b"\\r"),
            b'\t' => w_ext(b"\\t"),
            0x00..=0x1f => {
                w_ext(b"\\u00");
                let hi = b >> 4; let lo = b & 0xf;
                w_u8(if hi < 10 { b'0' + hi } else { b'a' + hi - 10 });
                w_u8(if lo < 10 { b'0' + lo } else { b'a' + lo - 10 });
            }
            _ => w_u8(b),
        }
    }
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

// Global binary reader R — zero &mut BinR arg!
static mut R_PTR: *const u8 = ptr::null();
static mut R_LEN: usize = 0;
static mut R_I: usize = 0;
static mut R_OK: bool = true;

#[inline(never)]
fn r_init(s: &[u8]) { unsafe { R_PTR = s.as_ptr(); R_LEN = s.len(); R_I = 0; R_OK = true; } }
#[inline(never)]
fn r_take(n: usize) -> Sl {
    unsafe {
        if !R_OK || R_I + n > R_LEN { R_OK = false; return 0; }
        let p = R_PTR.add(R_I); R_I += n;
        (p as usize as u64) | ((n as u64) << 32)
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
fn r_u16() -> u16 { let s = sl_as(r_take(2)); if s.len() < 2 { 0 } else { u16::from_le_bytes([s[0], s[1]]) } }
#[inline(never)]
fn r_u32() -> u32 { let s = sl_as(r_take(4)); if s.len() < 4 { 0 } else { u32::from_le_bytes([s[0], s[1], s[2], s[3]]) } }
fn r_i32() -> i32 { r_u32() as i32 }
#[inline(never)]
fn r_u64() -> u64 {
    let s = sl_as(r_take(8));
    if s.len() < 8 { return 0; }
    let mut a = [0u8; 8]; a.copy_from_slice(s); u64::from_le_bytes(a)
}
#[inline(never)]
fn r_bstr_sl() -> Sl { let n = r_u16() as usize; r_take(n) }
fn r_bstr() -> &'static [u8] { sl_as(r_bstr_sl()) }
fn r_ok() -> bool { unsafe { R_OK } }

// Global key buffer K — zero key slice passing!
static mut KBUF: [u8; 80] = [0; 80];
static mut KLEN: usize = 0;

#[inline(never)]
fn k_set(s: &[u8]) {
    let n = s.len().min(80);
    unsafe { ptr::copy_nonoverlapping(s.as_ptr(), ptr::addr_of_mut!(KBUF) as *mut u8, n); KLEN = n; }
}
#[inline(never)]
fn k_pref(p: u8, s: &[u8]) {
    let n = s.len().min(79);
    unsafe {
        let kp = ptr::addr_of_mut!(KBUF) as *mut u8;
        *kp = p;
        ptr::copy_nonoverlapping(s.as_ptr(), kp.add(1), n);
        KLEN = 1 + n;
    }
}
#[inline(never)]
fn k_ids(p: u8, a: u32, b: u32, c: u32, cnt: u8) {
    let vals = [a, b, c];
    unsafe {
        let kp = ptr::addr_of_mut!(KBUF) as *mut u8;
        *kp = p; let mut pos = 1usize;
        for i in 0..cnt as usize {
            if i > 0 { *kp.add(pos) = b':'; pos += 1; }
            let mut v = vals[i];
            if v == 0 { *kp.add(pos) = b'0'; pos += 1; } else {
                let mut t = [0u8; 10]; let mut j = 10;
                while v > 0 { j -= 1; t[j] = b'0' + (v % 10) as u8; v /= 10; }
                let n = 10 - j;
                ptr::copy_nonoverlapping(t.as_ptr().add(j), kp.add(pos), n);
                pos += n;
            }
        }
        KLEN = pos;
    }
}
fn k_num(p: u8, a: u32) { k_ids(p, a, 0, 0, 1); }
fn k_pair(p: u8, a: u32, b: u32) { k_ids(p, a, b, 0, 2); }
fn k_vote(tt: u8, tid: u32, seq: u32) { k_ids(b'v', tt as u32, tid, seq, 3); }

#[inline(never)]
fn k_get_raw() -> u64 {
    unsafe {
        let kp = ptr::addr_of!(KBUF) as *const u8 as i32;
        let kl = KLEN as i32;
        let len = host_kv_get_len(kp, kl);
        if len < 0 { return 0; }
        if len == 0 { return 1u64 << 32; }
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
        R_PTR = if len == 0 { ptr::null() } else { (v as u32) as usize as *const u8 };
        R_LEN = len; R_I = 0; R_OK = true;
    }
    true
}
fn k_get_opt() -> Option<&'static [u8]> {
    let v = k_get_raw();
    if v == 0 { None } else {
        let len = ((v >> 32) - 1) as usize;
        if len == 0 { Some(&[]) } else { Some(unsafe { slice::from_raw_parts((v as u32) as usize as *const u8, len) }) }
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
fn k_put_w() -> bool { k_put_bytes(w_sl(), true) }
fn k_del() { unsafe { host_kv_del(ptr::addr_of!(KBUF) as *const u8 as i32, KLEN as i32); } }

// Request & response helpers
static mut REQ_METH: Sl = 0;
static mut REQ_PTAG: [u8; 8] = [0; 8];
static mut REQ_PDAT: [Sl; 8] = [0; 8];
static mut REQ_PCNT: usize = 0;
static mut ERR: i32 = 0;

#[inline(never)]
fn parse_request(raw: &[u8]) -> bool {
    if raw.len() < 9 || &raw[..5] != REQ_MAGIC { return false; }
    let mlen = u16::from_be_bytes([raw[5], raw[6]]) as usize;
    let mut off = 7;
    if off + mlen + 2 > raw.len() { return false; }
    unsafe { REQ_METH = sl_pack(&raw[off..off + mlen]); }
    off += mlen;
    let pcnt = u16::from_be_bytes([raw[off], raw[off + 1]]) as usize;
    off += 2;
    if pcnt > 8 { return false; }
    unsafe { REQ_PCNT = pcnt; }
    for i in 0..pcnt {
        if off + 5 > raw.len() { return false; }
        let tag = raw[off];
        let plen = u32::from_be_bytes([raw[off + 1], raw[off + 2], raw[off + 3], raw[off + 4]]) as usize;
        off += 5;
        if off + plen > raw.len() { return false; }
        unsafe { REQ_PTAG[i] = tag; REQ_PDAT[i] = sl_pack(&raw[off..off + plen]); }
        off += plen;
    }
    off == raw.len()
}

#[inline(never)]
fn find_method(list: &[&[u8]], m: &[u8]) -> i32 {
    for (i, &name) in list.iter().enumerate() { if name == m { return i as i32; } }
    -1
}

#[inline(never)]
fn p_bytes_sl(idx: usize) -> Sl {
    unsafe {
        if idx >= REQ_PCNT { ERR = 10; return 0; }
        match REQ_PTAG[idx] { 4 => REQ_PDAT[idx], 0 => 0, _ => { ERR = 10; 0 } }
    }
}
fn p_bytes(idx: usize) -> &'static [u8] { sl_as(p_bytes_sl(idx)) }
#[inline(never)]
fn p_opt_sl(idx: usize) -> Sl { unsafe { if idx < REQ_PCNT && REQ_PTAG[idx] == 4 { REQ_PDAT[idx] } else { 0 } } }
fn p_opt(idx: usize) -> &'static [u8] { sl_as(p_opt_sl(idx)) }

#[inline(never)]
fn trim_sl(s: &[u8]) -> Sl {
    let mut a = 0; let mut b = s.len();
    while a < b && matches!(s[a], b' ' | b'\t' | b'\r' | b'\n') { a += 1; }
    while b > a && matches!(s[b - 1], b' ' | b'\t' | b'\r' | b'\n') { b -= 1; }
    sl_pack(&s[a..b])
}
fn trim_ws(s: &[u8]) -> &'static [u8] { sl_as(trim_sl(s)) }
fn p_trim(idx: usize) -> &'static [u8] { trim_ws(p_bytes(idx)) }
fn p_opt_trim(idx: usize) -> &'static [u8] { trim_ws(p_opt(idx)) }

#[inline(never)]
fn parse_i64_err(s: &[u8]) -> i64 {
    if s.is_empty() { err(11); return 0; }
    let (neg, st) = if s[0] == b'-' { (true, 1) } else { (false, 0) };
    if st >= s.len() { err(11); return 0; }
    let mut acc: i64 = 0;
    for &b in &s[st..] {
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
fn write_bool(v: bool) { write_framed(if v { 2 } else { 1 }, &[]); }
#[inline(never)]
fn write_i64(v: i64) { w_reset(24); w_idec(v); write_framed(3, w_sl()); }
#[inline(never)]
fn write_u64(v: u64) { w_reset(24); w_dec(v); write_framed(3, w_sl()); }
fn write_str(s: &[u8]) { write_framed(4, s); }
fn write_w() { write_framed(4, w_sl()); }

#[inline(never)]
fn caller_sl() -> Sl {
    let len = unsafe { host_caller_len() };
    if len <= 0 { return 0; }
    let ptr = bump_alloc(len as usize);
    let n = unsafe { host_caller_read(ptr as i32, len) };
    if n <= 0 { 0 } else { (ptr as usize as u64) | ((n as u64) << 32) }
}
fn current_epoch() -> u64 { let e = unsafe { host_epoch() }; if e < 0 { 0 } else { e as u64 } }
#[inline(never)]
fn emit_event(topic: &[u8], data: &[u8]) {
    unsafe { host_emit_event(topic.as_ptr() as i32, topic.len() as i32, data.as_ptr() as i32, data.len() as i32); }
}

#[inline(never)]
fn is_valid_addr(b: &[u8]) -> bool {
    if b.len() != 47 || &b[..3] != b"oct" { return false; }
    for &c in &b[3..] {
        let ok = (b'1'..=b'9').contains(&c) || (b'A'..=b'H').contains(&c)
            || (b'J'..=b'N').contains(&c) || (b'P'..=b'Z').contains(&c)
            || (b'a'..=b'k').contains(&c) || (b'm'..=b'z').contains(&c);
        if !ok { return false; }
    }
    true
}

#[inline(never)]
fn is_valid_media(s: &[u8]) -> bool {
    if s.is_empty() { return true; }
    if s.len() > 256 { return false; }
    for i in 0..s.len() {
        let b = s[i];
        if b < 0x20 || b == 0x7f || b == b'<' || b == b'>' || b == b'"' || b == b'\\' { return false; }
        if i + 1 < s.len() && b == b'.' && s[i + 1] == b'.' { return false; }
    }
    let rest = if s.len() > 57 && &s[..6] == b"oct://" && is_valid_addr(&s[6..53]) { &s[53..] } else { s };
    (rest.len() > 7 && &rest[..7] == b"/media/") || (rest.len() > 4 && &rest[..4] == b"/kv/")
}

#[inline(never)]
fn dup_sl(s: &[u8]) -> Sl {
    if s.is_empty() { return 0; }
    let p = bump_alloc(s.len());
    unsafe { ptr::copy_nonoverlapping(s.as_ptr(), p, s.len()); }
    (p as usize as u64) | ((s.len() as u64) << 32)
}
fn dup(s: &[u8]) -> &'static [u8] { sl_as(dup_sl(s)) }

#[inline(never)]
fn w_bucket_start(extra: usize) {
    if let Some(raw) = k_get_opt() {
        if raw.len() >= 2 {
            w_reset(raw.len() + extra);
            w_u16(u16::from_le_bytes([raw[0], raw[1]]).saturating_add(1));
            w_ext(&raw[2..]);
            return;
        }
    }
    w_reset(extra); w_u16(1);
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
    if n < 10 || &buf[..5] != RES_MAGIC { err(50); return 0; }
    let tag = buf[5];
    let plen = u32::from_be_bytes([buf[6], buf[7], buf[8], buf[9]]) as usize;
    if 10 + plen != n as usize || plen > 96 { err(51); return 0; }
    unsafe { REQ_PTAG[7] = tag; }
    sl_pack(&buf[10..10 + plen])
}

struct Meta {
    initialized: bool, archived: bool, shard_index: u32,
    thread_count: u32, post_count: u32, flag_count: u32, mod_count: u32,
    user_count: u32, kv_entries: u32, kv_bytes: u64,
    owner: &'static [u8], title: &'static [u8], desc: &'static [u8],
    cats: &'static [u8], prev: &'static [u8], next: &'static [u8],
    privacy_mode: u8, gated: bool, salt: &'static [u8], media_count: u32,
}
static mut META: Meta = Meta {
    initialized: false, archived: false, shard_index: 1,
    thread_count: 0, post_count: 0, flag_count: 0, mod_count: 0,
    user_count: 0, kv_entries: 0, kv_bytes: 0,
    owner: &[], title: &[], desc: &[], cats: b"General",
    prev: &[], next: &[], privacy_mode: 0, gated: false, salt: &[], media_count: 0,
};
#[inline(always)]
fn meta_mut() -> &'static mut Meta { unsafe { &mut *ptr::addr_of_mut!(META) } }

#[inline(never)]
fn load_meta() {
    let m = meta_mut();
    m.initialized = false; m.archived = false; m.shard_index = 1;
    m.thread_count = 0; m.post_count = 0; m.flag_count = 0; m.mod_count = 0;
    m.user_count = 0; m.kv_entries = 0; m.kv_bytes = 0;
    m.owner = &[]; m.title = &[]; m.desc = &[]; m.cats = b"General";
    m.prev = &[]; m.next = &[]; m.privacy_mode = 0; m.gated = false; m.salt = &[]; m.media_count = 0;
    k_set(b"m");
    if !r_kv() { return; }
    let (init, arch) = (r_u8(), r_u8());
    let (si, tc, pc, fc, mc, uc, ke, kb) = (r_u32(), r_u32(), r_u32(), r_u32(), r_u32(), r_u32(), r_u32(), r_u64());
    let (ow, ti, de, ca, pr, nx) = (r_bstr(), r_bstr(), r_bstr(), r_bstr(), r_bstr(), r_bstr());
    if !r_ok() { return; }
    m.initialized = init != 0; m.archived = arch != 0; m.shard_index = si;
    m.thread_count = tc; m.post_count = pc; m.flag_count = fc; m.mod_count = mc;
    m.user_count = uc; m.kv_entries = ke; m.kv_bytes = kb;
    m.owner = ow; m.title = ti; m.desc = de; m.cats = ca; m.prev = pr; m.next = nx;
    m.privacy_mode = r_u8(); m.gated = r_u8() != 0; m.salt = r_bstr(); m.media_count = r_u32();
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

fn finish_bool() { if save_meta() { write_bool(true); } }

fn cat_count() -> u32 {
    let mut cnt = 0u32;
    for part in meta_mut().cats.split(|&b| b == b'\n') { if !part.is_empty() { cnt += 1; } }
    cnt
}

struct Policy {
    reg_cd: u32, post_cd: u32, min_rep_topic: i32, min_rep_media: i32,
    min_rep_vote: i32, flags: u8, max_media_kb: u16,
}
static mut POL: Policy = Policy {
    reg_cd: 0, post_cd: 0, min_rep_topic: 0, min_rep_media: 0, min_rep_vote: 0, flags: 0, max_media_kb: 0,
};
#[inline(always)]
fn pol_mut() -> &'static mut Policy { unsafe { &mut *ptr::addr_of_mut!(POL) } }

#[inline(never)]
fn load_policy() {
    let p = pol_mut();
    p.reg_cd = 0; p.post_cd = 0; p.min_rep_topic = 0; p.min_rep_media = 0;
    p.min_rep_vote = 0; p.flags = 0; p.max_media_kb = 0;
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

struct User {
    exists: bool, role: u8, banned: bool, indexed: bool,
    joined: u64, last_post: u64, rep: i32, posts: u32,
    tips_in: u64, tips_out: u64, name: &'static [u8], bio: &'static [u8],
}
const EMPTY_USER: User = User {
    exists: false, role: 0, banned: false, indexed: false,
    joined: 0, last_post: 0, rep: 0, posts: 0, tips_in: 0, tips_out: 0, name: &[], bio: &[],
};
static mut USR: User = EMPTY_USER;
static mut USR2: User = EMPTY_USER;

fn user_index_count() -> u32 {
    k_set(b"uc");
    if let Some(raw) = k_get_opt() {
        if raw.len() >= 4 { return u32::from_le_bytes([raw[0], raw[1], raw[2], raw[3]]); }
    }
    0
}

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
    dst.exists = true; dst.role = role; dst.banned = (uf & 1) != 0; dst.indexed = (uf & 2) != 0;
    dst.joined = joined; dst.last_post = lp; dst.rep = rep; dst.posts = posts;
    dst.tips_in = ti; dst.tips_out = to; dst.name = name; dst.bio = bio;
}

#[inline(never)]
fn save_user(u: &mut User, addr: &[u8], ep: u64) -> bool {
    let m = meta_mut();
    if !u.exists { u.exists = true; u.joined = ep; m.user_count = m.user_count.saturating_add(1); }
    if !u.indexed && is_valid_addr(addr) { u.indexed = true; if !append_user_index(addr) { return false; } }
    w_reset(72 + u.name.len() + u.bio.len());
    w_u8(u.role); w_u8((u.banned as u8) | ((u.indexed as u8) << 1));
    w_u64(u.joined); w_i32(u.rep); w_u32(u.posts);
    w_u64(u.tips_in); w_u64(u.tips_out);
    w_bstr(u.name); w_bstr(u.bio); w_u64(u.last_post);
    k_pref(b'u', addr); k_put_w()
}

#[inline(never)]
fn enforce_policy(u: &User, ep: u64, kind: u8, has_media: bool) -> bool {
    load_policy();
    let p = pol_mut();
    if (p.flags & 4) != 0 && u.role < 2 { err(250); return false; }
    if kind == 4 { if (p.flags & 2) != 0 && u.role < 2 { err(251); return false; } return true; }
    if u.role >= 1 { return true; }
    if kind <= 3 && p.reg_cd > 0 && u.exists && ep < u.joined.saturating_add(p.reg_cd as u64) { err(252); return false; }
    if kind <= 1 && p.post_cd > 0 && u.last_post > 0 && ep < u.last_post.saturating_add(p.post_cd as u64) { err(253); return false; }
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
fn load_replies_bucket(tid: u32, bucket: u32) -> usize {
    k_pair(b'p', tid, bucket);
    if !r_kv() { return 0; }
    let n = (r_u16() as usize).min(16);
    if !r_ok() { return 0; }
    let out = replies_mut(16);
    let mut got = 0;
    for i in 0..n {
        let item = Reply {
            seq: r_u32(), parent: r_u32(), created: r_u64(), edited: r_u64(),
            hidden: r_u8() != 0, score: r_i32(), tips: r_u64(),
            author: r_bstr(), body: r_bstr(), media: r_bstr(),
        };
        if !r_ok() { break; }
        out[i] = item; got += 1;
    }
    got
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
        if !load_thread(tid) { err(161); return 0; }
        return sl_pack(thr_mut().author);
    }
    if tt == 1 && seq > 0 {
        let cnt = load_replies_bucket(tid, (seq - 1) / REPLY_BUCKET);
        for it in replies_slice(cnt) { if it.seq == seq { return sl_pack(it.author); } }
        err(163); return 0;
    }
    err(164); 0
}

fn is_member_allowed(actor: &[u8], role: u8) -> bool {
    let m = meta_mut();
    if !m.gated || role >= 1 || actor == m.owner { return true; }
    k_pref(b'a', actor);
    matches!(k_get_opt(), Some(v) if !v.is_empty() && v[0] != 0)
}

#[inline(never)]
fn require_open(actor: &[u8]) -> bool {
    let m = meta_mut();
    if !m.initialized { err(100); return false; }
    if m.archived { err(101); return false; }
    if !is_valid_addr(actor) { err(102); return false; }
    let u = unsafe { &mut *ptr::addr_of_mut!(USR) };
    load_user_into(actor, u);
    if u.banned { err(103); return false; }
    if !is_member_allowed(actor, u.role) { err(104); return false; }
    true
}

#[inline(never)]
fn require_role(caller: &[u8], min_role: u8) -> bool {
    if !require_open(caller) { return false; }
    if unsafe { USR.role } < min_role { err(190); return false; }
    true
}

#[inline(never)]
fn load_pins(out: &mut [u32; 16]) -> usize {
    k_set(b"pins");
    if !r_kv() { return 0; }
    let n = (r_u16() as usize).min(16);
    if !r_ok() { return 0; }
    let mut got = 0;
    for i in 0..n { let tid = r_u32(); if !r_ok() { break; } out[i] = tid; got += 1; }
    got
}

#[inline(never)]
fn clean_cats_sl(raw: &[u8]) -> Sl {
    if raw.len() > 512 { err(21); return 0; }
    w_reset(raw.len() + 1);
    let mut cnt = 0usize;
    for part in raw.split(|&b| b == b'\n' || b == b',') {
        let t = trim_ws(part);
        if t.is_empty() { continue; }
        if t.len() > 32 || cnt >= 16 { err(22); return 0; }
        if unsafe { W_LEN } > 0 { w_u8(b'\n'); }
        w_ext(t); cnt += 1;
    }
    if cnt == 0 { err(23); return 0; }
    sl_pack(w_sl())
}

#[inline(never)]
fn is_reserved_name(s: &[u8]) -> bool {
    let mut buf = [0u8; 16];
    let mut n = 0usize;
    for &c in s {
        if matches!(c, b' ' | b'_' | b'-' | b'.') { continue; }
        if n >= 16 { return false; }
        buf[n] = if (b'A'..=b'Z').contains(&c) { c + 32 } else { c };
        n += 1;
    }
    matches!(&buf[..n], b"octra" | b"octralabs" | b"octralex" | b"lambda0xe")
}

#[inline(never)]
fn norm_handle_sl(s: &[u8]) -> Sl {
    if s.len() < 3 || s.len() > 32 { return 0; }
    let p = bump_alloc(s.len());
    for i in 0..s.len() {
        let c = s[i];
        let lo = if (b'A'..=b'Z').contains(&c) { c + 32 } else { c };
        if !(lo.is_ascii_lowercase() || lo.is_ascii_digit() || lo == b'_' || lo == b'-') { return 0; }
        unsafe { *p.add(i) = lo; }
    }
    (p as usize as u64) | ((s.len() as u64) << 32)
}

#[inline(never)]
fn append_mod_log(ep: u64, action: &[u8], target: &[u8], actor: &[u8], note: &[u8]) -> bool {
    let m = meta_mut();
    m.mod_count = m.mod_count.saturating_add(1);
    let mid = m.mod_count;
    k_num(b'l', (mid - 1) / MOD_BUCKET);
    w_bucket_start(256);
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
fn w_thread_json() {
    let t = thr_mut();
    let au = unsafe { &mut *ptr::addr_of_mut!(USR2) };
    load_user_into(t.author, au);
    w_u8(b'{');
    w_ju(b"tid", t.tid as u64); w_ju(b"cat", t.cat as u64);
    w_js(b"author", t.author); w_js(b"author_name", au.name); w_ju(b"author_role", au.role as u64);
    w_ju(b"created", t.created); w_ju(b"edited", t.edited);
    w_jb(b"locked", (t.flags & 1) != 0); w_jb(b"pinned", (t.flags & 2) != 0); w_jb(b"hidden", (t.flags & 4) != 0);
    w_ji(b"score", t.score as i64); w_ju(b"tips", t.tips); w_ju(b"replies", t.replies as u64);
    w_js(b"title", t.title); w_js(b"body", t.body); w_js(b"media", t.media);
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

const U_METHODS: &[&[u8]] = &[
    b"init", b"register_account", b"set_profile", b"create_thread", b"create_reply",
    b"edit_post", b"vote", b"tip", b"flag", b"mod_action", b"set_role", b"set_ban",
    b"set_config", b"set_member", b"set_gate", b"seal_next", b"spawn_next",
    b"put_media", b"set_policy", b"index_users",
];
const Q_METHODS: &[&[u8]] = &[
    b"get_meta", b"get_member", b"get_account", b"get_thread", b"get_threads",
    b"get_replies", b"get_user", b"get_vote", b"get_flags", b"get_mod_log",
    b"get_media", b"get_users",
];

fn ok() -> bool { unsafe { ERR == 0 } }
fn err(c: i32) { unsafe { ERR = c; } }

fn run_entry(ptr: i32, len: i32, is_view: bool) -> i32 {
    if ptr < 0 || len < 0 { return 1; }
    unsafe { ERR = 0; }
    let raw = unsafe { slice::from_raw_parts(ptr as usize as *const u8, len as usize) };
    if !parse_request(raw) { return 2; }
    load_meta();
    if is_view { handle_query(); } else { handle_update(); }
    unsafe { ERR }
}

#[inline(never)]
fn handle_update() {
    let ep = current_epoch();
    let caller = sl_as(caller_sl());
    let m = meta_mut();
    let u = unsafe { &mut *ptr::addr_of_mut!(USR) };

    match find_method(U_METHODS, sl_as(unsafe { REQ_METH })) {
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
            let lh_sl = norm_handle_sl(handle);
            if lh_sl == 0 || vault.len() < 16 || vault.len() > 320 || proof_tx.len() > 96 { return err(118); }
            if is_reserved_name(handle) { return err(121); }
            if !main_addr.is_empty() && !is_valid_addr(main_addr) { return err(118); }
            let lh = sl_as(lh_sl);
            k_pref(b'k', caller);
            let existing_k = k_get_opt();
            if !enforce_policy(u, ep, if existing_k.is_some() { 5 } else { 4 }, false) { return; }
            k_pref(b'h', lh);
            if let Some(ow) = k_get_opt() { if ow != caller { return err(119); } }
            if let Some(old_raw) = existing_k {
                r_init(old_raw); let old_h = r_bstr();
                if r_ok() {
                    let old_lh = norm_handle_sl(old_h);
                    if old_lh != 0 && sl_as(old_lh) != lh { k_pref(b'h', sl_as(old_lh)); k_del(); }
                }
            }
            w_reset(64 + vault.len()); w_bstr(handle); w_bstr(main_addr); w_bstr(proof_tx); w_bstr(vault);
            k_pref(b'k', caller); if !k_put_w() { return; }
            k_pref(b'h', lh); if !k_put_bytes(caller, true) { return; }
            if u.name.is_empty() { u.name = dup(handle); }
            if save_user(u, caller, ep) { emit_event(b"AccountRegistered", handle); finish_bool(); }
        }

        2 => {
            if !require_open(caller) || !enforce_policy(u, ep, 5, false) { return; }
            let (name, bio) = (p_trim(0), p_opt_trim(1));
            if !ok() { return; }
            if name.len() > 48 || bio.len() > 200 { return err(120); }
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
            if !is_valid_media(media) { return err(132); }
            m.thread_count = m.thread_count.saturating_add(1);
            let tid = m.thread_count;
            *thr_mut() = Thread { tid, cat: cat as u16, created: ep, edited: 0, flags: 0, score: 0, tips: 0, replies: 0, author: caller, title: dup(title), body: dup(body), media: dup(media) };
            u.posts = u.posts.saturating_add(1); u.last_post = ep;
            if save_thread() && save_user(u, caller, ep) && save_meta() {
                w_reset(16); w_dec(tid as u64); emit_event(b"ThreadCreated", w_sl()); write_u64(tid as u64);
            }
        }

        4 => {
            if !require_open(caller) { return; }
            let (tid, parent, body, media) = (p_u32(0), p_u32(1), p_trim(2), p_opt_trim(3));
            if !ok() || !enforce_policy(u, ep, 1, !media.is_empty()) { return; }
            let mb = if m.privacy_mode == 1 { 3200 } else { 2048 };
            if body.is_empty() || body.len() > mb || !is_valid_media(media) { return err(140); }
            if !load_thread(tid) { return err(141); }
            let t = thr_mut();
            if (t.flags & 5) != 0 { return err(142); }
            if parent > t.replies { return err(143); }
            t.replies = t.replies.saturating_add(1);
            let seq = t.replies;
            m.post_count = m.post_count.saturating_add(1);
            k_pair(b'p', tid, (seq - 1) / REPLY_BUCKET);
            w_bucket_start(128 + body.len());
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
            if tt == 0 {
                if !load_thread(tid) { return err(151); }
                let t = thr_mut();
                if t.author != caller && !is_mod { return err(152); }
                if (t.flags & 5) != 0 && !is_mod { return err(153); }
                let (mt, mb) = if m.privacy_mode == 1 { (512, 6144) } else { (140, 4096) };
                if body.is_empty() || body.len() > mb || (!title.is_empty() && title.len() > mt) { return err(154); }
                if !title.is_empty() { t.title = dup(title); }
                t.body = dup(body); t.media = dup(media); t.edited = ep;
                if !save_thread() { return; }
            } else if tt == 1 && seq > 0 {
                let mb = if m.privacy_mode == 1 { 3200 } else { 2048 };
                if body.is_empty() || body.len() > mb { return err(155); }
                if !load_thread(tid) { return err(151); }
                if (thr_mut().flags & 5) != 0 && !is_mod { return err(153); }
                let bucket = (seq - 1) / REPLY_BUCKET;
                let cnt = load_replies_bucket(tid, bucket);
                let mut found = false;
                for it in replies_mut(cnt).iter_mut() {
                    if it.seq == seq {
                        if it.author != caller && !is_mod { return err(152); }
                        if it.hidden && !is_mod { return err(153); }
                        it.body = dup(body); it.media = dup(media); it.edited = ep; found = true; break;
                    }
                }
                if !found { return err(156); }
                if !save_replies_bucket(tid, bucket, cnt) { return; }
            } else { return err(157); }
            emit_event(b"PostEdited", caller); finish_bool();
        }

        6 => do_vote(caller, ep),
        7 => do_tip(caller, ep),

        8 => {
            if !require_open(caller) || !enforce_policy(u, ep, 5, false) { return; }
            let (tt, tid, seq, reason) = (p_u32(0), p_u32(1), p_u32(2), p_trim(3));
            if !ok() { return; }
            if reason.is_empty() || reason.len() > 200 { return err(180); }
            if target_author_sl(tt, tid, seq) == 0 { return; }
            m.flag_count = m.flag_count.saturating_add(1);
            let fid = m.flag_count;
            k_num(b'f', (fid - 1) / FLAG_BUCKET);
            w_bucket_start(160 + reason.len());
            w_u32(fid); w_u8(0); w_u8(tt as u8); w_u32(tid);
            w_u32(if tt == 0 { 0 } else { seq }); w_u64(ep);
            w_bstr(caller); w_bstr(reason); w_bstr(&[]);
            if k_put_w() && save_meta() {
                w_reset(16); w_dec(fid as u64); emit_event(b"Flagged", w_sl()); write_u64(fid as u64);
            }
        }

        9 => do_mod_action(caller, ep),

        10 => {
            if !require_role(caller, 2) { return; }
            let (target, role) = (p_bytes(0), p_u32(1));
            if !ok() { return; }
            if !is_valid_addr(target) || role > 2 || target == m.owner { return err(201); }
            let tu = unsafe { &mut *ptr::addr_of_mut!(USR2) };
            load_user_into(target, tu); tu.role = role as u8;
            let rb = [b'0' + role as u8];
            if save_user(tu, target, ep) && append_mod_log(ep, b"set_role", target, caller, &rb) { finish_bool(); }
        }

        11 => {
            if !require_role(caller, 1) { return; }
            let (target, ban, note) = (p_bytes(0), p_u32(1) != 0, p_opt_trim(2));
            if !ok() { return; }
            if !is_valid_addr(target) || target == m.owner || note.len() > 200 { return err(211); }
            let tu = unsafe { &mut *ptr::addr_of_mut!(USR2) };
            load_user_into(target, tu);
            if tu.role >= 2 && caller != m.owner { return err(212); }
            tu.banned = ban;
            if save_user(tu, target, ep) && append_mod_log(ep, if ban { b"ban" } else { b"unban" }, target, caller, note) { finish_bool(); }
        }

        12 => {
            if !require_role(caller, 2) { return; }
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
            if !require_role(caller, 2) { return; }
            let (target, allow) = (p_bytes(0), p_u32(1) != 0);
            if !ok() { return; }
            if !is_valid_addr(target) { return err(226); }
            k_pref(b'a', target);
            if allow { if !k_put_bytes(&[1u8], true) { return; } } else { k_del(); }
            if append_mod_log(ep, if allow { b"member_add" } else { b"member_del" }, target, caller, &[]) { finish_bool(); }
        }

        14 => {
            if !require_role(caller, 2) { return; }
            let (gated, pmode, salt) = (p_u32(0) != 0, p_opt_u32(1, m.privacy_mode as u32), p_opt_trim(2));
            if !ok() { return; }
            if pmode > 2 || salt.len() > 64 { return err(228); }
            m.gated = gated; m.privacy_mode = pmode as u8;
            if !salt.is_empty() { m.salt = dup(salt); }
            emit_event(b"GateUpdated", caller); finish_bool();
        }

        15 => {
            if !require_role(caller, 2) { return; }
            let next = p_trim(0);
            if !ok() { return; }
            if !is_valid_addr(next) { return err(231); }
            m.next = dup(next); m.archived = true;
            if save_meta() { emit_event(b"ShardSealed", next); write_str(next); }
        }

        16 => {
            if !require_role(caller, 2) { return; }
            let code_b64 = p_trim(0);
            if !ok() { return; }
            if code_b64.len() < 16 { return err(241); }
            let p = bump_alloc(code_b64.len() + 360);
            let mut n = 0usize;
            let mut app = |s: &[u8]| unsafe { ptr::copy_nonoverlapping(s.as_ptr(), p.add(n), s.len()); n += s.len(); };
            app(br#"{"runtime":"wasm_v1","privacy_class":""#);
            app(if m.privacy_mode == 2 {
                br#"sealed","browser_mode":"native_sealed","resource_mode":"sealed_read"#
            } else {
                br#"public","browser_mode":"gateway_allowed","resource_mode":"public_resources"#
            });
            app(br#"","code_b64":""#); app(code_b64);
            app(br#"","policy_hash":null,"members_root":null,"export_policy":null,"limits":{"max_stable_bytes":"33554432","max_assets_bytes":"33554432","max_inline_value":"65536","max_wasm_bytes":"33554432"}}"#);
            let s = circle_invoke_sl(b"circle_spawn", 4, unsafe { slice::from_raw_parts(p, n) }, 4, b"caller", 2);
            if !ok() { return; }
            let next_id = sl_as(s);
            if unsafe { REQ_PTAG[7] } != 4 || !is_valid_addr(next_id) { return err(242); }
            m.next = dup(next_id); m.archived = true;
            if save_meta() { emit_event(b"ShardSpawned", next_id); write_str(next_id); }
        }

        17 => {
            if !require_open(caller) || !enforce_policy(u, ep, 2, true) { return; }
            let (ct, data) = (p_trim(0), p_bytes(1));
            if !ok() { return; }
            let ok_ct = matches!(ct, b"image/webp" | b"image/jpeg" | b"image/png" | b"image/gif")
                || (m.privacy_mode == 1 && ct == b"application/octet-stream");
            if !ok_ct || data.is_empty() { return err(245); }
            if data.len() > (eff_media_kb() as usize) * 1000 { return err(258); }
            m.media_count = m.media_count.saturating_add(1);
            let mid = m.media_count;
            w_reset(ct.len() + data.len() + 8); w_bstr(ct); w_bstr(data);
            k_num(b'x', mid);
            if k_put_w() && save_meta() {
                w_reset(20); w_ext(b"/kv/"); w_dec(mid as u64);
                emit_event(b"MediaAdded", w_sl()); write_w();
            }
        }

        18 => {
            if !require_role(caller, 2) { return; }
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
            if !require_role(caller, 2) { return; }
            let list = p_bytes(0);
            if !ok() { return; }
            let tu = unsafe { &mut *ptr::addr_of_mut!(USR2) };
            let mut added = 0u64;
            for part in list.split(|&b| b == b',' || b == b'\n') {
                let a = trim_ws(part);
                if !is_valid_addr(a) { continue; }
                load_user_into(a, tu);
                if tu.exists && !tu.indexed { if !save_user(tu, a, ep) { return; } added += 1; }
            }
            if save_meta() { write_u64(added); }
        }

        _ => err(99),
    }
}

#[inline(never)]
fn do_vote(actor: &'static [u8], ep: u64) {
    let u = unsafe { &mut *ptr::addr_of_mut!(USR) };
    if !require_open(actor) || !enforce_policy(u, ep, 3, false) { return; }
    let (tt, tid, seq, delta) = (p_u32(0), p_u32(1), p_u32(2), p_i64(3));
    if !ok() { return; }
    if delta < -1 || delta > 1 { return err(160); }
    let author_sl = target_author_sl(tt, tid, seq);
    if author_sl == 0 { return; }
    let author = sl_as(author_sl);
    if author == actor { return err(165); }

    let new_val = delta as i8;
    let ttype = tt as u8;
    k_vote(ttype, tid, if ttype == 0 { 0 } else { seq });
    let mut prev: i8 = 0;
    let mut new_cnt: u16 = 0;
    let mut updated = false;
    w_reset(128); w_u16(0);
    if r_kv() {
        let cnt = r_u16() as usize;
        if r_ok() {
            for _ in 0..cnt {
                let (a, v) = (r_bstr(), r_u8());
                if !r_ok() { break; }
                if a == actor {
                    prev = v as i8; updated = true;
                    if new_val != 0 { w_bstr(a); w_u8(new_val as u8); new_cnt += 1; }
                } else { w_bstr(a); w_u8(v); new_cnt += 1; }
            }
        }
    }
    if !updated && new_val != 0 {
        if (new_cnt as usize) >= MAX_VOTERS { return err(166); }
        w_bstr(actor); w_u8(new_val as u8); new_cnt += 1;
    }
    let diff = (new_val as i32) - (prev as i32);
    if diff != 0 {
        let cb = new_cnt.to_le_bytes();
        unsafe { *W_PTR = cb[0]; *W_PTR.add(1) = cb[1]; }
        if !k_put_w() { return; }
        if ttype == 0 {
            if !load_thread(tid) { return err(161); }
            let t = thr_mut(); t.score = t.score.saturating_add(diff);
            if !save_thread() { return; }
        } else {
            let bucket = (seq - 1) / REPLY_BUCKET;
            let cnt = load_replies_bucket(tid, bucket);
            for it in replies_mut(cnt).iter_mut() { if it.seq == seq { it.score = it.score.saturating_add(diff); break; } }
            if !save_replies_bucket(tid, bucket, cnt) { return; }
        }
        let au = unsafe { &mut *ptr::addr_of_mut!(USR2) };
        load_user_into(author, au); au.rep = au.rep.saturating_add(diff);
        if !save_user(au, author, ep) || !save_meta() { return; }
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
    let recipient: &'static [u8] = if tt == 0 {
        if !load_thread(tid) { return err(172); }
        let t = thr_mut();
        if t.author == actor { return err(173); }
        t.tips = t.tips.saturating_add(amount);
        if !save_thread() { return; }
        t.author
    } else if tt == 1 && seq > 0 {
        let bucket = (seq - 1) / REPLY_BUCKET;
        let cnt = load_replies_bucket(tid, bucket);
        let mut rec: &'static [u8] = &[];
        for it in replies_mut(cnt).iter_mut() {
            if it.seq == seq {
                if it.author == actor { return err(173); }
                it.tips = it.tips.saturating_add(amount); rec = it.author; break;
            }
        }
        if rec.is_empty() { return err(175); }
        if !save_replies_bucket(tid, bucket, cnt) { return; }
        rec
    } else { return err(176); };

    w_reset(24); w_dec(amount);
    let amt_s = dup(w_sl());
    let _ = circle_invoke_sl(b"oct_transfer", 4, recipient, 3, amt_s, 2);
    if !ok() { return; }
    if unsafe { REQ_PTAG[7] } != 2 { return err(177); }
    let ru = unsafe { &mut *ptr::addr_of_mut!(USR2) };
    load_user_into(recipient, ru); ru.tips_in = ru.tips_in.saturating_add(amount);
    sender.tips_out = sender.tips_out.saturating_add(amount);
    if save_user(ru, recipient, ep) && save_user(sender, actor, ep) && save_meta() {
        w_reset(72); w_ext(recipient); w_u8(b':'); w_ext(amt_s);
        emit_event(b"Tipped", w_sl()); write_u64(amount);
    }
}

#[inline(never)]
fn do_mod_action(caller: &'static [u8], ep: u64) {
    if !require_role(caller, 1) { return; }
    let (action, a1, a2, note) = (p_bytes(0), p_u32(1), p_opt_u32(2, 0), p_opt_trim(3));
    if !ok() { return; }
    if note.len() > 200 { return err(191); }
    w_reset(24); w_dec(a1 as u64);
    if a2 > 0 { w_u8(b':'); w_dec(a2 as u64); }
    let target = dup(w_sl());

    match action {
        b"lock" | b"unlock" => {
            if !load_thread(a1) { return err(192); }
            let t = thr_mut();
            if action == b"lock" { t.flags |= 1; } else { t.flags &= !1; }
            if !save_thread() { return; }
        }
        b"pin" | b"unpin" => {
            if !load_thread(a1) { return err(192); }
            let mut pins = [0u32; 16];
            let mut cnt = load_pins(&mut pins);
            let t = thr_mut();
            if action == b"pin" {
                t.flags |= 2;
                let mut has = false;
                for i in 0..cnt { if pins[i] == a1 { has = true; break; } }
                if !has { if cnt >= 16 { return err(193); } pins[cnt] = a1; cnt += 1; }
            } else {
                t.flags &= !2;
                let mut w = 0;
                for i in 0..cnt { if pins[i] != a1 { pins[w] = pins[i]; w += 1; } }
                cnt = w;
            }
            w_reset(2 + cnt * 4); w_u16(cnt as u16);
            for i in 0..cnt { w_u32(pins[i]); }
            k_set(b"pins");
            if !k_put_w() || !save_thread() { return; }
        }
        b"hide" | b"unhide" => {
            let hide = action == b"hide";
            if a2 == 0 {
                if !load_thread(a1) { return err(192); }
                let t = thr_mut();
                if hide { t.flags |= 4; } else { t.flags &= !4; }
                if !save_thread() { return; }
            } else {
                let bucket = (a2 - 1) / REPLY_BUCKET;
                let cnt = load_replies_bucket(a1, bucket);
                let mut found = false;
                for it in replies_mut(cnt).iter_mut() { if it.seq == a2 { it.hidden = hide; found = true; break; } }
                if !found { return err(194); }
                if !save_replies_bucket(a1, bucket, cnt) { return; }
            }
        }
        b"resolve" | b"dismiss" => {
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
                if fid == a1 { st = if action == b"resolve" { 1 } else { 2 }; resv = caller; found = true; }
                w_u32(fid); w_u8(st); w_u8(tt); w_u32(tid); w_u32(seq);
                w_u64(fep); w_bstr(rep); w_bstr(reas); w_bstr(resv);
            }
            if !found { return err(195); }
            if !k_put_w() { return; }
        }
        _ => return err(196),
    }
    if append_mod_log(ep, action, target, caller, note) { finish_bool(); }
}

#[inline(never)]
fn handle_query() {
    let m = meta_mut();
    match find_method(Q_METHODS, sl_as(unsafe { REQ_METH })) {
        0 => {
            load_policy();
            let p = pol_mut();
            w_reset(640); w_u8(b'{');
            w_js(b"version", b"forum-wasm/2");
            w_jb(b"initialized", m.initialized); w_jb(b"archived", m.archived);
            w_ju(b"shard_index", m.shard_index as u64);
            w_js(b"owner", m.owner); w_js(b"title", m.title); w_js(b"description", m.desc);
            w_jkey(b"categories"); w_u8(b'[');
            let mut first = true;
            for c in m.cats.split(|&b| b == b'\n') {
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
                if lh != 0 { k_pref(b'h', sl_as(lh)); k_get_opt() } else { None }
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
            w_reset(512); w_thread_json(); write_w();
        }

        4 => {
            let (cat, page, limit) = (p_opt_i64(0, -1), p_opt_u32(1, 1).max(1), p_opt_u32(2, 20).clamp(1, 25) as usize);
            let start = ((page - 1) as usize) * limit;
            let mut pins = [0u32; 16];
            let pcnt = load_pins(&mut pins);
            let mut ids = [0u32; 25];
            let mut id_cnt = 0usize;
            let mut total = 0usize;

            let mut consider = |tid: u32| -> bool {
                if cat >= 0 { if !load_thread(tid) || thr_mut().cat != cat as u16 { return false; } }
                if total >= start && id_cnt < limit { ids[id_cnt] = tid; id_cnt += 1; }
                total += 1; id_cnt >= limit
            };
            for i in (0..pcnt).rev() { let pid = pins[i]; if pid >= 1 && pid <= m.thread_count { let _ = consider(pid); } }
            let mut tid = m.thread_count; let mut scanned = 0u32;
            while tid >= 1 {
                let mut is_pin = false;
                for i in 0..pcnt { if pins[i] == tid { is_pin = true; break; } }
                if !is_pin {
                    let full = consider(tid); scanned += 1;
                    if (cat < 0 && full) || (cat >= 0 && scanned >= 400) { break; }
                }
                tid -= 1;
            }
            if cat < 0 { total = m.thread_count as usize; }
            w_reset(2048); w_u8(b'{');
            w_ju(b"shard_index", m.shard_index as u64); w_ju(b"total", total as u64);
            w_ju(b"page", page as u64); w_ju(b"limit", limit as u64);
            w_jkey(b"threads"); w_u8(b'[');
            let mut first = true;
            for i in 0..id_cnt {
                if load_thread(ids[i]) {
                    if !first { w_u8(b','); } first = false; w_thread_json();
                }
            }
            w_ext(b"]}"); write_w();
        }

        5 => {
            let tid = p_u32(0); if !ok() { return; }
            let (offset, limit) = (p_opt_u32(1, 0), p_opt_u32(2, 50).clamp(1, 50));
            let total = if load_thread(tid) { thr_mut().replies } else { 0 };
            w_reset(2048); w_u8(b'{');
            w_ju(b"tid", tid as u64); w_ju(b"total", total as u64);
            w_ju(b"offset", offset as u64); w_ju(b"limit", limit as u64);
            w_jkey(b"replies"); w_u8(b'[');
            if total > 0 && offset < total {
                let first_seq = offset + 1;
                let last_seq = offset.saturating_add(limit).min(total);
                let mut first = true;
                for b in (first_seq - 1) / REPLY_BUCKET..=(last_seq - 1) / REPLY_BUCKET {
                    let cnt = load_replies_bucket(tid, b);
                    for it in replies_slice(cnt) {
                        if it.seq >= first_seq && it.seq <= last_seq {
                            if !first { w_u8(b','); } first = false; w_reply_json(it);
                        }
                    }
                }
            }
            w_ext(b"]}"); write_w();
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
            let mut val: i64 = 0;
            k_vote(if tt == 0 { 0 } else { 1 }, tid, if tt == 0 { 0 } else { seq });
            if r_kv() {
                let cnt = r_u16();
                if r_ok() {
                    for _ in 0..cnt {
                        let (a, v) = (r_bstr(), r_u8());
                        if !r_ok() { break; }
                        if a == addr { val = (v as i8) as i64; break; }
                    }
                }
            }
            write_i64(val);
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
            let offset = (page - 1).saturating_mul(limit);
            w_reset(2048); w_u8(b'{');
            w_ju(b"total", total as u64); w_ju(b"page", page as u64); w_ju(b"limit", limit as u64);
            w_jkey(b"users"); w_u8(b'[');
            if total > 0 && offset < total {
                let high = total - 1 - offset;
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
                        let addr = &cur_raw[slot..slot + 47];
                        load_user_into(addr, u);
                        if !first { w_u8(b','); } first = false; w_user_json(addr, u);
                    }
                    if idx == low { break; }
                    idx -= 1;
                }
            }
            w_ext(b"]}"); write_w();
        }

        _ => err(98),
    }
}

#[inline(never)]
fn query_bucket_log(total: u32, bsz: u32, pref: u8, field: &[u8], is_flag: bool) {
    let (offset, limit) = (p_opt_u32(0, 0), p_opt_u32(1, 30).clamp(1, 50));
    w_reset(1024); w_u8(b'{'); w_ju(b"total", total as u64); w_jkey(field); w_u8(b'[');
    if total > 0 && offset < total {
        let high = total - offset;
        let low = high.saturating_sub(limit - 1).max(1);
        let mut first = true;
        for b in ((low - 1) / bsz..=(high - 1) / bsz).rev() {
            k_num(pref, b);
            if !r_kv() { continue; }
            let cnt = (r_u16() as usize).min(32);
            if !r_ok() { continue; }
            let mut offs = [0usize; 32];
            let mut got = 0;
            for _ in 0..cnt {
                let start_i = unsafe { R_I };
                let id = r_u32();
                if is_flag {
                    let _ = (r_u8(), r_u8(), r_u32(), r_u32(), r_u64(), r_bstr_sl(), r_bstr_sl(), r_bstr_sl());
                } else {
                    let _ = (r_u64(), r_bstr_sl(), r_bstr_sl(), r_bstr_sl(), r_bstr_sl());
                }
                if !r_ok() { break; }
                if id >= low && id <= high { offs[got] = start_i; got += 1; }
            }
            for i in (0..got).rev() {
                unsafe { R_I = offs[i]; R_OK = true; }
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
    w_ext(b"]}"); write_w();
}
