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

type Sl = u64;
const EMPTY: Sl = 1;

#[inline(always)]
fn sl_raw(p: *const u8, len: usize) -> Sl {
    let a = if len == 0 { 1 } else { p as usize };
    (a as u64) | ((len as u64) << 32)
}
#[inline(always)]
fn sl_of(s: &[u8]) -> Sl { sl_raw(s.as_ptr(), s.len()) }
#[inline(always)]
fn sl_ptr(v: Sl) -> *const u8 { (v as u32) as usize as *const u8 }
#[inline(never)]
fn sl_len(v: Sl) -> usize { (v >> 32) as usize }
#[inline(never)]
fn sl_empty(v: Sl) -> bool { (v >> 32) == 0 }

#[inline(never)]
fn sl_sub(v: Sl, a: usize, b: usize) -> Sl {
    let len = sl_len(v);
    let e = b.min(len);
    let st = a.min(e);
    unsafe { sl_raw(sl_ptr(v).add(st), e - st) }
}

#[inline(never)]
fn sl_eq(a: Sl, b: Sl) -> bool {
    let n = sl_len(a);
    if n != sl_len(b) { return false; }
    let (pa, pb) = (sl_ptr(a), sl_ptr(b));
    let mut i = 0;
    while i < n {
        if unsafe { *pa.add(i) != *pb.add(i) } { return false; }
        i += 1;
    }
    true
}

#[inline(never)]
fn c_sl(p: *const i8) -> Sl { sl_raw(p as *const u8, c_len(p)) }

#[inline(never)]
fn c_len(p: *const i8) -> usize {
    let bp = p as *const u8;
    let mut n = 0;
    while unsafe { *bp.add(n) } != 0 { n += 1; }
    n
}

static mut W_PTR: *mut u8 = ptr::null_mut();
static mut W_LEN: usize = 0;
static mut W_CAP: usize = 0;

#[inline(never)]
fn w_reset(cap: usize) { unsafe { W_PTR = bump_alloc(cap); W_LEN = 0; W_CAP = cap; } }
#[inline(never)]
fn w_new() { w_reset(256); }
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
fn w_u8(v: u8) { w_reserve(1); unsafe { *W_PTR.add(W_LEN) = v; W_LEN += 1; } }
#[inline(never)]
fn w_ptr_len(p: *const u8, len: usize) {
    if len == 0 { return; }
    w_reserve(len);
    unsafe { ptr::copy_nonoverlapping(p, W_PTR.add(W_LEN), len); W_LEN += len; }
}
#[inline(never)]
fn w_s(s: Sl) { w_ptr_len(sl_ptr(s), sl_len(s)); }
#[inline(never)]
fn w_c(c: *const i8) { w_ptr_len(c as *const u8, c_len(c)); }
#[inline(always)]
fn w_cur() -> Sl { unsafe { sl_raw(W_PTR, W_LEN) } }

#[inline(never)]
fn w_le(v: u64, n: usize) {
    w_reserve(8);
    unsafe { ptr::write_unaligned(W_PTR.add(W_LEN) as *mut u64, v); W_LEN += n; }
}
#[inline(never)]
fn w_u16(v: u16) { w_le(v as u64, 2); }
#[inline(never)]
fn w_u32(v: u32) { w_le(v as u64, 4); }
#[inline(always)]
fn w_i32(v: i32) { w_u32(v as u32); }
#[inline(never)]
fn w_u64(v: u64) { w_le(v, 8); }
#[inline(never)]
fn w_be(v: u32, n: usize) {
    let b = v.to_be_bytes();
    unsafe { w_ptr_len(b.as_ptr().add(4 - n), n); }
}
#[inline(never)]
fn w_bs(s: Sl) { let n = sl_len(s).min(65535); w_u16(n as u16); w_ptr_len(sl_ptr(s), n); }

#[inline(never)]
fn w_dec(mut v: u64) {
    if v == 0 { w_u8(b'0'); return; }
    let mut t = [0u8; 20]; let mut i = 20;
    while v > 0 { i -= 1; unsafe { *t.as_mut_ptr().add(i) = b'0' + (v % 10) as u8; } v /= 10; }
    unsafe { w_ptr_len(t.as_ptr().add(i), 20 - i); }
}
#[inline(never)]
fn w_idec(v: i64) { if v < 0 { w_u8(b'-'); w_dec(v.unsigned_abs()); } else { w_dec(v as u64); } }

#[inline(never)]
fn w_jstr(s: Sl) {
    w_u8(b'"');
    let (p, len) = (sl_ptr(s), sl_len(s));
    let mut start = 0;
    let mut i = 0;
    while i < len {
        let b = unsafe { *p.add(i) };
        if b < 0x20 || b == b'"' || b == b'\\' {
            if i > start { unsafe { w_ptr_len(p.add(start), i - start); } }
            match b {
                b'"' => w_c(c"\\\"".as_ptr()),
                b'\\' => w_c(c"\\\\".as_ptr()),
                b'\n' => w_c(c"\\n".as_ptr()),
                b'\r' => w_c(c"\\r".as_ptr()),
                b'\t' => w_c(c"\\t".as_ptr()),
                _ => {
                    w_c(c"\\u00".as_ptr());
                    let hi = b >> 4; let lo = b & 0xf;
                    w_u8(if hi < 10 { b'0' + hi } else { b'a' + hi - 10 });
                    w_u8(if lo < 10 { b'0' + lo } else { b'a' + lo - 10 });
                }
            }
            start = i + 1;
        }
        i += 1;
    }
    if start < len { unsafe { w_ptr_len(p.add(start), len - start); } }
    w_u8(b'"');
}

#[inline(never)]
fn w_jk(k: *const i8) {
    unsafe {
        if W_LEN > 0 {
            let last = *W_PTR.add(W_LEN - 1);
            if last != b'{' && last != b'[' { w_u8(b','); }
        }
    }
    w_u8(b'"'); w_c(k); w_c(c"\":".as_ptr());
}
#[inline(never)]
fn w_jopen() { w_new(); w_u8(b'{'); }
#[inline(never)]
fn w_jclose() { w_u8(b'}'); write_w(); }
#[inline(never)]
fn w_jarr_end() { w_c(c"]}".as_ptr()); write_w(); }
#[inline(never)]
fn w_ju(k: *const i8, v: u64) { w_jk(k); w_dec(v); }
#[inline(never)]
fn w_j32(k: *const i8, v: u32) { w_ju(k, v as u64); }
#[inline(never)]
fn w_ji(k: *const i8, v: i32) { w_jk(k); w_idec(v as i64); }
#[inline(never)]
fn w_js(k: *const i8, v: Sl) { w_jk(k); w_jstr(v); }
#[inline(never)]
fn w_jb(k: *const i8, v: bool) { w_jk(k); w_c(if v { c"true".as_ptr() } else { c"false".as_ptr() }); }

#[inline(never)]
fn w_manifest_list(list: &[u8], is_view: bool, first: &mut bool) {
    let mut pos = 0;
    let p = list.as_ptr();
    while pos < list.len() {
        let start = pos;
        while pos < list.len() && unsafe { *p.add(pos) != 0 } { pos += 1; }
        if !*first { w_u8(b','); } *first = false;
        w_c(c"{\"name\":\"".as_ptr());
        unsafe { w_ptr_len(p.add(start), pos - start); }
        w_c(if is_view { c"\",\"view\":true}".as_ptr() } else { c"\",\"view\":false}".as_ptr() });
        pos += 1;
    }
}

#[no_mangle]
pub extern "C" fn octra_manifest(_ptr: i32, _len: i32) -> i32 {
    w_reset(1280);
    w_c(c"{\"methods\":[".as_ptr());
    let mut first = true;
    w_manifest_list(Q_METHODS, true, &mut first);
    w_manifest_list(U_METHODS, false, &mut first);
    w_c(c"]}".as_ptr());
    unsafe {
        host_response_reset();
        host_response_write(W_PTR as i32, W_LEN as i32);
        host_response_finish(0);
    }
    0
}

#[no_mangle]
pub extern "C" fn octra_query(ptr: i32, len: i32) -> i32 { run_entry(ptr, len, true) }

#[no_mangle]
pub extern "C" fn octra_update(ptr: i32, len: i32) -> i32 { run_entry(ptr, len, false) }

static mut R_PTR: *const u8 = ptr::null();
static mut R_LEN: usize = 0;
static mut R_I: usize = 0;
static mut R_OK: bool = true;

#[inline(never)]
fn r_init(s: Sl) { unsafe { R_PTR = sl_ptr(s); R_LEN = sl_len(s); R_I = 0; R_OK = true; } }
#[inline(never)]
fn r_take(n: usize) -> Sl {
    unsafe {
        if !R_OK || R_I + n > R_LEN { R_OK = false; return EMPTY; }
        let p = R_PTR.add(R_I); R_I += n;
        sl_raw(p, n)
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
fn r_le(n: usize) -> u64 {
    let s = r_take(n);
    if sl_len(s) < n { return 0; }
    let p = sl_ptr(s);
    let mut out = 0u64; let mut i = 0;
    while i < n { out |= (unsafe { *p.add(i) } as u64) << (i * 8); i += 1; }
    out
}
#[inline(never)]
fn r_u16() -> u16 { r_le(2) as u16 }
#[inline(never)]
fn r_u32() -> u32 { r_le(4) as u32 }
#[inline(always)]
fn r_i32() -> i32 { r_u32() as i32 }
#[inline(never)]
fn r_u64() -> u64 { r_le(8) }
#[inline(never)]
fn r_bs() -> Sl { let n = r_u16() as usize; r_take(n) }
#[inline(never)]
fn r_ok() -> bool { unsafe { R_OK } }

static mut KBUF: [u8; 96] = [0; 96];
static mut KLEN: usize = 0;

#[inline(never)]
fn k_c(s: *const i8) {
    let n = c_len(s).min(96);
    unsafe { ptr::copy_nonoverlapping(s as *const u8, ptr::addr_of_mut!(KBUF) as *mut u8, n); KLEN = n; }
}
#[inline(never)]
fn k_pref(p: u8, s: Sl) {
    let n = sl_len(s).min(95);
    unsafe {
        let kp = ptr::addr_of_mut!(KBUF) as *mut u8;
        *kp = p;
        if n > 0 { ptr::copy_nonoverlapping(sl_ptr(s), kp.add(1), n); }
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
fn voter_bucket(addr: Sl) -> u32 {
    let mut h: u32 = 2166136261;
    let (p, n) = (sl_ptr(addr), sl_len(addr));
    let mut i = 0;
    while i < n { h = h.wrapping_mul(16777619) ^ (unsafe { *p.add(i) } as u32); i += 1; }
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
fn k_exists() -> bool {
    unsafe { host_kv_get_len(ptr::addr_of!(KBUF) as *const u8 as i32, KLEN as i32) >= 0 }
}
#[inline(never)]
fn k_get_sl(found: &mut bool) -> Sl {
    let v = k_get_raw();
    if v == 0 { *found = false; return EMPTY; }
    *found = true;
    sl_raw((v as u32) as usize as *const u8, ((v >> 32) - 1) as usize)
}
#[inline(never)]
fn r_kv() -> bool {
    let mut ok_k = false;
    let s = k_get_sl(&mut ok_k);
    if !ok_k { return false; }
    r_init(s); true
}

#[inline(never)]
fn k_put_sl(val: Sl, tracked: bool) -> bool {
    unsafe {
        let kp = ptr::addr_of!(KBUF) as *const u8 as i32;
        let kl = KLEN as i32;
        let vlen = sl_len(val);
        if tracked {
            let m = meta_mut();
            let prev = host_kv_get_len(kp, kl);
            if prev < 0 {
                m.kv_entries = m.kv_entries.saturating_add(1);
                m.kv_bytes = m.kv_bytes.saturating_add((KLEN + vlen) as u64);
            } else {
                let old = prev as u64; let new = vlen as u64;
                m.kv_bytes = if new >= old { m.kv_bytes.saturating_add(new - old) } else { m.kv_bytes.saturating_sub(old - new) };
            }
        }
        if host_kv_put(kp, kl, sl_ptr(val) as i32, vlen as i32) == 0 { true } else { ERR = 60; false }
    }
}
#[inline(never)]
fn k_put_w() -> bool { k_put_sl(w_cur(), true) }
#[inline(never)]
fn k_put_u32(v: u32) -> bool { let b = v.to_le_bytes(); k_put_sl(sl_of(&b), true) }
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

static mut REQ_METH: Sl = EMPTY;
static mut REQ_PTAG: [u8; 8] = [0; 8];
static mut REQ_PDAT: [Sl; 8] = [EMPTY; 8];
static mut REQ_PCNT: usize = 0;
static mut ERR: i32 = 0;

#[inline(never)]
fn parse_request(raw: Sl) -> bool {
    let (p, len) = (sl_ptr(raw), sl_len(raw));
    if len < 9 || !sl_eq(sl_sub(raw, 0, 5), sl_of(REQ_MAGIC)) { return false; }
    let mlen = unsafe { u16::from_be_bytes([*p.add(5), *p.add(6)]) as usize };
    let mut off = 7;
    if off + mlen + 2 > len { return false; }
    unsafe { REQ_METH = sl_sub(raw, off, off + mlen); }
    off += mlen;
    let pcnt = unsafe { u16::from_be_bytes([*p.add(off), *p.add(off + 1)]) as usize };
    off += 2;
    if pcnt > 8 { return false; }
    unsafe { REQ_PCNT = pcnt; }
    let mut i = 0;
    while i < pcnt {
        if off + 5 > len { return false; }
        let tag = unsafe { *p.add(off) };
        let plen = unsafe { u32::from_be_bytes([*p.add(off + 1), *p.add(off + 2), *p.add(off + 3), *p.add(off + 4)]) as usize };
        off += 5;
        if off + plen > len { return false; }
        unsafe {
            *(ptr::addr_of_mut!(REQ_PTAG) as *mut u8).add(i) = tag;
            *(ptr::addr_of_mut!(REQ_PDAT) as *mut Sl).add(i) = sl_sub(raw, off, off + plen);
        }
        off += plen; i += 1;
    }
    off == len
}

#[inline(never)]
fn find_z(list: &[u8], m: Sl) -> i32 {
    let mut idx = 0i32;
    let mut pos = 0usize;
    let ls = sl_of(list);
    let lp = list.as_ptr();
    while pos < list.len() {
        let start = pos;
        while pos < list.len() && unsafe { *lp.add(pos) != 0 } { pos += 1; }
        if sl_eq(sl_sub(ls, start, pos), m) { return idx; }
        pos += 1; idx += 1;
    }
    -1
}

#[inline(never)]
fn next_part(s: Sl, pos: &mut usize, sep2: u8) -> Sl {
    let len = sl_len(s);
    if *pos > len { return EMPTY; }
    let p = sl_ptr(s);
    let start = *pos;
    let mut i = start;
    while i < len {
        let b = unsafe { *p.add(i) };
        if b == b'\n' || b == sep2 { break; }
        i += 1;
    }
    *pos = i + 1;
    sl_sub(s, start, i)
}

#[inline(never)]
fn p_b(idx: usize) -> Sl {
    unsafe {
        if idx >= REQ_PCNT { ERR = 10; return EMPTY; }
        let t = *(ptr::addr_of!(REQ_PTAG) as *const u8).add(idx);
        let d = *(ptr::addr_of!(REQ_PDAT) as *const Sl).add(idx);
        match t { 4 => d, 0 => EMPTY, _ => { ERR = 10; EMPTY } }
    }
}
#[inline(never)]
fn p_o(idx: usize) -> Sl {
    unsafe {
        if idx < REQ_PCNT && *(ptr::addr_of!(REQ_PTAG) as *const u8).add(idx) == 4 {
            *(ptr::addr_of!(REQ_PDAT) as *const Sl).add(idx)
        } else { EMPTY }
    }
}
#[inline(never)]
fn trim(s: Sl) -> Sl {
    let p = sl_ptr(s);
    let mut a = 0; let mut b = sl_len(s);
    while a < b && matches!(unsafe { *p.add(a) }, b' ' | b'\t' | b'\r' | b'\n') { a += 1; }
    while b > a && matches!(unsafe { *p.add(b - 1) }, b' ' | b'\t' | b'\r' | b'\n') { b -= 1; }
    sl_sub(s, a, b)
}
#[inline(never)]
fn p_t(idx: usize) -> Sl { trim(p_b(idx)) }
#[inline(never)]
fn p_ot(idx: usize) -> Sl { trim(p_o(idx)) }

#[inline(never)]
fn parse_i64_err(s: Sl) -> i64 {
    let (p, len) = (sl_ptr(s), sl_len(s));
    if len == 0 { err(11); return 0; }
    let (neg, mut i) = if unsafe { *p } == b'-' { (true, 1) } else { (false, 0) };
    if i >= len { err(11); return 0; }
    let mut acc: i64 = 0;
    while i < len {
        let b = unsafe { *p.add(i) };
        if b < b'0' || b > b'9' { err(11); return 0; }
        let d = (b - b'0') as i64;
        if neg {
            if acc < -922_337_203_685_477_580 || (acc == -922_337_203_685_477_580 && d > 8) { err(11); return 0; }
            acc = acc * 10 - d;
        } else {
            if acc > 922_337_203_685_477_580 || (acc == 922_337_203_685_477_580 && d > 7) { err(11); return 0; }
            acc = acc * 10 + d;
        }
        i += 1;
    }
    acc
}

#[inline(never)]
fn p_i64(idx: usize) -> i64 {
    unsafe {
        if idx >= REQ_PCNT { ERR = 11; return 0; }
        let t = *(ptr::addr_of!(REQ_PTAG) as *const u8).add(idx);
        if t == 3 || t == 4 { parse_i64_err(*(ptr::addr_of!(REQ_PDAT) as *const Sl).add(idx)) } else { ERR = 11; 0 }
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
        let t = *(ptr::addr_of!(REQ_PTAG) as *const u8).add(idx);
        if t != 3 && t != 4 { return def; }
        let prev = ERR; ERR = 0;
        let v = parse_i64_err(*(ptr::addr_of!(REQ_PDAT) as *const Sl).add(idx));
        let good = ERR == 0; ERR = prev;
        if good { v } else { def }
    }
}
#[inline(never)]
fn p_opt_u32(idx: usize, def: u32) -> u32 {
    let v = p_opt_i64(idx, def as i64);
    if v >= 0 && v <= u32::MAX as i64 { v as u32 } else { def }
}

#[inline(never)]
fn write_framed(tag: u8, payload: Sl) {
    let len = sl_len(payload);
    let mut hdr = [0u8; 10];
    let lb = (len as u32).to_be_bytes();
    unsafe {
        let hp = hdr.as_mut_ptr();
        ptr::copy_nonoverlapping(RES_MAGIC.as_ptr(), hp, 5);
        *hp.add(5) = tag;
        ptr::copy_nonoverlapping(lb.as_ptr(), hp.add(6), 4);
        host_response_reset();
        host_response_write(hp as i32, 10);
        if len > 0 { host_response_write(sl_ptr(payload) as i32, len as i32); }
        host_response_finish(0);
    }
}
#[inline(never)]
fn write_bool(v: bool) { write_framed(if v { 2 } else { 1 }, EMPTY); }
#[inline(never)]
fn write_i64(v: i64) { w_new(); w_idec(v); write_framed(3, w_cur()); }
#[inline(never)]
fn write_u64(v: u64) { w_new(); w_dec(v); write_framed(3, w_cur()); }
#[inline(never)]
fn write_s(s: Sl) { write_framed(4, s); }
#[inline(never)]
fn write_w() { write_framed(4, w_cur()); }

#[inline(never)]
fn caller_sl() -> Sl {
    let len = unsafe { host_caller_len() };
    if len <= 0 { return EMPTY; }
    let ptr = bump_alloc(len as usize);
    let n = unsafe { host_caller_read(ptr as i32, len) };
    if n <= 0 { EMPTY } else { sl_raw(ptr, n as usize) }
}
fn current_epoch() -> u64 { let e = unsafe { host_epoch() }; if e < 0 { 0 } else { e as u64 } }
#[inline(never)]
fn emit_ev(topic: *const i8, data: Sl) {
    unsafe { host_emit_event(topic as i32, c_len(topic) as i32, sl_ptr(data) as i32, sl_len(data) as i32); }
}

#[inline(never)]
fn is_valid_addr(s: Sl) -> bool {
    if sl_len(s) != 47 || !sl_eq(sl_sub(s, 0, 3), c_sl(c"oct".as_ptr())) { return false; }
    let p = sl_ptr(s);
    let mut i = 3;
    while i < 47 {
        let c = unsafe { *p.add(i) };
        let ok = (c >= b'1' && c <= b'9') || (c >= b'A' && c <= b'H')
            || (c >= b'J' && c <= b'N') || (c >= b'P' && c <= b'Z')
            || (c >= b'a' && c <= b'k') || (c >= b'm' && c <= b'z');
        if !ok { return false; }
        i += 1;
    }
    true
}

#[inline(never)]
fn is_e2e_ct(s: Sl) -> bool {
    let p = sl_sub(s, 0, 5);
    sl_len(s) > 24 && sl_eq(p, c_sl(c"E2E2:".as_ptr()))
}

#[inline(never)]
fn utf8_prefix(s: Sl, max: usize) -> Sl {
    let len = sl_len(s);
    if len <= max { return s; }
    let p = sl_ptr(s);
    let mut n = max;
    while n > 0 && (unsafe { *p.add(n) } & 0xc0) == 0x80 { n -= 1; }
    sl_sub(s, 0, n)
}

#[inline(never)]
fn is_valid_media(s: Sl) -> bool {
    let len = sl_len(s);
    if len == 0 { return true; }
    if len > 256 { return false; }
    let p = sl_ptr(s);
    let mut prev = 0u8; let mut i = 0;
    while i < len {
        let b = unsafe { *p.add(i) };
        if b < 0x20 || b == 0x7f || b == b'<' || b == b'>' || b == b'"' || b == b'\\' || (prev == b'.' && b == b'.') { return false; }
        prev = b; i += 1;
    }
    let rest = if len > 57 && sl_eq(sl_sub(s, 0, 6), c_sl(c"oct://".as_ptr())) && is_valid_addr(sl_sub(s, 6, 53)) { sl_sub(s, 53, len) } else { s };
    let rlen = sl_len(rest);
    (rlen > 7 && sl_eq(sl_sub(rest, 0, 7), c_sl(c"/media/".as_ptr()))) || (rlen > 4 && sl_eq(sl_sub(rest, 0, 4), c_sl(c"/kv/".as_ptr())))
}

#[inline(never)]
fn has_ctrl_or_zw(s: Sl) -> bool {
    let (p, len) = (sl_ptr(s), sl_len(s));
    let (mut p2, mut p1) = (0u8, 0u8);
    let mut i = 0;
    while i < len {
        let b = unsafe { *p.add(i) };
        if b < 0x20 || b == 0x7f { return true; }
        if (p1 == 0xc2 && b == 0xad)
            || (p2 == 0xe2 && p1 == 0x80 && ((b >= 0x8b && b <= 0x8f) || (b >= 0xaa && b <= 0xae)))
            || (p2 == 0xe2 && p1 == 0x81 && b == 0xa0)
            || (p2 == 0xef && p1 == 0xbb && b == 0xbf) { return true; }
        p2 = p1; p1 = b; i += 1;
    }
    false
}

#[inline(never)]
fn w_bucket_start(extra: usize) -> bool {
    let mut ok_k = false;
    let raw = k_get_sl(&mut ok_k);
    if ok_k {
        let rlen = sl_len(raw);
        if rlen < 2 { err(62); return false; }
        w_reset(rlen + extra);
        let rp = sl_ptr(raw);
        let cnt = unsafe { u16::from_le_bytes([*rp, *rp.add(1)]) };
        w_u16(cnt.saturating_add(1));
        w_s(sl_sub(raw, 2, rlen));
        return true;
    }
    w_reset(extra); w_u16(1); true
}

#[inline(never)]
fn circle_invoke(method: *const i8, p0_tag: u8, p0: Sl, p1_tag: u8, p1: Sl, pcnt: u16) -> Sl {
    let mlen = c_len(method);
    w_reset(64 + sl_len(p0) + sl_len(p1));
    w_s(sl_of(REQ_MAGIC)); w_be(mlen as u32, 2); w_c(method); w_be(pcnt as u32, 2);
    if pcnt >= 1 { w_u8(p0_tag); w_be(sl_len(p0) as u32, 4); w_s(p0); }
    if pcnt >= 2 { w_u8(p1_tag); w_be(sl_len(p1) as u32, 4); w_s(p1); }
    let out = bump_alloc(112);
    let n = unsafe { host_circle_invoke(W_PTR as i32, W_LEN as i32, out as i32, 112) };
    let buf = sl_raw(out, 112);
    if n < 10 || !sl_eq(sl_sub(buf, 0, 5), sl_of(RES_MAGIC)) { err(50); return EMPTY; }
    let tag = unsafe { *out.add(5) };
    let plen = unsafe { u32::from_be_bytes([*out.add(6), *out.add(7), *out.add(8), *out.add(9)]) as usize };
    if 10 + plen != n as usize || plen > 96 { err(51); return EMPTY; }
    unsafe { *(ptr::addr_of_mut!(REQ_PTAG) as *mut u8).add(7) = tag; }
    sl_sub(buf, 10, 10 + plen)
}

#[inline(never)]
fn transfer_oct(to: Sl, amount: u64) -> Sl {
    w_new(); w_dec(amount);
    let amt_s = w_cur();
    let _ = circle_invoke(c"oct_transfer".as_ptr(), 4, to, 3, amt_s, 2);
    if !ok() { return EMPTY; }
    if unsafe { *(ptr::addr_of!(REQ_PTAG) as *const u8).add(7) } != 2 { err(177); return EMPTY; }
    amt_s
}

#[derive(Copy, Clone)]
struct Meta {
    initialized: bool, archived: bool, shard_index: u32,
    thread_count: u32, post_count: u32, flag_count: u32, mod_count: u32,
    user_count: u32, kv_entries: u32, kv_bytes: u64,
    owner: Sl, title: Sl, desc: Sl, cats: Sl, prev: Sl, next: Sl,
    privacy_mode: u8, gated: bool, salt: Sl, media_count: u32,
}
const EMPTY_META: Meta = Meta {
    initialized: false, archived: false, shard_index: 1,
    thread_count: 0, post_count: 0, flag_count: 0, mod_count: 0,
    user_count: 0, kv_entries: 0, kv_bytes: 0,
    owner: EMPTY, title: EMPTY, desc: EMPTY, cats: EMPTY, prev: EMPTY, next: EMPTY,
    privacy_mode: 0, gated: false, salt: EMPTY, media_count: 0,
};
static mut META: Meta = EMPTY_META;
#[inline(always)]
fn meta_mut() -> &'static mut Meta { unsafe { &mut *ptr::addr_of_mut!(META) } }

#[inline(never)]
fn load_meta() -> bool {
    let m = meta_mut();
    *m = EMPTY_META;
    m.cats = c_sl(c"General".as_ptr());
    k_c(c"m".as_ptr());
    if !r_kv() { return true; }
    let (init, arch) = (r_u8(), r_u8());
    let (si, tc, pc, fc, mc, uc, ke, kb) = (r_u32(), r_u32(), r_u32(), r_u32(), r_u32(), r_u32(), r_u32(), r_u64());
    let (ow, ti, de, ca, pr, nx) = (r_bs(), r_bs(), r_bs(), r_bs(), r_bs(), r_bs());
    if !r_ok() { err(61); return false; }
    m.initialized = init != 0; m.archived = arch != 0; m.shard_index = si;
    m.thread_count = tc; m.post_count = pc; m.flag_count = fc; m.mod_count = mc;
    m.user_count = uc; m.kv_entries = ke; m.kv_bytes = kb;
    m.owner = ow; m.title = ti; m.desc = de; m.cats = ca; m.prev = pr; m.next = nx;
    if unsafe { R_I < R_LEN } {
        let (pm, gt, sa, md) = (r_u8(), r_u8(), r_bs(), r_u32());
        if r_ok() { m.privacy_mode = pm; m.gated = gt != 0; m.salt = sa; m.media_count = md; }
    }
    true
}

#[inline(never)]
fn save_meta() -> bool {
    let m = meta_mut();
    w_new();
    w_u8(m.initialized as u8); w_u8(m.archived as u8);
    w_u32(m.shard_index); w_u32(m.thread_count); w_u32(m.post_count);
    w_u32(m.flag_count); w_u32(m.mod_count); w_u32(m.user_count);
    w_u32(m.kv_entries); w_u64(m.kv_bytes);
    w_bs(m.owner); w_bs(m.title); w_bs(m.desc);
    w_bs(m.cats); w_bs(m.prev); w_bs(m.next);
    w_u8(m.privacy_mode); w_u8(m.gated as u8); w_bs(m.salt); w_u32(m.media_count);
    k_c(c"m".as_ptr()); k_put_sl(w_cur(), false)
}

#[inline(never)]
fn finish_bool() { if save_meta() { write_bool(true); } }

#[inline(never)]
fn cat_count() -> u32 {
    let cats = meta_mut().cats;
    let mut pos = 0; let mut cnt = 0u32;
    while pos <= sl_len(cats) { if !sl_empty(next_part(cats, &mut pos, b'\n')) { cnt += 1; } }
    cnt
}

#[inline(never)]
fn k_get_u32() -> u32 {
    let mut ok_k = false;
    let raw = k_get_sl(&mut ok_k);
    if ok_k && sl_len(raw) >= 4 { unsafe { ptr::read_unaligned(sl_ptr(raw) as *const u32) } } else { 0 }
}
#[inline(never)]
fn cat_index_count(cat: u32) -> u32 { k_num(b'C', cat); k_get_u32() }
#[inline(never)]
fn user_index_count() -> u32 { k_c(c"uc".as_ptr()); k_get_u32() }

#[inline(never)]
fn append_cat_index(cat: u32, tid: u32) -> bool {
    let idx = cat_index_count(cat);
    k_pair(b'c', cat, idx / CAT_BUCKET);
    let mut ok_k = false;
    let raw = k_get_sl(&mut ok_k);
    if ok_k { w_reset(sl_len(raw) + 4); w_s(raw); } else { w_new(); }
    w_u32(tid);
    if !k_put_w() { return false; }
    k_num(b'C', cat); k_put_u32(idx + 1)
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
    k_c(c"cfg".as_ptr());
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
    w_new();
    w_u32(p.reg_cd); w_u32(p.post_cd);
    w_i32(p.min_rep_topic); w_i32(p.min_rep_media); w_i32(p.min_rep_vote);
    w_u8(p.flags); w_u16(p.max_media_kb);
    k_c(c"cfg".as_ptr()); k_put_w()
}

fn eff_media_kb() -> u16 { let v = pol_mut().max_media_kb; if v == 0 { 60 } else { v.clamp(8, 60) } }

#[derive(Copy, Clone)]
struct User {
    exists: bool, role: u8, banned: bool, indexed: bool,
    joined: u64, last_post: u64, last_media: u64, rep: i32, posts: u32,
    tips_in: u64, tips_out: u64, name: Sl, bio: Sl,
}
const EMPTY_USER: User = User {
    exists: false, role: 0, banned: false, indexed: false,
    joined: 0, last_post: 0, last_media: 0, rep: 0, posts: 0, tips_in: 0, tips_out: 0, name: EMPTY, bio: EMPTY,
};
static mut USR: User = EMPTY_USER;
static mut USR2: User = EMPTY_USER;

#[inline(never)]
fn append_user_index(addr: Sl) -> bool {
    if !is_valid_addr(addr) { return true; }
    let idx = user_index_count();
    k_num(b'U', idx / USER_BUCKET);
    let mut ok_k = false;
    let raw = k_get_sl(&mut ok_k);
    if ok_k { w_reset(sl_len(raw) + 47); w_s(raw); } else { w_new(); }
    w_s(addr);
    if !k_put_w() { return false; }
    k_c(c"uc".as_ptr()); k_put_u32(idx + 1)
}

#[inline(never)]
fn load_user_into(addr: Sl, dst: &mut User) {
    *dst = EMPTY_USER;
    k_pref(b'u', addr);
    if !r_kv() { return; }
    let (role, uf, joined, rep, posts, ti, to) = (r_u8(), r_u8(), r_u64(), r_i32(), r_u32(), r_u64(), r_u64());
    let (name, bio) = (r_bs(), r_bs());
    if !r_ok() { return; }
    let lp = if unsafe { R_I + 8 <= R_LEN } { r_u64() } else { 0 };
    let lm = if unsafe { R_I + 8 <= R_LEN } { r_u64() } else { 0 };
    dst.exists = true; dst.role = role; dst.banned = (uf & 1) != 0; dst.indexed = (uf & 2) != 0;
    dst.joined = joined; dst.last_post = lp; dst.last_media = lm; dst.rep = rep; dst.posts = posts;
    dst.tips_in = ti; dst.tips_out = to; dst.name = name; dst.bio = bio;
}

#[inline(never)]
fn save_user(u: &mut User, addr: Sl, ep: u64) -> bool {
    let m = meta_mut();
    if !u.exists { u.exists = true; u.joined = ep; m.user_count = m.user_count.saturating_add(1); }
    if !u.indexed && is_valid_addr(addr) { u.indexed = true; if !append_user_index(addr) { return false; } }
    w_new();
    w_u8(u.role); w_u8((u.banned as u8) | ((u.indexed as u8) << 1));
    w_u64(u.joined); w_i32(u.rep); w_u32(u.posts);
    w_u64(u.tips_in); w_u64(u.tips_out);
    w_bs(u.name); w_bs(u.bio); w_u64(u.last_post); w_u64(u.last_media);
    k_pref(b'u', addr); k_put_w()
}

#[inline(never)]
fn save_acct_kv(addr: Sl, handle: Sl, ma: Sl, ptx: Sl, vlt: Sl, check_old: bool, force_takeover: bool) -> bool {
    let lh = norm_handle(handle);
    if sl_empty(lh) || is_reserved_name(handle) { err(121); return false; }
    let vlen = sl_len(vlt);
    if (!sl_empty(ma) && !is_valid_addr(ma)) || sl_len(ptx) > 96 || (vlen > 0 && (vlen < 16 || vlen > 320)) { err(118); return false; }
    if !force_takeover {
        k_pref(b'h', lh);
        let mut ok_k = false;
        let ow = k_get_sl(&mut ok_k);
        if ok_k && !sl_eq(ow, addr) { err(119); return false; }
    }
    if check_old {
        k_pref(b'k', addr);
        if r_kv() {
            let old_h = r_bs();
            if r_ok() {
                let old_lh = norm_handle(old_h);
                if !sl_empty(old_lh) && !sl_eq(old_lh, lh) {
                    k_pref(b'h', old_lh);
                    let mut ok_o = false;
                    let cur_ow = k_get_sl(&mut ok_o);
                    if ok_o && sl_eq(cur_ow, addr) { k_del_tracked(); }
                }
            }
        }
    }
    if vlen > 0 {
        w_reset(64 + vlen); w_bs(handle); w_bs(ma); w_bs(ptx); w_bs(vlt);
        k_pref(b'k', addr); if !k_put_w() { return false; }
    }
    k_pref(b'h', lh); k_put_sl(addr, true)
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
        } else if p.reg_cd > 0 && u.joined > 0 && ep < u.joined.saturating_add(p.reg_cd as u64) {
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
    author: Sl, title: Sl, body: Sl, media: Sl,
}
static mut THR: Thread = Thread {
    tid: 0, cat: 0, created: 0, edited: 0, flags: 0, score: 0, tips: 0, replies: 0,
    author: EMPTY, title: EMPTY, body: EMPTY, media: EMPTY,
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
    t.author = r_bs(); t.title = r_bs(); t.body = r_bs(); t.media = r_bs();
    r_ok()
}

#[inline(never)]
fn save_thread() -> bool {
    let t = thr_mut();
    w_reset(128 + sl_len(t.title) + sl_len(t.body));
    w_u32(t.tid); w_u16(t.cat); w_u64(t.created); w_u64(t.edited);
    w_u8(t.flags); w_i32(t.score); w_u64(t.tips); w_u32(t.replies);
    w_bs(t.author); w_bs(t.title); w_bs(t.body); w_bs(t.media);
    k_num(b't', t.tid); k_put_w()
}

#[derive(Copy, Clone)]
struct Reply {
    seq: u32, parent: u32, created: u64, edited: u64, rflags: u8,
    score: i32, tips: u64, author: Sl, body: Sl, media: Sl,
}
const EMPTY_REPLY: Reply = Reply {
    seq: 0, parent: 0, created: 0, edited: 0, rflags: 0,
    score: 0, tips: 0, author: EMPTY, body: EMPTY, media: EMPTY,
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
            rflags: r_u8(), score: r_i32(), tips: r_u64(),
            author: r_bs(), body: r_bs(), media: r_bs(),
        };
        if !r_ok() { err(62); return -1; }
    }
    n as i32
}

#[inline(never)]
fn save_replies_bucket(tid: u32, bucket: u32, cnt: usize) -> bool {
    w_new(); w_u16(cnt as u16);
    for it in replies_slice(cnt) {
        w_u32(it.seq); w_u32(it.parent); w_u64(it.created); w_u64(it.edited);
        w_u8(it.rflags); w_i32(it.score); w_u64(it.tips);
        w_bs(it.author); w_bs(it.body); w_bs(it.media);
    }
    k_pair(b'p', tid, bucket); k_put_w()
}

#[inline(never)]
fn target_author(tt: u32, tid: u32, seq: u32) -> Sl {
    if tt == 0 {
        if !load_thread(tid) { err(161); return EMPTY; }
        return thr_mut().author;
    }
    if tt == 1 && seq > 0 {
        let cnt = load_replies_bucket(tid, (seq - 1) / REPLY_BUCKET);
        if cnt < 0 { return EMPTY; }
        for it in replies_slice(cnt as usize) { if it.seq == seq { return it.author; } }
        err(163); return EMPTY;
    }
    err(164); EMPTY
}

#[inline(never)]
fn is_member_allowed(actor: Sl, role: u8) -> bool {
    let m = meta_mut();
    if !m.gated || role >= 1 || sl_eq(actor, m.owner) { return true; }
    k_pref(b'a', actor);
    let mut ok_k = false;
    let v = k_get_sl(&mut ok_k);
    ok_k && !sl_empty(v) && unsafe { *sl_ptr(v) } != 0
}

#[inline(never)]
fn require_actor(actor: Sl, allow_arch: bool) -> bool {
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
fn require_open(actor: Sl) -> bool { require_actor(actor, false) }
#[inline(never)]
fn require_role(caller: Sl, min_role: u8, allow_arch: bool) -> bool {
    if !require_actor(caller, allow_arch) { return false; }
    if unsafe { USR.role } < min_role { err(190); return false; }
    true
}
#[inline(never)]
fn require_owner(caller: Sl, allow_arch: bool) -> bool {
    if !require_actor(caller, allow_arch) { return false; }
    if !sl_eq(caller, meta_mut().owner) { err(190); return false; }
    true
}

#[inline(never)]
fn load_pins(out: &mut [u32; 16]) -> usize {
    k_c(c"pins".as_ptr());
    if !r_kv() { return 0; }
    let n = (r_u16() as usize).min(16);
    if !r_ok() { return 0; }
    let mut got = 0;
    while got < n { let tid = r_u32(); if !r_ok() { break; } unsafe { *out.as_mut_ptr().add(got) = tid; } got += 1; }
    got
}

#[inline(never)]
fn clean_cats(raw: Sl) -> Sl {
    let rlen = sl_len(raw);
    if rlen > 512 { err(21); return EMPTY; }
    w_reset(rlen + 1);
    let mut pos = 0; let mut cnt = 0usize;
    while pos <= rlen {
        let t = trim(next_part(raw, &mut pos, b','));
        if sl_empty(t) { continue; }
        if sl_len(t) > 32 || cnt >= 16 || has_ctrl_or_zw(t) { err(22); return EMPTY; }
        if unsafe { W_LEN } > 0 { w_u8(b'\n'); }
        w_s(t); cnt += 1;
    }
    if cnt == 0 { err(23); return EMPTY; }
    w_cur()
}

const RESERVED_NAMES: &[u8] = b"octra\0octralabs\0octrateam\0octraadmin\0octraofficial\0octrasupport";
const CYR_MAP: &[u8] = b"\xd0\x90a\xd0\xb0a\xd0\x92b\xd0\xb2b\xd0\x95e\xd0\xb5e\xd0\x9cm\xd0\xbcm\xd0\x9eo\xd0\xbeo\xd0\xa0p\xd1\x80p\xd0\xa1c\xd1\x81c\xd0\xa2t\xd1\x82t\xd0\xa5x\xd1\x85x";

#[inline(never)]
fn is_reserved_name(s: Sl) -> bool {
    let mut buf = [0u8; 24];
    let mut n = 0usize;
    let (p, len) = (sl_ptr(s), sl_len(s));
    let mut i = 0;
    while i < len {
        let c = unsafe { *p.add(i) };
        let mut mapped = 0u8;
        if (c == 0xd0 || c == 0xd1) && i + 1 < len {
            let b2 = unsafe { *p.add(i + 1) };
            i += 2;
            let mut j = 0;
            while j < CYR_MAP.len() {
                if unsafe { *CYR_MAP.as_ptr().add(j) == c && *CYR_MAP.as_ptr().add(j + 1) == b2 } {
                    mapped = unsafe { *CYR_MAP.as_ptr().add(j + 2) };
                    break;
                }
                j += 3;
            }
        } else {
            i += 1;
            let lo = if c >= b'A' && c <= b'Z' { c + 32 } else { c };
            mapped = match lo {
                b'a'..=b'z' => lo,
                b'0' => b'o', b'1' => b'l', b'3' => b'e', b'4' => b'a', b'5' => b's',
                b'2'..=b'9' => lo,
                _ => 0,
            };
        }
        if mapped != 0 {
            if n >= 24 { return false; }
            unsafe { *buf.as_mut_ptr().add(n) = mapped; }
            n += 1;
        }
    }
    find_z(RESERVED_NAMES, sl_raw(buf.as_ptr(), n)) >= 0
}

#[inline(never)]
fn norm_handle(s: Sl) -> Sl {
    let len = sl_len(s);
    if len < 3 || len > 32 { return EMPTY; }
    let src = sl_ptr(s);
    let dst = bump_alloc(len);
    let mut i = 0;
    while i < len {
        let c = unsafe { *src.add(i) };
        let lo = if c >= b'A' && c <= b'Z' { c + 32 } else { c };
        if !((lo >= b'a' && lo <= b'z') || (lo >= b'0' && lo <= b'9') || lo == b'_' || lo == b'-') { return EMPTY; }
        unsafe { *dst.add(i) = lo; }
        i += 1;
    }
    sl_raw(dst, len)
}

#[inline(never)]
fn append_mod_log(ep: u64, action: Sl, target: Sl, actor: Sl, note: Sl) -> bool {
    let m = meta_mut();
    m.mod_count = m.mod_count.saturating_add(1);
    let mid = m.mod_count;
    k_num(b'l', (mid - 1) / MOD_BUCKET);
    if !w_bucket_start(256) { return false; }
    w_u32(mid); w_u64(ep); w_bs(action); w_bs(target); w_bs(actor); w_bs(note);
    if !k_put_w() { return false; }
    w_new(); w_dec(mid as u64); w_u8(b':'); w_s(action); w_u8(b':'); w_s(target);
    emit_ev(c"ModAction".as_ptr(), w_cur());
    true
}

#[inline(never)]
fn w_user_json(addr: Sl, u: &User) {
    let handle = { k_pref(b'k', addr); if r_kv() { let h = r_bs(); if r_ok() { h } else { EMPTY } } else { EMPTY } };
    w_u8(b'{');
    w_js(c"addr".as_ptr(), addr); w_jb(c"exists".as_ptr(), u.exists); w_js(c"handle".as_ptr(), handle);
    w_j32(c"role".as_ptr(), u.role as u32); w_jb(c"banned".as_ptr(), u.banned);
    w_ju(c"joined".as_ptr(), u.joined); w_ju(c"last_post".as_ptr(), u.last_post);
    w_ji(c"rep".as_ptr(), u.rep); w_j32(c"posts".as_ptr(), u.posts);
    w_ju(c"tips_in".as_ptr(), u.tips_in); w_ju(c"tips_out".as_ptr(), u.tips_out);
    w_js(c"name".as_ptr(), u.name); w_js(c"bio".as_ptr(), u.bio);
    w_u8(b'}');
}

#[inline(never)]
fn w_thread_json(preview: bool, board: bool) {
    let t = thr_mut();
    let au = unsafe { &mut *ptr::addr_of_mut!(USR2) };
    load_user_into(t.author, au);
    w_u8(b'{');
    w_j32(c"tid".as_ptr(), t.tid); w_js(c"title".as_ptr(), t.title);
    w_js(c"author".as_ptr(), t.author); w_js(c"author_name".as_ptr(), au.name);
    w_ju(c"created".as_ptr(), t.created); w_jb(c"hidden".as_ptr(), (t.flags & 4) != 0);
    w_j32(c"replies".as_ptr(), t.replies);
    if !board {
        let body = if preview {
            if meta_mut().privacy_mode == 1 { EMPTY } else { utf8_prefix(t.body, 256) }
        } else { t.body };
        w_j32(c"cat".as_ptr(), t.cat as u32); w_j32(c"author_role".as_ptr(), au.role as u32);
        w_ju(c"edited".as_ptr(), t.edited);
        w_jb(c"locked".as_ptr(), (t.flags & 1) != 0); w_jb(c"pinned".as_ptr(), (t.flags & 2) != 0);
        w_ji(c"score".as_ptr(), t.score); w_ju(c"tips".as_ptr(), t.tips);
        w_js(c"body".as_ptr(), body); w_js(c"media".as_ptr(), t.media);
    }
    if preview {
        let (created, author, seq) = last_activity(t);
        if seq > 0 { load_user_into(author, au); }
        w_jk(c"last_activity".as_ptr()); w_u8(b'{');
        w_ju(c"created".as_ptr(), created); w_j32(c"seq".as_ptr(), seq);
        w_js(c"author".as_ptr(), author); w_js(c"author_name".as_ptr(), au.name);
        w_u8(b'}');
    }
    w_u8(b'}');
}

#[inline(never)]
fn w_reply_json(tid: u32, rp: &Reply) {
    let au = unsafe { &mut *ptr::addr_of_mut!(USR2) };
    load_user_into(rp.author, au);
    let hidden = (rp.rflags & 1) != 0;
    let body = if (rp.rflags & 2) != 0 && !hidden {
        k_pair(b'b', tid, rp.seq);
        let mut ok_k = false;
        let v = k_get_sl(&mut ok_k);
        if ok_k { v } else { EMPTY }
    } else { rp.body };
    w_u8(b'{');
    w_j32(c"seq".as_ptr(), rp.seq); w_j32(c"parent".as_ptr(), rp.parent);
    w_js(c"author".as_ptr(), rp.author); w_js(c"author_name".as_ptr(), au.name); w_j32(c"author_role".as_ptr(), au.role as u32);
    w_ju(c"created".as_ptr(), rp.created); w_ju(c"edited".as_ptr(), rp.edited); w_jb(c"hidden".as_ptr(), hidden);
    w_ji(c"score".as_ptr(), rp.score); w_ju(c"tips".as_ptr(), rp.tips);
    w_js(c"body".as_ptr(), body); w_js(c"media".as_ptr(), rp.media);
    w_u8(b'}');
}

const U_METHODS: &[u8] = b"init\0register_account\0set_profile\0create_thread\0create_reply\0edit_post\0vote\0tip\0flag\0mod_action\0set_role\0set_ban\0set_config\0set_member\0set_gate\0seal_next\0spawn_next\0put_media\0set_policy\0index_users\0import_user\0sweep\0index_boards";
const Q_METHODS: &[u8] = b"get_meta\0get_member\0get_account\0get_thread\0get_threads\0get_replies\0get_user\0get_vote\0get_flags\0get_mod_log\0get_media\0get_users\0get_boards";
const MOD_ACTS: &[u8] = b"lock\0unlock\0pin\0unpin\0hide\0unhide\0resolve\0dismiss";
const IMG_CTS: &[u8] = b"image/webp\0image/jpeg\0image/png\0image/gif";

#[inline(never)]
fn ok() -> bool { unsafe { ERR == 0 } }
#[inline(never)]
fn err(c: i32) { unsafe { ERR = c; } }

fn run_entry(ptr: i32, len: i32, is_view: bool) -> i32 {
    if ptr < 0 || len < 0 { return 1; }
    unsafe { ERR = 0; }
    if !parse_request(sl_raw(ptr as usize as *const u8, len as usize)) { return 2; }
    if !load_meta() { return unsafe { ERR }; }
    if is_view { handle_query(); } else { handle_update(); }
    unsafe { ERR }
}

#[inline(never)]
fn handle_update() {
    let ep = current_epoch();
    let caller = caller_sl();
    let m = meta_mut();
    let u = unsafe { &mut *ptr::addr_of_mut!(USR) };

    match find_z(U_METHODS, unsafe { REQ_METH }) {
        0 => {
            if m.initialized || !is_valid_addr(caller) { return err(110); }
            let (title, desc, cats_raw, prev) = (p_t(0), p_ot(1), p_o(2), p_ot(3));
            let (si, pmode, gated, salt) = (p_opt_u32(4, 1), p_opt_u32(5, 0), p_opt_u32(6, 0) != 0, p_ot(7));
            if !ok() { return; }
            if sl_empty(title) || sl_len(title) > 80 || sl_len(desc) > 280 || si == 0 || pmode > 2 || sl_len(salt) > 64 { return err(111); }
            if !sl_empty(prev) && !is_valid_addr(prev) { return err(112); }
            let cats = if sl_empty(trim(cats_raw)) { c_sl(c"General\nDevelopment\nMeta".as_ptr()) } else {
                let s = clean_cats(cats_raw); if !ok() { return; } s
            };
            m.initialized = true; m.archived = false; m.shard_index = si;
            m.owner = caller; m.title = title; m.desc = desc;
            m.cats = cats; m.prev = prev; m.privacy_mode = pmode as u8; m.gated = gated; m.salt = salt;
            if !sl_empty(prev) {
                let p = pol_mut();
                *p = EMPTY_POL;
                p.flags = 4;
                if !save_policy() { return; }
            }
            load_user_into(caller, u); u.role = 2;
            if save_user(u, caller, ep) { emit_ev(c"ForumInit".as_ptr(), title); finish_bool(); }
        }

        1 => {
            if !require_open(caller) { return; }
            let (handle, vault, main_addr, proof_tx) = (p_t(0), p_t(1), p_ot(2), p_ot(3));
            if !ok() { return; }
            if sl_len(vault) < 16 { return err(118); }
            k_pref(b'k', caller);
            let is_upd = k_exists();
            if !enforce_policy(u, ep, if is_upd { 5 } else { 4 }, false) { return; }
            if !save_acct_kv(caller, handle, main_addr, proof_tx, vault, is_upd, false) { return; }
            if sl_empty(u.name) { u.name = handle; }
            if save_user(u, caller, ep) { emit_ev(c"AccountRegistered".as_ptr(), handle); finish_bool(); }
        }

        2 => {
            if !require_open(caller) { return; }
            if !enforce_policy(u, ep, if u.exists { 5 } else { 4 }, false) { return; }
            let (name, bio) = (p_t(0), p_ot(1));
            if !ok() { return; }
            if sl_len(name) > 48 || sl_len(bio) > 200 || has_ctrl_or_zw(name) || has_ctrl_or_zw(bio) { return err(120); }
            if is_reserved_name(name) { return err(121); }
            u.name = name; u.bio = bio;
            if save_user(u, caller, ep) { emit_ev(c"ProfileUpdated".as_ptr(), caller); finish_bool(); }
        }

        3 => {
            if !require_open(caller) { return; }
            k_c(c"ix".as_ptr());
            if k_exists() { return err(259); }
            let (cat, title, body, media) = (p_u32(0), p_t(1), p_t(2), p_ot(3));
            if !ok() || !enforce_policy(u, ep, 0, !sl_empty(media)) { return; }
            if cat >= cat_count() { return err(130); }
            let (mt, mb) = if m.privacy_mode == 1 { (512, 24576) } else { (200, 16384) };
            if sl_empty(title) || sl_len(title) > mt || sl_empty(body) || sl_len(body) > mb { return err(131); }
            if m.privacy_mode == 1 && (!is_e2e_ct(title) || !is_e2e_ct(body)) { return err(133); }
            if !is_valid_media(media) { return err(132); }
            m.thread_count = m.thread_count.saturating_add(1);
            let tid = m.thread_count;
            *thr_mut() = Thread { tid, cat: cat as u16, created: ep, edited: 0, flags: 0, score: 0, tips: 0, replies: 0, author: caller, title, body, media };
            u.posts = u.posts.saturating_add(1); u.last_post = ep;
            if save_thread() && append_cat_index(cat, tid) && save_user(u, caller, ep) && save_meta() {
                w_new(); w_dec(tid as u64); emit_ev(c"ThreadCreated".as_ptr(), w_cur()); write_u64(tid as u64);
            }
        }

        4 => {
            if !require_open(caller) { return; }
            let (tid, parent, body, media) = (p_u32(0), p_u32(1), p_t(2), p_ot(3));
            if !ok() || !enforce_policy(u, ep, 1, !sl_empty(media)) { return; }
            let mb = if m.privacy_mode == 1 { 24576 } else { 16384 };
            if sl_empty(body) || sl_len(body) > mb || !is_valid_media(media) { return err(140); }
            if m.privacy_mode == 1 && !is_e2e_ct(body) { return err(133); }
            if !load_thread(tid) { return err(141); }
            let t = thr_mut();
            if (t.flags & 5) != 0 { return err(142); }
            if parent > t.replies { return err(143); }
            t.replies = t.replies.saturating_add(1);
            let seq = t.replies;
            m.post_count = m.post_count.saturating_add(1);
            let (ext, ibody) = if sl_len(body) > 2048 {
                k_pair(b'b', tid, seq);
                if !k_put_sl(body, true) { return; }
                (2u8, EMPTY)
            } else { (0u8, body) };
            k_pair(b'p', tid, (seq - 1) / REPLY_BUCKET);
            if !w_bucket_start(128 + sl_len(ibody)) { return; }
            w_u32(seq); w_u32(parent); w_u64(ep); w_u64(0); w_u8(ext); w_i32(0); w_u64(0);
            w_bs(caller); w_bs(ibody); w_bs(media);
            u.posts = u.posts.saturating_add(1); u.last_post = ep;
            if k_put_w() && save_thread() && save_user(u, caller, ep) && save_meta() {
                w_new(); w_dec(tid as u64); w_u8(b':'); w_dec(seq as u64);
                emit_ev(c"ReplyCreated".as_ptr(), w_cur()); write_u64(seq as u64);
            }
        }

        5 => {
            if !require_open(caller) { return; }
            let (tt, tid, seq) = (p_u32(0), p_u32(1), p_u32(2));
            let (title, body, media) = (p_ot(3), p_t(4), p_ot(5));
            if !ok() || !enforce_policy(u, ep, 6, !sl_empty(media)) { return; }
            if !is_valid_media(media) { return err(150); }
            let is_mod = u.role >= 1;
            if tt == 0 {
                if !load_thread(tid) { return err(151); }
                let t = thr_mut();
                if !sl_eq(t.author, caller) { return err(152); }
                if (t.flags & 5) != 0 && !is_mod { return err(153); }
                let (mt, mb) = if m.privacy_mode == 1 { (512, 24576) } else { (200, 16384) };
                if sl_empty(body) || sl_len(body) > mb || (!sl_empty(title) && sl_len(title) > mt) { return err(154); }
                if m.privacy_mode == 1 && (!is_e2e_ct(body) || (!sl_empty(title) && !is_e2e_ct(title))) { return err(133); }
                if !sl_empty(title) { t.title = title; }
                t.body = body; t.media = media; t.edited = ep;
                if !save_thread() { return; }
            } else if tt == 1 && seq > 0 {
                let mb = if m.privacy_mode == 1 { 24576 } else { 16384 };
                if sl_empty(body) || sl_len(body) > mb { return err(155); }
                if m.privacy_mode == 1 && !is_e2e_ct(body) { return err(133); }
                if !load_thread(tid) { return err(151); }
                if (thr_mut().flags & 5) != 0 && !is_mod { return err(153); }
                let bucket = (seq - 1) / REPLY_BUCKET;
                let cnt = load_replies_bucket(tid, bucket);
                if cnt < 0 { return; }
                let mut found = false;
                for it in replies_mut(cnt as usize).iter_mut() {
                    if it.seq == seq {
                        if !sl_eq(it.author, caller) { return err(152); }
                        if (it.rflags & 1) != 0 && !is_mod { return err(153); }
                        if sl_len(body) > 2048 {
                            k_pair(b'b', tid, seq);
                            if !k_put_sl(body, true) { return; }
                            it.rflags |= 2; it.body = EMPTY;
                        } else {
                            if (it.rflags & 2) != 0 {
                                k_pair(b'b', tid, seq); k_del_tracked();
                                it.rflags &= !2;
                            }
                            it.body = body;
                        }
                        it.media = media; it.edited = ep; found = true; break;
                    }
                }
                if !found { return err(156); }
                if !save_replies_bucket(tid, bucket, cnt as usize) { return; }
            } else { return err(157); }
            u.last_post = ep;
            if save_user(u, caller, ep) { emit_ev(c"PostEdited".as_ptr(), caller); finish_bool(); }
        }

        6 => do_vote(caller, ep),
        7 => do_tip(caller, ep),

        8 => {
            if !require_open(caller) || !enforce_policy(u, ep, 6, false) { return; }
            let (tt, tid, seq, reason) = (p_u32(0), p_u32(1), p_u32(2), p_t(3));
            if !ok() { return; }
            if sl_empty(reason) || sl_len(reason) > 200 { return err(180); }
            if sl_empty(target_author(tt, tid, seq)) { return; }
            m.flag_count = m.flag_count.saturating_add(1);
            let fid = m.flag_count;
            k_num(b'f', (fid - 1) / FLAG_BUCKET);
            if !w_bucket_start(160 + sl_len(reason)) { return; }
            w_u32(fid); w_u8(0); w_u8(tt as u8); w_u32(tid);
            w_u32(if tt == 0 { 0 } else { seq }); w_u64(ep);
            w_bs(caller); w_bs(reason); w_bs(EMPTY);
            u.last_post = ep;
            if k_put_w() && save_user(u, caller, ep) && save_meta() {
                w_new(); w_dec(fid as u64); emit_ev(c"Flagged".as_ptr(), w_cur()); write_u64(fid as u64);
            }
        }

        9 => do_mod_action(caller, ep),

        10 => {
            if !require_role(caller, 2, false) { return; }
            let (target, role) = (p_b(0), p_u32(1));
            if !ok() { return; }
            if !is_valid_addr(target) || role > 2 || sl_eq(target, m.owner) { return err(201); }
            let tu = unsafe { &mut *ptr::addr_of_mut!(USR2) };
            load_user_into(target, tu);
            if (tu.role >= 2 || role >= 2) && !sl_eq(caller, m.owner) { return err(201); }
            tu.role = role as u8;
            let rb = [b'0' + role as u8];
            if save_user(tu, target, ep) && append_mod_log(ep, c_sl(c"set_role".as_ptr()), target, caller, sl_of(&rb)) { finish_bool(); }
        }

        11 => {
            if !require_role(caller, 1, true) { return; }
            let (target, ban, note) = (p_b(0), p_u32(1) != 0, p_ot(2));
            if !ok() { return; }
            if !is_valid_addr(target) || sl_eq(target, m.owner) || sl_len(note) > 200 { return err(211); }
            let tu = unsafe { &mut *ptr::addr_of_mut!(USR2) };
            load_user_into(target, tu);
            if !sl_eq(caller, m.owner) && u.role <= tu.role { return err(212); }
            tu.banned = ban;
            let act = if ban { c_sl(c"ban".as_ptr()) } else { c_sl(c"unban".as_ptr()) };
            if save_user(tu, target, ep) && append_mod_log(ep, act, target, caller, note) { finish_bool(); }
        }

        12 => {
            if !require_role(caller, 2, false) { return; }
            let (title, desc, cats_raw) = (p_t(0), p_ot(1), p_o(2));
            if !ok() { return; }
            if sl_empty(title) || sl_len(title) > 80 || sl_len(desc) > 280 { return err(221); }
            m.title = title; m.desc = desc;
            if !sl_empty(trim(cats_raw)) {
                let s = clean_cats(cats_raw); if !ok() { return; } m.cats = s;
            }
            emit_ev(c"ConfigUpdated".as_ptr(), title); finish_bool();
        }

        13 => {
            if !require_role(caller, 2, false) { return; }
            let (target, allow) = (p_b(0), p_u32(1) != 0);
            if !ok() { return; }
            if !is_valid_addr(target) { return err(226); }
            k_pref(b'a', target);
            if allow {
                if !k_put_sl(sl_of(&[1u8]), true) { return; }
                let tu = unsafe { &mut *ptr::addr_of_mut!(USR2) };
                load_user_into(target, tu);
                if (!tu.exists || !tu.indexed) && !save_user(tu, target, ep) { return; }
            } else { k_del_tracked(); }
            let act = if allow { c_sl(c"member_add".as_ptr()) } else { c_sl(c"member_del".as_ptr()) };
            if append_mod_log(ep, act, target, caller, EMPTY) { finish_bool(); }
        }

        14 => {
            if !require_owner(caller, false) { return; }
            let (gated, pmode, salt) = (p_u32(0) != 0, p_opt_u32(1, m.privacy_mode as u32), p_ot(2));
            if !ok() { return; }
            if pmode > 2 || sl_len(salt) > 64 { return err(228); }
            m.gated = gated; m.privacy_mode = pmode as u8;
            if !sl_empty(salt) { m.salt = salt; }
            emit_ev(c"GateUpdated".as_ptr(), caller); finish_bool();
        }

        15 => {
            if !require_owner(caller, true) { return; }
            let next = p_t(0);
            if !ok() { return; }
            if !is_valid_addr(next) { return err(231); }
            m.next = next; m.archived = true;
            if save_meta() { emit_ev(c"ShardSealed".as_ptr(), next); write_s(next); }
        }

        16 => {
            if !require_owner(caller, false) { return; }
            let code_b64 = p_t(0);
            if !ok() { return; }
            if sl_len(code_b64) < 16 { return err(241); }
            w_reset(sl_len(code_b64) + 340);
            w_c(c"{\"runtime\":\"wasm_v1\",\"privacy_class\":\"".as_ptr());
            w_c(if m.privacy_mode == 2 {
                c"sealed\",\"browser_mode\":\"native_sealed\",\"resource_mode\":\"sealed_read".as_ptr()
            } else {
                c"public\",\"browser_mode\":\"gateway_allowed\",\"resource_mode\":\"public_resources".as_ptr()
            });
            w_c(c"\",\"code_b64\":\"".as_ptr()); w_s(code_b64);
            w_c(c"\",\"policy_hash\":null,\"members_root\":null,\"export_policy\":null,\"limits\":{\"max_stable_bytes\":\"33554432\",\"max_assets_bytes\":\"33554432\",\"max_inline_value\":\"65536\",\"max_wasm_bytes\":\"33554432\"}}".as_ptr());
            let spec = w_cur();
            let next_id = circle_invoke(c"circle_spawn".as_ptr(), 4, spec, 4, c_sl(c"caller".as_ptr()), 2);
            if !ok() { return; }
            if unsafe { *(ptr::addr_of!(REQ_PTAG) as *const u8).add(7) } != 4 || !is_valid_addr(next_id) { return err(242); }
            emit_ev(c"ShardSpawned".as_ptr(), next_id); write_s(next_id);
        }

        17 => {
            if !require_open(caller) || !enforce_policy(u, ep, 2, true) { return; }
            let (ct, data) = (p_t(0), p_b(1));
            if !ok() { return; }
            let ok_ct = if m.privacy_mode == 1 {
                sl_eq(ct, c_sl(c"application/octet-stream".as_ptr()))
            } else {
                find_z(IMG_CTS, ct) >= 0
            };
            if !ok_ct || sl_empty(data) { return err(245); }
            if sl_len(data) > (eff_media_kb() as usize) * 1000 { return err(258); }
            m.media_count = m.media_count.saturating_add(1);
            let mid = m.media_count;
            w_reset(sl_len(ct) + sl_len(data) + 8); w_bs(ct); w_bs(data);
            k_num(b'x', mid);
            u.last_media = ep;
            if k_put_w() && save_user(u, caller, ep) && save_meta() {
                w_new(); w_c(c"/kv/".as_ptr()); w_dec(mid as u64);
                emit_ev(c"MediaAdded".as_ptr(), w_cur()); write_w();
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
            if save_policy() && append_mod_log(ep, c_sl(c"set_policy".as_ptr()), caller, caller, EMPTY) { finish_bool(); }
        }

        19 => {
            if !require_role(caller, 2, false) { return; }
            let list = p_b(0);
            if !ok() { return; }
            let tu = unsafe { &mut *ptr::addr_of_mut!(USR2) };
            let mut added = 0u64;
            let mut pos = 0;
            while pos <= sl_len(list) {
                let a = trim(next_part(list, &mut pos, b','));
                if !is_valid_addr(a) { continue; }
                load_user_into(a, tu);
                if tu.exists && !tu.indexed { if !save_user(tu, a, ep) { return; } added += 1; }
            }
            if save_meta() { write_u64(added); }
        }

        20 => do_import_user(caller, ep),
        21 => {
            if !require_owner(caller, true) { return; }
            let (to, amt) = (p_b(0), p_i64(1));
            if !ok() { return; }
            if !is_valid_addr(to) || amt <= 0 { return err(171); }
            let amt_s = transfer_oct(to, amt as u64);
            if !sl_empty(amt_s) && append_mod_log(ep, c_sl(c"sweep".as_ptr()), to, caller, amt_s) { finish_bool(); }
        }
        22 => do_index_boards(caller),

        _ => err(99),
    }
}

#[inline(never)]
fn do_import_user(caller: Sl, ep: u64) {
    if !require_owner(caller, false) { return; }
    let (addr, rf, rep, posts) = (p_b(0), p_u32(1), p_opt_i64(2, 0), p_opt_u32(3, 0));
    let (name, bio, handle, packed) = (p_ot(4), p_ot(5), p_ot(6), p_o(7));
    if !ok() { return; }
    let role = (rf & 3) as u8;
    if !is_valid_addr(addr) || role > 2 || sl_len(name) > 48 || sl_len(bio) > 200 { return err(201); }
    let tu = unsafe { &mut *ptr::addr_of_mut!(USR2) };
    load_user_into(addr, tu);
    if !tu.exists {
        tu.exists = true;
        tu.joined = 0;
        let m = meta_mut();
        m.user_count = m.user_count.saturating_add(1);
    }
    if sl_eq(addr, meta_mut().owner) { tu.role = 2; tu.banned = false; } else { tu.role = role; tu.banned = (rf & 4) != 0; }
    tu.rep = rep.clamp(i32::MIN as i64, i32::MAX as i64) as i32;
    tu.posts = posts;
    tu.name = name;
    tu.bio = bio;
    k_pref(b'a', addr);
    if (rf & 8) != 0 {
        if !k_put_sl(sl_of(&[1u8]), true) { return; }
    } else {
        k_del_tracked();
    }
    if !sl_empty(handle) {
        let mut pos = 0;
        let ma = trim(next_part(packed, &mut pos, b'\n'));
        let ptx = trim(next_part(packed, &mut pos, b'\n'));
        let vlt = if pos <= sl_len(packed) { trim(sl_sub(packed, pos, sl_len(packed))) } else { EMPTY };
        if !save_acct_kv(addr, handle, ma, ptx, vlt, true, true) { return; }
    } else {
        k_pref(b'k', addr);
        if r_kv() {
            let old_h = r_bs();
            if r_ok() {
                let old_lh = norm_handle(old_h);
                if !sl_empty(old_lh) {
                    k_pref(b'h', old_lh);
                    let mut ok_o = false;
                    let cur_ow = k_get_sl(&mut ok_o);
                    if ok_o && sl_eq(cur_ow, addr) { k_del_tracked(); }
                }
            }
            k_pref(b'k', addr);
            k_del_tracked();
        }
    }
    if save_user(tu, addr, ep) { finish_bool(); }
}

#[inline(never)]
fn do_index_boards(caller: Sl) {
    if !require_role(caller, 2, false) { return; }
    let m = meta_mut();
    let start_tid = p_opt_u32(0, 1).max(1);
    let count = p_opt_u32(1, m.thread_count);
    let snap_max: u32;
    if start_tid <= 1 {
        let mut c = 0u32;
        while c < 16 {
            let prev = cat_index_count(c);
            let bc = (prev + CAT_BUCKET - 1) / CAT_BUCKET;
            let mut b = 0u32;
            while b < bc { k_pair(b'c', c, b); k_del_tracked(); b += 1; }
            k_num(b'C', c); k_del_tracked();
            c += 1;
        }
        snap_max = m.thread_count;
    } else {
        k_c(c"ix".as_ptr());
        if !r_kv() { return err(259); }
        let sm = r_u32();
        let next_expected = r_u32();
        if !r_ok() || start_tid != next_expected { return err(259); }
        snap_max = sm;
    }
    let end_tid = start_tid.saturating_add(count).saturating_sub(1).min(snap_max);
    let mut added = 0u64;
    let mut tid = start_tid;
    while tid <= end_tid {
        if load_thread(tid) {
            if !append_cat_index(thr_mut().cat as u32, tid) { return; }
            added += 1;
        }
        tid += 1;
    }
    k_c(c"ix".as_ptr());
    if end_tid < snap_max {
        w_new(); w_u32(snap_max); w_u32(end_tid + 1);
        if !k_put_w() { return; }
    } else {
        k_del_tracked();
    }
    if save_meta() { write_u64(added); }
}

#[inline(never)]
fn rewrite_vote_list(actor: Sl, new_val: i8, append: bool, out_prev: &mut i8, out_found: &mut bool) -> i32 {
    let mut new_cnt: u16 = 0;
    *out_found = false;
    w_new(); w_u16(0);
    if r_kv() {
        let cnt = r_u16() as usize;
        if !r_ok() { err(62); return -1; }
        for _ in 0..cnt {
            let (a, v) = (r_bs(), r_u8());
            if !r_ok() { err(62); return -1; }
            if sl_eq(a, actor) {
                *out_prev = v as i8; *out_found = true;
                if new_val != 0 { w_bs(a); w_u8(new_val as u8); new_cnt += 1; }
            } else { w_bs(a); w_u8(v); new_cnt += 1; }
        }
    }
    if append && !*out_found && new_val != 0 {
        if new_cnt >= MAX_VOTERS_BUCKET { err(166); return -1; }
        w_bs(actor); w_u8(new_val as u8); new_cnt += 1;
    }
    new_cnt as i32
}

#[inline(never)]
fn put_or_del_vote_list(cnt: i32) -> bool {
    if cnt == 0 { k_del_tracked(); true } else {
        unsafe { ptr::write_unaligned(W_PTR as *mut u16, cnt as u16); }
        k_put_w()
    }
}

#[inline(never)]
fn lookup_vote_in_k(addr: Sl) -> i32 {
    if !r_kv() { return -2; }
    let cnt = r_u16();
    if !r_ok() { return -2; }
    for _ in 0..cnt {
        let (a, v) = (r_bs(), r_u8());
        if !r_ok() { break; }
        if sl_eq(a, addr) { return (v as i8) as i32; }
    }
    -2
}

#[inline(never)]
fn do_vote(actor: Sl, ep: u64) {
    let u = unsafe { &mut *ptr::addr_of_mut!(USR) };
    if !require_open(actor) || !enforce_policy(u, ep, 3, false) { return; }
    let (tt, tid, seq, delta) = (p_u32(0), p_u32(1), p_u32(2), p_i64(3));
    if !ok() { return; }
    if delta < -1 || delta > 1 { return err(160); }
    let author = target_author(tt, tid, seq);
    if sl_empty(author) { return; }
    if sl_eq(author, actor) { return err(165); }

    let new_val = delta as i8;
    let ttype = tt as u8;
    let use_seq = if ttype == 0 { 0 } else { seq };
    let mut prev: i8 = 0;
    let mut leg_found = false;

    k_vote_legacy(ttype, tid, use_seq);
    let leg_cnt = rewrite_vote_list(actor, 0, false, &mut prev, &mut leg_found);
    if leg_cnt < 0 { return; }
    if leg_found && !put_or_del_vote_list(leg_cnt) { return; }

    let hb = voter_bucket(actor);
    k_vote_b(ttype, tid, use_seq, hb);
    let mut sh_found = false;
    let new_cnt = rewrite_vote_list(actor, new_val, true, &mut prev, &mut sh_found);
    if new_cnt < 0 { return; }
    let diff = (new_val as i32) - (prev as i32);
    if leg_found || diff != 0 {
        k_vote_b(ttype, tid, use_seq, hb);
        if !put_or_del_vote_list(new_cnt) { return; }
        if diff != 0 {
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
            emit_ev(c"Voted".as_ptr(), author);
        }
        if !save_meta() { return; }
    }
    write_i64(diff as i64);
}

#[inline(never)]
fn do_tip(actor: Sl, ep: u64) {
    let sender = unsafe { &mut *ptr::addr_of_mut!(USR) };
    if !require_open(actor) || !enforce_policy(sender, ep, 5, false) { return; }
    let (tt, tid, seq) = (p_u32(0), p_u32(1), p_u32(2));
    if !ok() { return; }
    let v_s = circle_invoke(c"call_value".as_ptr(), 0, EMPTY, 0, EMPTY, 0);
    if !ok() { return; }
    if unsafe { *(ptr::addr_of!(REQ_PTAG) as *const u8).add(7) } != 3 { return err(170); }
    let v_i64 = parse_i64_err(v_s);
    if !ok() || v_i64 <= 0 { return err(171); }
    let amount = v_i64 as u64;

    let mut r_bucket: u32 = 0;
    let mut r_cnt: usize = 0;
    let mut r_idx: usize = 0;
    let recipient: Sl = if tt == 0 {
        if !load_thread(tid) { return err(172); }
        let t = thr_mut();
        if sl_eq(t.author, actor) { return err(173); }
        if t.tips.checked_add(amount).is_none() { return err(178); }
        t.author
    } else if tt == 1 && seq > 0 {
        r_bucket = (seq - 1) / REPLY_BUCKET;
        let cnt = load_replies_bucket(tid, r_bucket);
        if cnt < 0 { return; }
        r_cnt = cnt as usize;
        let mut rec: Sl = EMPTY;
        for (i, it) in replies_slice(r_cnt).iter().enumerate() {
            if it.seq == seq {
                if sl_eq(it.author, actor) { return err(173); }
                if it.tips.checked_add(amount).is_none() { return err(178); }
                rec = it.author; r_idx = i; break;
            }
        }
        if sl_empty(rec) { return err(175); }
        rec
    } else { return err(176); };

    let ru = unsafe { &mut *ptr::addr_of_mut!(USR2) };
    load_user_into(recipient, ru);
    let Some(new_in) = ru.tips_in.checked_add(amount) else { return err(178); };
    let Some(new_out) = sender.tips_out.checked_add(amount) else { return err(178); };

    let amt_s = transfer_oct(recipient, amount);
    if sl_empty(amt_s) { return; }

    if tt == 0 {
        thr_mut().tips += amount;
        if !save_thread() { return; }
    } else {
        unsafe { (*(ptr::addr_of_mut!(REPLIES) as *mut Reply).add(r_idx)).tips += amount; }
        if !save_replies_bucket(tid, r_bucket, r_cnt) { return; }
    }
    ru.tips_in = new_in;
    sender.tips_out = new_out;
    if save_user(ru, recipient, ep) && save_user(sender, actor, ep) && save_meta() {
        w_new(); w_s(recipient); w_u8(b':'); w_s(amt_s);
        emit_ev(c"Tipped".as_ptr(), w_cur()); write_u64(amount);
    }
}

#[inline(never)]
fn do_mod_action(caller: Sl, ep: u64) {
    let (action, a1, a2, note) = (p_b(0), p_u32(1), p_opt_u32(2, 0), p_ot(3));
    if !ok() { return; }
    let aid = find_z(MOD_ACTS, action);
    if aid < 0 { return err(196); }
    if !require_role(caller, 1, aid >= 4) { return; }
    if sl_len(note) > 200 { return err(191); }
    w_new(); w_dec(a1 as u64);
    if a2 > 0 { w_u8(b':'); w_dec(a2 as u64); }
    let target = w_cur();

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
            let pp = pins.as_mut_ptr();
            let t = thr_mut();
            if aid == 2 {
                t.flags |= 2;
                let mut has = false; let mut i = 0;
                while i < cnt { if unsafe { *pp.add(i) } == a1 { has = true; break; } i += 1; }
                if !has { if cnt >= 16 { return err(193); } unsafe { *pp.add(cnt) = a1; } cnt += 1; }
            } else {
                t.flags &= !2;
                let mut w = 0; let mut i = 0;
                while i < cnt {
                    let v = unsafe { *pp.add(i) };
                    if v != a1 { unsafe { *pp.add(w) = v; } w += 1; }
                    i += 1;
                }
                cnt = w;
            }
            w_new(); w_u16(cnt as u16);
            let mut i = 0;
            while i < cnt { w_u32(unsafe { *pp.add(i) }); i += 1; }
            k_c(c"pins".as_ptr());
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
                for it in replies_mut(cnt as usize).iter_mut() {
                    if it.seq == a2 {
                        if hide { it.rflags |= 1; } else { it.rflags &= !1; }
                        found = true; break;
                    }
                }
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
                    (r_u32(), r_u8(), r_u8(), r_u32(), r_u32(), r_u64(), r_bs(), r_bs(), r_bs());
                if !r_ok() { return err(195); }
                if fid == a1 { st = if aid == 6 { 1 } else { 2 }; resv = caller; found = true; }
                w_u32(fid); w_u8(st); w_u8(tt); w_u32(tid); w_u32(seq);
                w_u64(fep); w_bs(rep); w_bs(reas); w_bs(resv);
            }
            if !found || !k_put_w() { return err(195); }
        }
    }
    if append_mod_log(ep, action, target, caller, note) { finish_bool(); }
}

#[inline(never)]
fn handle_query() {
    let m = meta_mut();
    match find_z(Q_METHODS, unsafe { REQ_METH }) {
        0 => {
            load_policy();
            let p = pol_mut();
            w_jopen();
            w_js(c"version".as_ptr(), c_sl(c"forum-wasm/2.10".as_ptr()));
            w_jb(c"initialized".as_ptr(), m.initialized); w_jb(c"archived".as_ptr(), m.archived);
            w_j32(c"shard_index".as_ptr(), m.shard_index);
            w_js(c"owner".as_ptr(), m.owner); w_js(c"title".as_ptr(), m.title); w_js(c"description".as_ptr(), m.desc);
            w_jk(c"categories".as_ptr()); w_u8(b'[');
            let mut pos = 0; let mut first = true;
            while pos <= sl_len(m.cats) {
                let c = next_part(m.cats, &mut pos, b'\n');
                if sl_empty(c) { continue; }
                if !first { w_u8(b','); } first = false; w_jstr(c);
            }
            w_u8(b']');
            w_js(c"prev_circle".as_ptr(), m.prev); w_js(c"next_circle".as_ptr(), m.next);
            w_j32(c"thread_count".as_ptr(), m.thread_count); w_j32(c"post_count".as_ptr(), m.post_count);
            w_j32(c"flag_count".as_ptr(), m.flag_count); w_j32(c"mod_count".as_ptr(), m.mod_count);
            w_j32(c"user_count".as_ptr(), m.user_count); w_j32(c"indexed_users".as_ptr(), user_index_count());
            w_j32(c"kv_entries".as_ptr(), m.kv_entries); w_ju(c"kv_bytes".as_ptr(), m.kv_bytes);
            w_j32(c"privacy_mode".as_ptr(), m.privacy_mode as u32); w_jb(c"gated".as_ptr(), m.gated);
            w_js(c"salt".as_ptr(), m.salt); w_j32(c"media_count".as_ptr(), m.media_count);
            w_j32(c"reg_cooldown".as_ptr(), p.reg_cd); w_j32(c"post_cooldown".as_ptr(), p.post_cd);
            w_ji(c"min_rep_topic".as_ptr(), p.min_rep_topic); w_ji(c"min_rep_media".as_ptr(), p.min_rep_media);
            w_ji(c"min_rep_vote".as_ptr(), p.min_rep_vote);
            w_jb(c"media_enabled".as_ptr(), (p.flags & 1) == 0); w_jb(c"reg_paused".as_ptr(), (p.flags & 2) != 0);
            w_jb(c"read_only".as_ptr(), (p.flags & 4) != 0); w_j32(c"max_media_kb".as_ptr(), eff_media_kb() as u32);
            w_ju(c"epoch".as_ptr(), current_epoch()); w_jclose();
        }

        1 => {
            let addr = p_b(0); if !ok() { return; }
            let u = unsafe { &mut *ptr::addr_of_mut!(USR) };
            load_user_into(addr, u);
            write_bool(is_member_allowed(addr, u.role));
        }

        2 => {
            let q = p_t(0); if !ok() { return; }
            let mut ok_p = is_valid_addr(q);
            let poster = if ok_p { q } else {
                let lh = norm_handle(q);
                if !sl_empty(lh) { k_pref(b'h', lh); k_get_sl(&mut ok_p) } else { EMPTY }
            };
            if ok_p {
                k_pref(b'k', poster);
                if r_kv() {
                    let (handle, main_addr, proof_tx, vault) = (r_bs(), r_bs(), r_bs(), r_bs());
                    w_jopen();
                    w_jb(c"exists".as_ptr(), true); w_js(c"poster".as_ptr(), poster); w_js(c"handle".as_ptr(), handle);
                    w_js(c"main_addr".as_ptr(), main_addr); w_js(c"proof_tx".as_ptr(), proof_tx); w_js(c"vault".as_ptr(), vault);
                    w_jclose(); return;
                }
            }
            write_s(c_sl(c"{\"exists\":false}".as_ptr()));
        }

        3 => {
            let tid = p_u32(0); if !ok() { return; }
            if !load_thread(tid) { write_s(c_sl(c"null".as_ptr())); return; }
            w_new(); w_thread_json(false, false); write_w();
        }

        4 => query_threads(),

        5 => {
            let tid = p_u32(0); if !ok() { return; }
            let (offset, limit) = (p_opt_u32(1, 0), p_opt_u32(2, 50).clamp(1, 50));
            let total = if load_thread(tid) { thr_mut().replies } else { 0 };
            w_jopen();
            w_j32(c"tid".as_ptr(), tid); w_j32(c"total".as_ptr(), total);
            w_j32(c"offset".as_ptr(), offset); w_j32(c"limit".as_ptr(), limit);
            w_jk(c"replies".as_ptr()); w_u8(b'[');
            let mut next_off: u32 = 0;
            if total > 0 && offset < total {
                let first_seq = offset + 1;
                let last_seq = offset.saturating_add(limit).min(total);
                let mut first = true; let mut emitted: u32 = 0;
                let mut b = (first_seq - 1) / REPLY_BUCKET;
                let b_end = (last_seq - 1) / REPLY_BUCKET;
                'outer: while b <= b_end {
                    let cnt = load_replies_bucket(tid, b);
                    if cnt < 0 { break; }
                    for it in replies_slice(cnt as usize) {
                        if it.seq >= first_seq && it.seq <= last_seq {
                            if emitted > 0 && unsafe { W_LEN } >= 24576 {
                                next_off = offset.saturating_add(emitted);
                                break 'outer;
                            }
                            if !first { w_u8(b','); } first = false;
                            w_reply_json(tid, it); emitted += 1;
                        }
                    }
                    b += 1;
                }
                if next_off == 0 && offset.saturating_add(emitted) < total {
                    next_off = offset.saturating_add(emitted);
                }
            }
            w_u8(b']'); w_j32(c"next_offset".as_ptr(), next_off); w_jclose();
        }

        6 => {
            let addr = p_b(0); if !ok() { return; }
            let u = unsafe { &mut *ptr::addr_of_mut!(USR) };
            load_user_into(addr, u);
            w_new(); w_user_json(addr, u); write_w();
        }

        7 => {
            let (tt, tid, seq, addr) = (p_u32(0), p_u32(1), p_u32(2), p_b(3));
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

        8 => query_bucket_log(m.flag_count, FLAG_BUCKET, b'f', c"flags".as_ptr(), true),
        9 => query_bucket_log(m.mod_count, MOD_BUCKET, b'l', c"logs".as_ptr(), false),

        10 => {
            let mid = p_u32(0); if !ok() { return; }
            k_num(b'x', mid);
            if !r_kv() { write_s(EMPTY); return; }
            let (ct, data) = (r_bs(), r_bs());
            if !r_ok() { write_s(EMPTY); return; }
            w_reset(sl_len(ct) + sl_len(data) + 2); w_s(ct); w_u8(b'\n'); w_s(data); write_w();
        }

        11 => {
            let (page, limit) = (p_opt_u32(0, 1).max(1), p_opt_u32(1, 50).clamp(1, 50));
            let total = user_index_count();
            let offset = (page - 1).checked_mul(limit);
            w_jopen();
            w_j32(c"total".as_ptr(), total); w_j32(c"page".as_ptr(), page); w_j32(c"limit".as_ptr(), limit);
            w_jk(c"users".as_ptr()); w_u8(b'[');
            if let Some(off) = offset {
                if total > 0 && off < total {
                    let high = total - 1 - off;
                    let low = high.saturating_sub(limit - 1);
                    let mut first = true;
                    let mut cur_b = u32::MAX;
                    let mut cur_raw = EMPTY;
                    let u = unsafe { &mut *ptr::addr_of_mut!(USR) };
                    let mut idx = high;
                    loop {
                        let b = idx / USER_BUCKET;
                        if b != cur_b { cur_b = b; k_num(b'U', b); let mut ok_k = false; cur_raw = k_get_sl(&mut ok_k); }
                        let slot = (idx % USER_BUCKET) as usize * 47;
                        if slot + 47 <= sl_len(cur_raw) {
                            let addr = sl_sub(cur_raw, slot, slot + 47);
                            load_user_into(addr, u);
                            if !first { w_u8(b','); } first = false; w_user_json(addr, u);
                        }
                        if idx == low { break; }
                        idx -= 1;
                    }
                }
            }
            w_jarr_end();
        }

        12 => query_boards(),

        _ => err(98),
    }
}

#[derive(Clone, Copy)]
struct Rank {
    epoch: u64, tid: u32, pin: u16, cat: u16,
}

const EMPTY_RANK: Rank = Rank { epoch: 0, tid: 0, pin: 0, cat: 0 };

#[inline(never)]
fn last_activity(t: &Thread) -> (u64, Sl, u32) {
    let mut end = t.replies;
    while end > 0 {
        let b = (end - 1) / REPLY_BUCKET;
        let n = load_replies_bucket(t.tid, b);
        if n < 0 { break; }
        for r in replies_slice(n as usize).iter().rev() {
            if (r.rflags & 1) == 0 && r.seq <= end { return (r.created, r.author, r.seq); }
        }
        end = b * REPLY_BUCKET;
    }
    (t.created, t.author, 0)
}

#[inline(never)]
fn newer(a: &Rank, b: &Rank) -> bool {
    if a.pin != b.pin { return a.pin > b.pin; }
    if a.epoch != b.epoch { return a.epoch > b.epoch; }
    if a.tid != b.tid { return a.tid > b.tid; }
    a.cat < b.cat
}

#[inline(never)]
fn sift(rows: &mut [Rank], mut i: usize) {
    while i < rows.len() / 2 {
        let mut j = 2 * i + 1;
        if j + 1 < rows.len() && newer(&rows[j + 1], &rows[j]) { j += 1; }
        if !newer(&rows[j], &rows[i]) { break; }
        rows.swap(i, j);
        i = j;
    }
}

#[inline(never)]
fn heap(rows: &mut [Rank]) {
    for i in (0..rows.len() / 2).rev() { sift(rows, i); }
}

#[inline(never)]
fn pop(rows: &mut [Rank]) -> Rank {
    let last = rows.len() - 1;
    let top = rows[0];
    rows[0] = rows[last];
    sift(&mut rows[..last], 0);
    top
}

#[inline(never)]
fn ranked(cat: i64, total: u32, board: bool) -> &'static mut [Rank] {
    let mut pins = [0u32; 16];
    let pcnt = if board { 0 } else { load_pins(&mut pins) };
    let cap = if board { 1 } else { total as usize };
    let rows = bump_alloc(cap.checked_mul(core::mem::size_of::<Rank>()).unwrap()) as *mut Rank;
    let mut count = 0;
    let mut bucket = EMPTY;
    for i in 0..total {
        let tid = if cat < 0 { i + 1 } else {
            if i % CAT_BUCKET == 0 {
                k_pair(b'c', cat as u32, i / CAT_BUCKET);
                let mut found = false;
                bucket = k_get_sl(&mut found);
            }
            let off = (i % CAT_BUCKET) as usize * 4;
            if off + 4 > sl_len(bucket) { continue; }
            unsafe { ptr::read_unaligned(sl_ptr(bucket).add(off) as *const u32) }
        };
        let mark = unsafe { HEAP_POS };
        if load_thread(tid) {
            let t = thr_mut();
            let mut pin = 0;
            if t.flags & 2 != 0 {
                for j in 0..pcnt { if pins[j] == tid { pin = j as u16 + 1; } }
            }
            let r = Rank { epoch: last_activity(t).0, tid, pin, cat: t.cat };
            if !board || count == 0 {
                unsafe { rows.add(count).write(r); }
                count += 1;
            } else if newer(&r, unsafe { &*rows }) {
                unsafe { rows.write(r); }
            }
        }
        unsafe { HEAP_POS = mark; }
    }
    let out = unsafe { slice::from_raw_parts_mut(rows, count) };
    heap(out);
    out
}

#[inline(never)]
fn query_threads() {
    let m = meta_mut();
    let (cat, page, limit) = (p_opt_i64(0, -1), p_opt_u32(1, 1).max(1), p_opt_u32(2, 20).clamp(1, 25));
    let total = if cat < 0 { m.thread_count } else { cat_index_count(cat as u32) };
    w_jopen();
    w_j32(c"shard_index".as_ptr(), m.shard_index); w_j32(c"total".as_ptr(), total);
    w_j32(c"page".as_ptr(), page); w_j32(c"limit".as_ptr(), limit);
    w_jk(c"threads".as_ptr()); w_u8(b'[');
    let start = (page - 1).saturating_mul(limit);
    if start < total {
        let rows = ranked(cat, total, false);
        let mut first = true;
        for i in 0..rows.len().min(start.saturating_add(limit) as usize) {
            let n = rows.len() - i;
            let item = pop(&mut rows[..n]);
            if i >= start as usize && load_thread(item.tid) {
                if !first { w_u8(b','); }
                first = false; w_thread_json(true, false);
            }
        }
    }
    w_jarr_end();
}

#[inline(never)]
fn query_boards() {
    let m = meta_mut();
    let mut names = [EMPTY; 16];
    let mut counts = [0; 16];
    let mut boards = [EMPTY_RANK; 16];
    let mut pos = 0; let mut n = 0;
    while pos <= sl_len(m.cats) && n < 16 {
        let name = next_part(m.cats, &mut pos, b'\n');
        if sl_empty(name) { continue; }
        names[n] = name;
        counts[n] = cat_index_count(n as u32);
        let top = ranked(n as i64, counts[n], true);
        if !top.is_empty() { boards[n] = top[0]; }
        boards[n].cat = n as u16;
        n += 1;
    }
    heap(&mut boards[..n]);
    w_jopen();
    w_j32(c"shard_index".as_ptr(), m.shard_index);
    w_jk(c"boards".as_ptr()); w_u8(b'[');
    for i in 0..n {
        if i > 0 { w_u8(b','); }
        let row = pop(&mut boards[..n - i]);
        let ci = row.cat as usize;
        w_u8(b'{');
        w_j32(c"cat".as_ptr(), ci as u32); w_js(c"name".as_ptr(), names[ci]); w_j32(c"count".as_ptr(), counts[ci]);
        w_jk(c"latest".as_ptr());
        if row.tid > 0 && load_thread(row.tid) { w_thread_json(true, true); }
        else { w_c(c"null".as_ptr()); }
        w_u8(b'}');
    }
    w_jarr_end();
}

#[inline(never)]
fn query_bucket_log(total: u32, bsz: u32, pref: u8, field: *const i8, is_flag: bool) {
    let (offset, limit) = (p_opt_u32(0, 0), p_opt_u32(1, 30).clamp(1, 50));
    w_jopen(); w_j32(c"total".as_ptr(), total); w_jk(field); w_u8(b'[');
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
                    let mut got = 0; let mut k = 0;
                    while k < cnt {
                        let start_i = unsafe { R_I };
                        let id = r_u32();
                        if is_flag {
                            let _ = (r_u8(), r_u8(), r_u32(), r_u32(), r_u64(), r_bs(), r_bs(), r_bs());
                        } else {
                            let _ = (r_u64(), r_bs(), r_bs(), r_bs(), r_bs());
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
                                (r_u8(), r_u8(), r_u32(), r_u32(), r_u64(), r_bs(), r_bs(), r_bs());
                            w_j32(c"fid".as_ptr(), id); w_j32(c"status".as_ptr(), st as u32); w_j32(c"tt".as_ptr(), tt as u32);
                            w_j32(c"tid".as_ptr(), tid); w_j32(c"seq".as_ptr(), seq); w_ju(c"epoch".as_ptr(), fep);
                            w_js(c"reporter".as_ptr(), rep); w_js(c"reason".as_ptr(), reas); w_js(c"resolver".as_ptr(), resv);
                        } else {
                            let (mep, act, tgt, actor, note) = (r_u64(), r_bs(), r_bs(), r_bs(), r_bs());
                            w_j32(c"mid".as_ptr(), id); w_ju(c"epoch".as_ptr(), mep); w_js(c"action".as_ptr(), act);
                            w_js(c"target".as_ptr(), tgt); w_js(c"actor".as_ptr(), actor); w_js(c"note".as_ptr(), note);
                        }
                        w_u8(b'}');
                    }
                }
            }
            if b == b_low { break; }
            b -= 1;
        }
    }
    w_jarr_end();
}
