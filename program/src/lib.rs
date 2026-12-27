#![no_std]

use core::cell::UnsafeCell;
use core::ptr;
use core::slice;

const REQ_MAGIC: &[u8; 5] = b"OCWR1";
const RES_MAGIC: &[u8; 5] = b"OCWS1";
const REPLY_BUCKET: u32 = 16;
const FLAG_BUCKET: u32 = 32;
const MOD_BUCKET: u32 = 32;
const MAX_VOTERS: usize = 1000;

const MANIFEST: &[u8] = concat!(
    r#"{"methods":["#,
    r#"{"name":"get_meta","view":true},"#,
    r#"{"name":"get_threads","view":true},"#,
    r#"{"name":"get_thread","view":true},"#,
    r#"{"name":"get_replies","view":true},"#,
    r#"{"name":"get_user","view":true},"#,
    r#"{"name":"get_vote","view":true},"#,
    r#"{"name":"get_flags","view":true},"#,
    r#"{"name":"get_mod_log","view":true},"#,
    r#"{"name":"get_delegate","view":true},"#,
    r#"{"name":"get_member","view":true},"#,
    r#"{"name":"get_account","view":true},"#,
    r#"{"name":"get_media","view":true},"#,
    r#"{"name":"init","view":false},"#,
    r#"{"name":"set_profile","view":false},"#,
    r#"{"name":"register_account","view":false},"#,
    r#"{"name":"put_media","view":false},"#,
    r#"{"name":"link_poster","view":false},"#,
    r#"{"name":"unlink_poster","view":false},"#,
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

struct Heap {
    pos: UnsafeCell<usize>,
    end: UnsafeCell<usize>,
}

unsafe impl Sync for Heap {}

static HEAP: Heap = Heap {
    pos: UnsafeCell::new(0),
    end: UnsafeCell::new(0),
};

fn bump_alloc(size: usize) -> *mut u8 {
    unsafe {
        let mut cur = *HEAP.pos.get();
        let mut cap = *HEAP.end.get();
        if cap == 0 {
            cur = core::arch::wasm32::memory_size(0) * 65536;
            cap = cur;
        }
        let start = (cur + 7) & !7;
        let need_size = if size == 0 { 1 } else { size };
        let next = match start.checked_add(need_size) {
            Some(v) => v,
            None => core::arch::wasm32::unreachable(),
        };
        if next > cap {
            let pages = (next - cap + 65535) / 65536;
            let prev = core::arch::wasm32::memory_grow(0, pages);
            if prev == usize::MAX {
                core::arch::wasm32::unreachable();
            }
            cap = (prev + pages) * 65536;
            *HEAP.end.get() = cap;
        }
        *HEAP.pos.get() = next;
        start as *mut u8
    }
}

#[panic_handler]
fn panic(_: &core::panic::PanicInfo) -> ! {
    core::arch::wasm32::unreachable()
}

#[no_mangle]
pub extern "C" fn octra_alloc(len: i32) -> i32 {
    if len < 0 {
        return -1;
    }
    bump_alloc(len as usize) as usize as i32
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
pub extern "C" fn octra_query(ptr: i32, len: i32) -> i32 {
    run_entry(ptr, len, true)
}

#[no_mangle]
pub extern "C" fn octra_update(ptr: i32, len: i32) -> i32 {
    run_entry(ptr, len, false)
}

struct Buf {
    ptr: *mut u8,
    len: usize,
    cap: usize,
}

impl Buf {
    #[inline(never)]
    fn with_cap(cap: usize) -> Self {
        let p = bump_alloc(cap);
        Self { ptr: p, len: 0, cap }
    }

    #[inline(never)]
    fn reserve(&mut self, add: usize) {
        let need = self.len + add;
        if need <= self.cap {
            return;
        }
        let mut ncap = if self.cap == 0 { 64 } else { self.cap * 2 };
        while ncap < need {
            ncap *= 2;
        }
        let np = bump_alloc(ncap);
        if self.len > 0 {
            unsafe { ptr::copy_nonoverlapping(self.ptr, np, self.len); }
        }
        self.ptr = np;
        self.cap = ncap;
    }

    #[inline(never)]
    fn push(&mut self, v: u8) {
        self.reserve(1);
        unsafe { *self.ptr.add(self.len) = v; }
        self.len += 1;
    }

    #[inline(never)]
    fn ext(&mut self, s: &[u8]) {
        if s.is_empty() { return; }
        self.reserve(s.len());
        unsafe { ptr::copy_nonoverlapping(s.as_ptr(), self.ptr.add(self.len), s.len()); }
        self.len += s.len();
    }

    fn as_slice(&self) -> &[u8] {
        if self.len == 0 { &[] } else { unsafe { slice::from_raw_parts(self.ptr, self.len) } }
    }

    fn u8(&mut self, v: u8) { self.push(v); }
    #[inline(never)]
    fn u16(&mut self, v: u16) { self.ext(&v.to_le_bytes()); }
    #[inline(never)]
    fn u32(&mut self, v: u32) { self.ext(&v.to_le_bytes()); }
    fn i32(&mut self, v: i32) { self.u32(v as u32); }
    #[inline(never)]
    fn u64(&mut self, v: u64) { self.ext(&v.to_le_bytes()); }
    #[inline(never)]
    fn bstr(&mut self, s: &[u8]) {
        let n = if s.len() > 65535 { 65535 } else { s.len() };
        self.u16(n as u16);
        self.ext(&s[..n]);
    }
    #[inline(never)]
    fn dec_u64(&mut self, mut v: u64) {
        if v == 0 { self.push(b'0'); return; }
        let mut t = [0u8; 20];
        let mut i = 20;
        while v > 0 {
            i -= 1;
            t[i] = b'0' + (v % 10) as u8;
            v /= 10;
        }
        self.ext(&t[i..]);
    }
    #[inline(never)]
    fn dec_i64(&mut self, v: i64) {
        if v < 0 {
            self.push(b'-');
            self.dec_u64(v.unsigned_abs());
        } else {
            self.dec_u64(v as u64);
        }
    }
    #[inline(never)]
    fn jstr(&mut self, s: &[u8]) {
        self.push(b'"');
        for &b in s {
            match b {
                b'"' => self.ext(b"\\\""),
                b'\\' => self.ext(b"\\\\"),
                b'\n' => self.ext(b"\\n"),
                b'\r' => self.ext(b"\\r"),
                b'\t' => self.ext(b"\\t"),
                0x00..=0x1f => {
                    self.ext(b"\\u00");
                    let hi = b >> 4;
                    let lo = b & 0xf;
                    self.push(if hi < 10 { b'0' + hi } else { b'a' + hi - 10 });
                    self.push(if lo < 10 { b'0' + lo } else { b'a' + lo - 10 });
                }
                _ => self.push(b),
            }
        }
        self.push(b'"');
    }
    #[inline(never)]
    fn ju(&mut self, k: &[u8], v: u64) { self.ext(k); self.dec_u64(v); }
    #[inline(never)]
    fn ji(&mut self, k: &[u8], v: i64) { self.ext(k); self.dec_i64(v); }
    #[inline(never)]
    fn js(&mut self, k: &[u8], v: &[u8]) { self.ext(k); self.jstr(v); }
    #[inline(never)]
    fn jb(&mut self, k: &[u8], v: bool) { self.ext(k); self.ext(if v { b"true" } else { b"false" }); }
}

struct BinR<'a> {
    b: &'a [u8],
    i: usize,
    ok: bool,
}

impl<'a> BinR<'a> {
    fn new(b: &'a [u8]) -> Self { Self { b, i: 0, ok: true } }
    #[inline(never)]
    fn take(&mut self, n: usize) -> &'a [u8] {
        if !self.ok || self.i + n > self.b.len() { self.ok = false; return &[]; }
        let s = &self.b[self.i..self.i + n];
        self.i += n;
        s
    }
    #[inline(never)]
    fn u8(&mut self) -> u8 { let s = self.take(1); if s.is_empty() { 0 } else { s[0] } }
    #[inline(never)]
    fn u16(&mut self) -> u16 { let s = self.take(2); if s.len() < 2 { 0 } else { u16::from_le_bytes([s[0], s[1]]) } }
    #[inline(never)]
    fn u32(&mut self) -> u32 { let s = self.take(4); if s.len() < 4 { 0 } else { u32::from_le_bytes([s[0], s[1], s[2], s[3]]) } }
    fn i32(&mut self) -> i32 { self.u32() as i32 }
    #[inline(never)]
    fn u64(&mut self) -> u64 {
        let s = self.take(8);
        if s.len() < 8 { return 0; }
        let mut a = [0u8; 8];
        a.copy_from_slice(s);
        u64::from_le_bytes(a)
    }
    #[inline(never)]
    fn bstr(&mut self) -> &'a [u8] {
        let n = self.u16() as usize;
        self.take(n)
    }
}

#[inline(never)]
fn find_method(list: &[&[u8]], m: &[u8]) -> Option<usize> {
    for (i, &name) in list.iter().enumerate() {
        if name == m { return Some(i); }
    }
    None
}

#[derive(Copy, Clone)]
struct Param<'a> {
    tag: u8,
    data: &'a [u8],
}

struct Request<'a> {
    method: &'a [u8],
    params: [Param<'a>; 8],
    pcnt: usize,
}

fn parse_request<'a>(raw: &'a [u8]) -> Option<Request<'a>> {
    if raw.len() < 9 || &raw[..5] != REQ_MAGIC {
        return None;
    }
    let mlen = u16::from_be_bytes([raw[5], raw[6]]) as usize;
    let mut off = 7;
    if off + mlen + 2 > raw.len() { return None; }
    let method = &raw[off..off + mlen];
    off += mlen;
    let pcnt = u16::from_be_bytes([raw[off], raw[off + 1]]) as usize;
    off += 2;
    if pcnt > 8 { return None; }
    let mut params = [Param { tag: 0, data: &[] }; 8];
    for i in 0..pcnt {
        if off + 5 > raw.len() { return None; }
        let tag = raw[off];
        let plen = u32::from_be_bytes([raw[off + 1], raw[off + 2], raw[off + 3], raw[off + 4]]) as usize;
        off += 5;
        if off + plen > raw.len() { return None; }
        params[i] = Param { tag, data: &raw[off..off + plen] };
        off += plen;
    }
    if off != raw.len() { return None; }
    Some(Request { method, params, pcnt })
}

fn write_framed(tag: u8, payload: &[u8]) {
    let mut hdr = [0u8; 10];
    hdr[..5].copy_from_slice(RES_MAGIC);
    hdr[5] = tag;
    hdr[6..10].copy_from_slice(&(payload.len() as u32).to_be_bytes());
    unsafe {
        host_response_reset();
        host_response_write(hdr.as_ptr() as i32, 10);
        if !payload.is_empty() {
            host_response_write(payload.as_ptr() as i32, payload.len() as i32);
        }
        host_response_finish(0);
    }
}

fn write_bool(v: bool) { write_framed(if v { 2 } else { 1 }, &[]); }
fn write_i64(v: i64) {
    let mut b = Buf::with_cap(24);
    b.dec_i64(v);
    write_framed(3, b.as_slice());
}
fn write_u64(v: u64) {
    let mut b = Buf::with_cap(24);
    b.dec_u64(v);
    write_framed(3, b.as_slice());
}
fn write_str(s: &[u8]) { write_framed(4, s); }

#[inline(never)]
fn kv_get(key: &[u8]) -> Option<&'static [u8]> {
    let len = unsafe { host_kv_get_len(key.as_ptr() as i32, key.len() as i32) };
    if len < 0 { return None; }
    if len == 0 { return Some(&[]); }
    let ptr = bump_alloc(len as usize);
    let r = unsafe { host_kv_get(key.as_ptr() as i32, key.len() as i32, ptr as i32, len) };
    if r < 0 { return None; }
    Some(unsafe { slice::from_raw_parts(ptr, r as usize) })
}

fn kv_put(key: &[u8], val: &[u8]) -> Result<(), i32> {
    let r = unsafe { host_kv_put(key.as_ptr() as i32, key.len() as i32, val.as_ptr() as i32, val.len() as i32) };
    if r == 0 { Ok(()) } else { Err(60) }
}

fn kv_del(key: &[u8]) {
    unsafe { host_kv_del(key.as_ptr() as i32, key.len() as i32); }
}

#[inline(never)]
fn kv_put_tracked(meta: &mut Meta, key: &[u8], val: &[u8]) -> Result<(), i32> {
    let prev = unsafe { host_kv_get_len(key.as_ptr() as i32, key.len() as i32) };
    if prev < 0 {
        meta.kv_entries = meta.kv_entries.saturating_add(1);
        meta.kv_bytes = meta.kv_bytes.saturating_add((key.len() + val.len()) as u64);
    } else {
        let old = prev as u64;
        let new = val.len() as u64;
        if new >= old {
            meta.kv_bytes = meta.kv_bytes.saturating_add(new - old);
        } else {
            meta.kv_bytes = meta.kv_bytes.saturating_sub(old - new);
        }
    }
    kv_put(key, val)
}

fn caller_addr() -> &'static [u8] {
    let len = unsafe { host_caller_len() };
    if len <= 0 { return &[]; }
    let ptr = bump_alloc(len as usize);
    let n = unsafe { host_caller_read(ptr as i32, len) };
    if n <= 0 { return &[]; }
    unsafe { slice::from_raw_parts(ptr, n as usize) }
}

fn current_epoch() -> u64 {
    let e = unsafe { host_epoch() };
    if e < 0 { 0 } else { e as u64 }
}

#[inline(never)]
fn emit_event(topic: &[u8], data: &[u8]) {
    unsafe {
        host_emit_event(topic.as_ptr() as i32, topic.len() as i32, data.as_ptr() as i32, data.len() as i32);
    }
}

fn circle_invoke_small(method: &[u8], params: &[(u8, &[u8])]) -> Result<(u8, [u8; 96], usize), i32> {
    let mut req = Buf::with_cap(64);
    req.ext(REQ_MAGIC);
    req.ext(&(method.len() as u16).to_be_bytes());
    req.ext(method);
    req.ext(&(params.len() as u16).to_be_bytes());
    for &(tag, data) in params {
        req.push(tag);
        req.ext(&(data.len() as u32).to_be_bytes());
        req.ext(data);
    }
    let mut out = [0u8; 112];
    let n = unsafe {
        host_circle_invoke(
            req.ptr as i32,
            req.len as i32,
            out.as_mut_ptr() as i32,
            out.len() as i32,
        )
    };
    if n < 10 || &out[..5] != RES_MAGIC {
        return Err(50);
    }
    let tag = out[5];
    let plen = u32::from_be_bytes([out[6], out[7], out[8], out[9]]) as usize;
    if 10 + plen != n as usize || plen > 96 {
        return Err(51);
    }
    let mut body = [0u8; 96];
    body[..plen].copy_from_slice(&out[10..10 + plen]);
    Ok((tag, body, plen))
}

#[inline(never)]
fn trim_ws(mut s: &[u8]) -> &[u8] {
    while !s.is_empty() && matches!(s[0], b' ' | b'\t' | b'\r' | b'\n') { s = &s[1..]; }
    while !s.is_empty() && matches!(s[s.len() - 1], b' ' | b'\t' | b'\r' | b'\n') { s = &s[..s.len() - 1]; }
    s
}

fn parse_i64(s: &[u8]) -> Option<i64> {
    if s.is_empty() { return None; }
    let (neg, st) = if s[0] == b'-' { (true, 1) } else { (false, 0) };
    if st >= s.len() { return None; }
    let mut acc: i64 = 0;
    for &b in &s[st..] {
        if !b.is_ascii_digit() { return None; }
        let d = (b - b'0') as i64;
        acc = acc.checked_mul(10)?;
        acc = if neg { acc.checked_sub(d)? } else { acc.checked_add(d)? };
    }
    Some(acc)
}

fn parse_u64(s: &[u8]) -> Option<u64> {
    let v = parse_i64(s)?;
    if v < 0 { None } else { Some(v as u64) }
}

#[inline(never)]
fn param_bytes<'a>(req: &Request<'a>, idx: usize) -> Result<&'a [u8], i32> {
    if idx >= req.pcnt { return Err(10); }
    match req.params[idx].tag {
        4 => Ok(req.params[idx].data),
        0 => Ok(&[]),
        _ => Err(10),
    }
}

#[inline(never)]
fn param_opt_bytes<'a>(req: &Request<'a>, idx: usize) -> &'a [u8] {
    if idx < req.pcnt && req.params[idx].tag == 4 { req.params[idx].data } else { &[] }
}

#[inline(never)]
fn param_i64(req: &Request, idx: usize) -> Result<i64, i32> {
    if idx >= req.pcnt { return Err(11); }
    let p = req.params[idx];
    if p.tag == 3 || p.tag == 4 { parse_i64(p.data).ok_or(11) } else { Err(11) }
}

#[inline(never)]
fn param_u32(req: &Request, idx: usize) -> Result<u32, i32> {
    let v = param_i64(req, idx)?;
    if v < 0 || v > u32::MAX as i64 { Err(12) } else { Ok(v as u32) }
}

fn param_opt_u32(req: &Request, idx: usize, def: u32) -> u32 {
    let v = param_opt_i64(req, idx, def as i64);
    if v >= 0 && v <= u32::MAX as i64 { v as u32 } else { def }
}

fn param_opt_i64(req: &Request, idx: usize, def: i64) -> i64 {
    if idx >= req.pcnt { return def; }
    let p = req.params[idx];
    if p.tag == 3 || p.tag == 4 { parse_i64(p.data).unwrap_or(def) } else { def }
}

fn is_valid_addr(b: &[u8]) -> bool {
    if b.len() != 47 || &b[..3] != b"oct" { return false; }
    for &c in &b[3..] {
        let ok = (b'1'..=b'9').contains(&c)
            || (b'A'..=b'H').contains(&c)
            || (b'J'..=b'N').contains(&c)
            || (b'P'..=b'Z').contains(&c)
            || (b'a'..=b'k').contains(&c)
            || (b'm'..=b'z').contains(&c);
        if !ok { return false; }
    }
    true
}

fn has_dotdot(s: &[u8]) -> bool {
    let mut i = 0;
    while i + 1 < s.len() {
        if s[i] == b'.' && s[i + 1] == b'.' { return true; }
        i += 1;
    }
    false
}

fn is_valid_media(s: &[u8]) -> bool {
    if s.is_empty() { return true; }
    if s.len() > 256 || has_dotdot(s) { return false; }
    for &b in s {
        if b < 0x20 || b == 0x7f || b == b'<' || b == b'>' || b == b'"' || b == b'\\' { return false; }
    }
    if (s.len() > 7 && &s[..7] == b"/media/") || (s.len() > 4 && &s[..4] == b"/kv/") { return true; }
    if s.len() > 57 && &s[..6] == b"oct://" && is_valid_addr(&s[6..53]) {
        let rest = &s[53..];
        return (rest.len() > 7 && &rest[..7] == b"/media/") || (rest.len() > 4 && &rest[..4] == b"/kv/");
    }
    false
}

#[inline(never)]
fn key_ids(p: u8, ids: &[u32]) -> Buf {
    let mut k = Buf::with_cap(28);
    k.push(p);
    for (i, &v) in ids.iter().enumerate() {
        if i > 0 { k.push(b':'); }
        k.dec_u64(v as u64);
    }
    k
}
fn key_num(prefix: u8, n: u32) -> Buf { key_ids(prefix, &[n]) }
fn key_pair(prefix: u8, a: u32, b: u32) -> Buf { key_ids(prefix, &[a, b]) }
fn key_vote(tt: u8, tid: u32, seq: u32) -> Buf { key_ids(b'v', &[tt as u32, tid, seq]) }

#[inline(never)]
fn key_pref(p: u8, addr: &[u8]) -> Buf {
    let mut k = Buf::with_cap(1 + addr.len());
    k.push(p);
    k.ext(addr);
    k
}

fn bucket_start(key: &[u8], extra: usize) -> Buf {
    if let Some(raw) = kv_get(key) {
        if raw.len() >= 2 {
            let mut w = Buf::with_cap(raw.len() + extra);
            let old_cnt = u16::from_le_bytes([raw[0], raw[1]]);
            w.u16(old_cnt.saturating_add(1));
            w.ext(&raw[2..]);
            return w;
        }
    }
    let mut w = Buf::with_cap(extra);
    w.u16(1);
    w
}

fn dup(s: &[u8]) -> &'static [u8] {
    if s.is_empty() { return &[]; }
    let p = bump_alloc(s.len());
    unsafe {
        ptr::copy_nonoverlapping(s.as_ptr(), p, s.len());
        slice::from_raw_parts(p, s.len())
    }
}

fn target_author(tt: u32, tid: u32, seq: u32) -> Result<&'static [u8], i32> {
    if tt == 0 {
        Ok(Thread::load(tid).ok_or(161)?.author)
    } else if tt == 1 {
        if seq == 0 { return Err(162); }
        let mut items = [empty_reply(); 16];
        let cnt = load_replies_bucket(tid, (seq - 1) / REPLY_BUCKET, &mut items);
        for i in 0..cnt {
            if items[i].seq == seq { return Ok(items[i].author); }
        }
        Err(163)
    } else {
        Err(164)
    }
}

fn resolve_actor(caller: &'static [u8]) -> &'static [u8] {
    let k = key_pref(b'd', caller);
    if let Some(main) = kv_get(k.as_slice()) {
        if is_valid_addr(main) { return main; }
    }
    caller
}

fn is_member_allowed(meta: &Meta, actor: &[u8], role: u8) -> bool {
    if !meta.gated || role >= 1 || actor == meta.owner { return true; }
    let k = key_pref(b'a', actor);
    matches!(kv_get(k.as_slice()), Some(v) if !v.is_empty() && v[0] != 0)
}

struct Meta {
    initialized: bool,
    archived: bool,
    shard_index: u32,
    thread_count: u32,
    post_count: u32,
    flag_count: u32,
    mod_count: u32,
    user_count: u32,
    kv_entries: u32,
    kv_bytes: u64,
    owner: &'static [u8],
    title: &'static [u8],
    desc: &'static [u8],
    cats: &'static [u8],
    prev: &'static [u8],
    next: &'static [u8],
    privacy_mode: u8,
    gated: bool,
    salt: &'static [u8],
    media_count: u32,
}

impl Meta {
    fn empty() -> Self {
        Self {
            initialized: false, archived: false, shard_index: 1,
            thread_count: 0, post_count: 0, flag_count: 0, mod_count: 0,
            user_count: 0, kv_entries: 0, kv_bytes: 0,
            owner: &[], title: &[], desc: &[],
            cats: b"General", prev: &[], next: &[],
            privacy_mode: 0, gated: false, salt: &[], media_count: 0,
        }
    }

    #[inline(never)]
    fn load() -> Self {
        let Some(raw) = kv_get(b"m") else { return Self::empty(); };
        let mut r = BinR::new(raw);
        let init = r.u8();
        let arch = r.u8();
        let shard_index = r.u32();
        let thread_count = r.u32();
        let post_count = r.u32();
        let flag_count = r.u32();
        let mod_count = r.u32();
        let user_count = r.u32();
        let kv_entries = r.u32();
        let kv_bytes = r.u64();
        let owner = r.bstr();
        let title = r.bstr();
        let desc = r.bstr();
        let cats = r.bstr();
        let prev = r.bstr();
        let next = r.bstr();
        if !r.ok { return Self::empty(); }
        let privacy_mode = r.u8();
        let gated = r.u8() != 0;
        let salt = r.bstr();
        let media_count = r.u32();
        Self {
            initialized: init != 0, archived: arch != 0, shard_index,
            thread_count, post_count, flag_count, mod_count, user_count,
            kv_entries, kv_bytes, owner, title, desc, cats, prev, next,
            privacy_mode, gated, salt, media_count,
        }
    }

    #[inline(never)]
    fn save(&self) -> Result<(), i32> {
        let mut w = Buf::with_cap(288);
        w.u8(if self.initialized { 1 } else { 0 });
        w.u8(if self.archived { 1 } else { 0 });
        w.u32(self.shard_index);
        w.u32(self.thread_count);
        w.u32(self.post_count);
        w.u32(self.flag_count);
        w.u32(self.mod_count);
        w.u32(self.user_count);
        w.u32(self.kv_entries);
        w.u64(self.kv_bytes);
        w.bstr(self.owner);
        w.bstr(self.title);
        w.bstr(self.desc);
        w.bstr(self.cats);
        w.bstr(self.prev);
        w.bstr(self.next);
        w.u8(self.privacy_mode);
        w.u8(if self.gated { 1 } else { 0 });
        w.bstr(self.salt);
        w.u32(self.media_count);
        kv_put(b"m", w.as_slice())
    }

    fn cat_count(&self) -> u32 {
        let mut cnt = 0u32;
        for part in self.cats.split(|&b| b == b'\n') {
            if !part.is_empty() { cnt += 1; }
        }
        cnt
    }
}

struct Thread {
    tid: u32,
    cat: u16,
    created: u64,
    edited: u64,
    flags: u8,
    score: i32,
    tips: u64,
    replies: u32,
    author: &'static [u8],
    title: &'static [u8],
    body: &'static [u8],
    media: &'static [u8],
}

impl Thread {
    #[inline(never)]
    fn load(tid: u32) -> Option<Self> {
        let k = key_num(b't', tid);
        let raw = kv_get(k.as_slice())?;
        let mut r = BinR::new(raw);
        let th = Self {
            tid: r.u32(), cat: r.u16(), created: r.u64(), edited: r.u64(),
            flags: r.u8(), score: r.i32(), tips: r.u64(), replies: r.u32(),
            author: r.bstr(), title: r.bstr(), body: r.bstr(), media: r.bstr(),
        };
        if r.ok { Some(th) } else { None }
    }

    #[inline(never)]
    fn save(&self, meta: &mut Meta) -> Result<(), i32> {
        let mut w = Buf::with_cap(128 + self.title.len() + self.body.len());
        w.u32(self.tid); w.u16(self.cat); w.u64(self.created); w.u64(self.edited);
        w.u8(self.flags); w.i32(self.score); w.u64(self.tips); w.u32(self.replies);
        w.bstr(self.author); w.bstr(self.title); w.bstr(self.body); w.bstr(self.media);
        let k = key_num(b't', self.tid);
        kv_put_tracked(meta, k.as_slice(), w.as_slice())
    }

    fn locked(&self) -> bool { (self.flags & 1) != 0 }
    fn pinned(&self) -> bool { (self.flags & 2) != 0 }
    fn hidden(&self) -> bool { (self.flags & 4) != 0 }
}

#[derive(Copy, Clone)]
struct Reply<'a> {
    seq: u32,
    parent: u32,
    created: u64,
    edited: u64,
    hidden: bool,
    score: i32,
    tips: u64,
    author: &'a [u8],
    body: &'a [u8],
    media: &'a [u8],
}

#[inline(never)]
fn load_replies_bucket(tid: u32, bucket: u32, out: &mut [Reply<'static>; 16]) -> usize {
    let k = key_pair(b'p', tid, bucket);
    let Some(raw) = kv_get(k.as_slice()) else { return 0; };
    let mut r = BinR::new(raw);
    let n = (r.u16() as usize).min(16);
    if !r.ok { return 0; }
    let mut got = 0;
    for i in 0..n {
        let item = Reply {
            seq: r.u32(), parent: r.u32(), created: r.u64(), edited: r.u64(),
            hidden: r.u8() != 0, score: r.i32(), tips: r.u64(),
            author: r.bstr(), body: r.bstr(), media: r.bstr(),
        };
        if !r.ok { break; }
        out[i] = item;
        got += 1;
    }
    got
}

fn empty_reply() -> Reply<'static> {
    Reply { seq: 0, parent: 0, created: 0, edited: 0, hidden: false, score: 0, tips: 0, author: &[], body: &[], media: &[] }
}

#[inline(never)]
fn save_replies_bucket(meta: &mut Meta, tid: u32, bucket: u32, items: &[Reply]) -> Result<(), i32> {
    let mut w = Buf::with_cap(256);
    w.u16(items.len() as u16);
    for it in items {
        w.u32(it.seq); w.u32(it.parent); w.u64(it.created); w.u64(it.edited);
        w.u8(if it.hidden { 1 } else { 0 }); w.i32(it.score); w.u64(it.tips);
        w.bstr(it.author); w.bstr(it.body); w.bstr(it.media);
    }
    let k = key_pair(b'p', tid, bucket);
    kv_put_tracked(meta, k.as_slice(), w.as_slice())
}

struct User {
    exists: bool,
    role: u8,
    banned: bool,
    joined: u64,
    rep: i32,
    posts: u32,
    tips_in: u64,
    tips_out: u64,
    name: &'static [u8],
    bio: &'static [u8],
}

impl User {
    fn empty() -> Self {
        Self {
            exists: false, role: 0, banned: false, joined: 0, rep: 0,
            posts: 0, tips_in: 0, tips_out: 0, name: &[], bio: &[],
        }
    }

    #[inline(never)]
    fn load(addr: &[u8]) -> Self {
        let k = key_pref(b'u', addr);
        let Some(raw) = kv_get(k.as_slice()) else { return Self::empty(); };
        let mut r = BinR::new(raw);
        let u = Self {
            exists: true, role: r.u8(), banned: r.u8() != 0, joined: r.u64(),
            rep: r.i32(), posts: r.u32(), tips_in: r.u64(), tips_out: r.u64(),
            name: r.bstr(), bio: r.bstr(),
        };
        if r.ok { u } else { Self::empty() }
    }

    #[inline(never)]
    fn save(&mut self, meta: &mut Meta, addr: &[u8], ep: u64) -> Result<(), i32> {
        if !self.exists {
            self.exists = true;
            self.joined = ep;
            meta.user_count = meta.user_count.saturating_add(1);
        }
        let mut w = Buf::with_cap(64 + self.name.len() + self.bio.len());
        w.u8(self.role); w.u8(if self.banned { 1 } else { 0 });
        w.u64(self.joined); w.i32(self.rep); w.u32(self.posts);
        w.u64(self.tips_in); w.u64(self.tips_out);
        w.bstr(self.name); w.bstr(self.bio);
        let k = key_pref(b'u', addr);
        kv_put_tracked(meta, k.as_slice(), w.as_slice())
    }
}

fn load_pins(out: &mut [u32; 16]) -> usize {
    let Some(raw) = kv_get(b"pins") else { return 0; };
    let mut r = BinR::new(raw);
    let n = (r.u16() as usize).min(16);
    if !r.ok { return 0; }
    let mut got = 0;
    for i in 0..n {
        let tid = r.u32();
        if !r.ok { break; }
        out[i] = tid;
        got += 1;
    }
    got
}

fn save_pins(meta: &mut Meta, pins: &[u32]) -> Result<(), i32> {
    let mut w = Buf::with_cap(2 + pins.len() * 4);
    w.u16(pins.len() as u16);
    for &t in pins { w.u32(t); }
    kv_put_tracked(meta, b"pins", w.as_slice())
}

fn clean_cats(raw: &[u8]) -> Result<Buf, i32> {
    if raw.len() > 512 { return Err(21); }
    let mut out = Buf::with_cap(raw.len() + 1);
    let mut cnt = 0usize;
    for part in raw.split(|&b| b == b'\n' || b == b',') {
        let t = trim_ws(part);
        if t.is_empty() { continue; }
        if t.len() > 32 || cnt >= 16 { return Err(22); }
        if out.len > 0 { out.push(b'\n'); }
        out.ext(t);
        cnt += 1;
    }
    if cnt == 0 { return Err(23); }
    Ok(out)
}

fn append_mod_log(meta: &mut Meta, ep: u64, action: &[u8], target: &[u8], actor: &[u8], note: &[u8]) -> Result<(), i32> {
    meta.mod_count = meta.mod_count.saturating_add(1);
    let mid = meta.mod_count;
    let bucket = (mid - 1) / MOD_BUCKET;
    let k = key_num(b'l', bucket);
    let mut w = bucket_start(k.as_slice(), 256);
    w.u32(mid); w.u64(ep); w.bstr(action); w.bstr(target); w.bstr(actor); w.bstr(note);
    kv_put_tracked(meta, k.as_slice(), w.as_slice())?;
    let mut ev = Buf::with_cap(64);
    ev.dec_u64(mid as u64); ev.push(b':'); ev.ext(action); ev.push(b':'); ev.ext(target);
    emit_event(b"ModAction", ev.as_slice());
    Ok(())
}

#[inline(never)]
fn norm_handle(s: &[u8]) -> Option<Buf> {
    if s.len() < 3 || s.len() > 32 { return None; }
    let mut b = Buf::with_cap(s.len());
    for &c in s {
        let lo = if (b'A'..=b'Z').contains(&c) { c + 32 } else { c };
        if !(lo.is_ascii_lowercase() || lo.is_ascii_digit() || lo == b'_' || lo == b'-') { return None; }
        b.push(lo);
    }
    Some(b)
}

#[inline(never)]
fn require_open(meta: &Meta, actor: &[u8]) -> Result<User, i32> {
    if !meta.initialized { return Err(100); }
    if meta.archived { return Err(101); }
    if !is_valid_addr(actor) { return Err(102); }
    let u = User::load(actor);
    if u.banned { return Err(103); }
    if !is_member_allowed(meta, actor, u.role) { return Err(104); }
    Ok(u)
}

#[inline(never)]
fn require_role(meta: &Meta, caller: &[u8], min_role: u8) -> Result<User, i32> {
    let u = require_open(meta, caller)?;
    if u.role < min_role { return Err(190); }
    Ok(u)
}

fn run_entry(ptr: i32, len: i32, is_view: bool) -> i32 {
    if ptr < 0 || len < 0 { return 1; }
    let raw = unsafe { slice::from_raw_parts(ptr as usize as *const u8, len as usize) };
    let Some(req) = parse_request(raw) else { return 2; };
    let res = if is_view { handle_query(&req) } else { handle_update(&req) };
    match res {
        Ok(()) => 0,
        Err(c) => c,
    }
}

const U_METHODS: &[&[u8]] = &[
    b"init", b"register_account", b"link_poster", b"unlink_poster", b"set_profile",
    b"create_thread", b"create_reply", b"edit_post", b"vote", b"tip", b"flag",
    b"mod_action", b"set_role", b"set_ban", b"set_config", b"set_member", b"set_gate",
    b"seal_next", b"spawn_next", b"put_media",
];
const Q_METHODS: &[&[u8]] = &[
    b"get_meta", b"get_delegate", b"get_member", b"get_account", b"get_thread",
    b"get_threads", b"get_replies", b"get_user", b"get_vote", b"get_flags", b"get_mod_log",
    b"get_media",
];

#[inline(never)]
fn handle_update(req: &Request) -> Result<(), i32> {
    let ep = current_epoch();
    let caller = caller_addr();
    let actor = resolve_actor(caller);
    let mut meta = Meta::load();

    match find_method(U_METHODS, req.method).ok_or(99)? {
        0 => {
            if meta.initialized || !is_valid_addr(caller) { return Err(110); }
            let title = trim_ws(param_bytes(req, 0)?);
            let desc = trim_ws(param_opt_bytes(req, 1));
            let cats_raw = param_opt_bytes(req, 2);
            let prev = trim_ws(param_opt_bytes(req, 3));
            let shard_idx = param_opt_u32(req, 4, 1);
            let pmode = param_opt_u32(req, 5, 0);
            let gated = param_opt_u32(req, 6, 0) != 0;
            let salt = trim_ws(param_opt_bytes(req, 7));
            if title.is_empty() || title.len() > 80 || desc.len() > 280 || shard_idx == 0 || pmode > 2 || salt.len() > 64 { return Err(111); }
            if !prev.is_empty() && !is_valid_addr(prev) { return Err(112); }
            let cats = if trim_ws(cats_raw).is_empty() {
                b"General\nDevelopment\nMeta".as_slice()
            } else {
                clean_cats(cats_raw)?.as_slice_static()
            };
            meta.initialized = true;
            meta.archived = false;
            meta.shard_index = shard_idx;
            meta.owner = caller;
            meta.title = dup(title);
            meta.desc = dup(desc);
            meta.cats = cats;
            meta.prev = dup(prev);
            meta.privacy_mode = pmode as u8;
            meta.gated = gated;
            meta.salt = dup(salt);
            let mut admin = User::load(caller);
            admin.role = 2;
            admin.save(&mut meta, caller, ep)?;
            meta.save()?;
            emit_event(b"ForumInit", title);
            write_bool(true);
            Ok(())
        }

        1 => {
            if caller != actor { return Err(114); }
            let mut u = require_open(&meta, caller)?;
            let handle = trim_ws(param_bytes(req, 0)?);
            let vault = trim_ws(param_bytes(req, 1)?);
            let main_addr = trim_ws(param_opt_bytes(req, 2));
            let proof_tx = trim_ws(param_opt_bytes(req, 3));
            let lh = norm_handle(handle).ok_or(118)?;
            if vault.len() < 16 || vault.len() > 320 || proof_tx.len() > 96 { return Err(118); }
            if !main_addr.is_empty() && !is_valid_addr(main_addr) { return Err(118); }
            let hk = key_pref(b'h', lh.as_slice());
            if let Some(owner) = kv_get(hk.as_slice()) {
                if owner != caller { return Err(119); }
            }
            let kk = key_pref(b'k', caller);
            if let Some(old_raw) = kv_get(kk.as_slice()) {
                let mut r = BinR::new(old_raw);
                let old_h = r.bstr();
                if r.ok {
                    if let Some(old_lh) = norm_handle(old_h) {
                        if old_lh.as_slice() != lh.as_slice() {
                            let old_hk = key_pref(b'h', old_lh.as_slice());
                            kv_del(old_hk.as_slice());
                        }
                    }
                }
            }
            let mut w = Buf::with_cap(64 + vault.len());
            w.bstr(handle); w.bstr(main_addr); w.bstr(proof_tx); w.bstr(vault);
            kv_put_tracked(&mut meta, kk.as_slice(), w.as_slice())?;
            kv_put_tracked(&mut meta, hk.as_slice(), caller)?;
            if u.name.is_empty() { u.name = dup(handle); }
            u.save(&mut meta, caller, ep)?;
            meta.save()?;
            emit_event(b"AccountRegistered", handle);
            write_bool(true);
            Ok(())
        }

        2 => {
            if caller != actor { return Err(115); }
            let _u = require_open(&meta, caller)?;
            let poster = trim_ws(param_bytes(req, 0)?);
            if !is_valid_addr(poster) || poster == caller { return Err(115); }
            let dk = key_pref(b'd', poster);
            if let Some(existing) = kv_get(dk.as_slice()) {
                if existing != caller { return Err(116); }
            }
            let rk = key_pref(b'r', caller);
            if let Some(old_p) = kv_get(rk.as_slice()) {
                if is_valid_addr(old_p) {
                    let old_dk = key_pref(b'd', old_p);
                    kv_del(old_dk.as_slice());
                }
            }
            kv_put_tracked(&mut meta, dk.as_slice(), caller)?;
            kv_put_tracked(&mut meta, rk.as_slice(), poster)?;
            meta.save()?;
            emit_event(b"PosterLinked", caller);
            write_bool(true);
            Ok(())
        }

        3 => {
            if !meta.initialized || meta.archived || !is_valid_addr(caller) { return Err(117); }
            let rk = key_pref(b'r', caller);
            if let Some(p) = kv_get(rk.as_slice()) {
                if is_valid_addr(p) {
                    let dk = key_pref(b'd', p);
                    kv_del(dk.as_slice());
                }
                kv_del(rk.as_slice());
            } else {
                let dk = key_pref(b'd', caller);
                if let Some(m) = kv_get(dk.as_slice()) {
                    if is_valid_addr(m) {
                        let mrk = key_pref(b'r', m);
                        kv_del(mrk.as_slice());
                    }
                    kv_del(dk.as_slice());
                }
            }
            emit_event(b"PosterUnlinked", caller);
            write_bool(true);
            Ok(())
        }

        4 => {
            let mut u = require_open(&meta, actor)?;
            let name = trim_ws(param_bytes(req, 0)?);
            let bio = trim_ws(param_opt_bytes(req, 1));
            if name.len() > 48 || bio.len() > 200 { return Err(120); }
            u.name = dup(name);
            u.bio = dup(bio);
            u.save(&mut meta, actor, ep)?;
            meta.save()?;
            emit_event(b"ProfileUpdated", actor);
            write_bool(true);
            Ok(())
        }

        5 => {
            let mut u = require_open(&meta, actor)?;
            let cat = param_u32(req, 0)?;
            let title = trim_ws(param_bytes(req, 1)?);
            let body = trim_ws(param_bytes(req, 2)?);
            let media = trim_ws(param_opt_bytes(req, 3));
            if cat >= meta.cat_count() { return Err(130); }
            let max_title = if meta.privacy_mode == 1 { 512 } else { 140 };
            let max_body = if meta.privacy_mode == 1 { 6144 } else { 4096 };
            if title.is_empty() || title.len() > max_title || body.is_empty() || body.len() > max_body { return Err(131); }
            if !is_valid_media(media) { return Err(132); }
            meta.thread_count = meta.thread_count.saturating_add(1);
            let tid = meta.thread_count;
            let th = Thread {
                tid, cat: cat as u16, created: ep, edited: 0, flags: 0,
                score: 0, tips: 0, replies: 0,
                author: actor, title: dup(title), body: dup(body), media: dup(media),
            };
            th.save(&mut meta)?;
            u.posts = u.posts.saturating_add(1);
            u.save(&mut meta, actor, ep)?;
            meta.save()?;
            let mut ev = Buf::with_cap(16);
            ev.dec_u64(tid as u64);
            emit_event(b"ThreadCreated", ev.as_slice());
            write_u64(tid as u64);
            Ok(())
        }

        6 => {
            let mut u = require_open(&meta, actor)?;
            let tid = param_u32(req, 0)?;
            let parent = param_u32(req, 1)?;
            let body = trim_ws(param_bytes(req, 2)?);
            let media = trim_ws(param_opt_bytes(req, 3));
            let max_body = if meta.privacy_mode == 1 { 3200 } else { 2048 };
            if body.is_empty() || body.len() > max_body || !is_valid_media(media) { return Err(140); }
            let mut th = Thread::load(tid).ok_or(141)?;
            if th.locked() || th.hidden() { return Err(142); }
            if parent > th.replies { return Err(143); }
            th.replies = th.replies.saturating_add(1);
            let seq = th.replies;
            meta.post_count = meta.post_count.saturating_add(1);
            let bucket = (seq - 1) / REPLY_BUCKET;
            let k = key_pair(b'p', tid, bucket);
            let mut w = bucket_start(k.as_slice(), 128 + body.len());
            w.u32(seq); w.u32(parent); w.u64(ep); w.u64(0);
            w.u8(0); w.i32(0); w.u64(0);
            w.bstr(actor); w.bstr(body); w.bstr(media);
            kv_put_tracked(&mut meta, k.as_slice(), w.as_slice())?;
            th.save(&mut meta)?;
            u.posts = u.posts.saturating_add(1);
            u.save(&mut meta, actor, ep)?;
            meta.save()?;
            let mut ev = Buf::with_cap(24);
            ev.dec_u64(tid as u64); ev.push(b':'); ev.dec_u64(seq as u64);
            emit_event(b"ReplyCreated", ev.as_slice());
            write_u64(seq as u64);
            Ok(())
        }

        7 => {
            let u = require_open(&meta, actor)?;
            let tt = param_u32(req, 0)?;
            let tid = param_u32(req, 1)?;
            let seq = param_u32(req, 2)?;
            let title = trim_ws(param_opt_bytes(req, 3));
            let body = trim_ws(param_bytes(req, 4)?);
            let media = trim_ws(param_opt_bytes(req, 5));
            if !is_valid_media(media) { return Err(150); }
            let is_mod = caller == actor && u.role >= 1;
            if tt == 0 {
                let mut th = Thread::load(tid).ok_or(151)?;
                if th.author != actor && !is_mod { return Err(152); }
                if (th.locked() || th.hidden()) && !is_mod { return Err(153); }
                let max_title = if meta.privacy_mode == 1 { 512 } else { 140 };
                let max_body = if meta.privacy_mode == 1 { 6144 } else { 4096 };
                if body.is_empty() || body.len() > max_body || (!title.is_empty() && title.len() > max_title) { return Err(154); }
                if !title.is_empty() { th.title = dup(title); }
                th.body = dup(body);
                th.media = dup(media);
                th.edited = ep;
                th.save(&mut meta)?;
            } else if tt == 1 {
                let max_body = if meta.privacy_mode == 1 { 3200 } else { 2048 };
                if seq == 0 || body.is_empty() || body.len() > max_body { return Err(155); }
                let th = Thread::load(tid).ok_or(151)?;
                if (th.locked() || th.hidden()) && !is_mod { return Err(153); }
                let bucket = (seq - 1) / REPLY_BUCKET;
                let mut items = [empty_reply(); 16];
                let cnt = load_replies_bucket(tid, bucket, &mut items);
                let mut found = false;
                for i in 0..cnt {
                    if items[i].seq == seq {
                        if items[i].author != actor && !is_mod { return Err(152); }
                        if items[i].hidden && !is_mod { return Err(153); }
                        items[i].body = dup(body);
                        items[i].media = dup(media);
                        items[i].edited = ep;
                        found = true;
                        break;
                    }
                }
                if !found { return Err(156); }
                save_replies_bucket(&mut meta, tid, bucket, &items[..cnt])?;
            } else {
                return Err(157);
            }
            meta.save()?;
            emit_event(b"PostEdited", actor);
            write_bool(true);
            Ok(())
        }

        8 => do_vote(req, &mut meta, actor, ep),

        9 => do_tip(req, &mut meta, actor, ep),

        10 => {
            let _u = require_open(&meta, actor)?;
            let tt = param_u32(req, 0)?;
            let tid = param_u32(req, 1)?;
            let seq = param_u32(req, 2)?;
            let reason = trim_ws(param_bytes(req, 3)?);
            if reason.is_empty() || reason.len() > 200 { return Err(180); }
            let _ = target_author(tt, tid, seq)?;
            meta.flag_count = meta.flag_count.saturating_add(1);
            let fid = meta.flag_count;
            let bucket = (fid - 1) / FLAG_BUCKET;
            let k = key_num(b'f', bucket);
            let mut w = bucket_start(k.as_slice(), 160 + reason.len());
            w.u32(fid); w.u8(0); w.u8(tt as u8); w.u32(tid);
            w.u32(if tt == 0 { 0 } else { seq }); w.u64(ep);
            w.bstr(actor); w.bstr(reason); w.bstr(&[]);
            kv_put_tracked(&mut meta, k.as_slice(), w.as_slice())?;
            meta.save()?;
            let mut ev = Buf::with_cap(16);
            ev.dec_u64(fid as u64);
            emit_event(b"Flagged", ev.as_slice());
            write_u64(fid as u64);
            Ok(())
        }

        11 => do_mod_action(req, &mut meta, caller, ep),

        12 => {
            let _u = require_role(&meta, caller, 2)?;
            let target = param_bytes(req, 0)?;
            let role = param_u32(req, 1)?;
            if !is_valid_addr(target) || role > 2 || target == meta.owner { return Err(201); }
            let mut tu = User::load(target);
            tu.role = role as u8;
            tu.save(&mut meta, target, ep)?;
            let mut rs = Buf::with_cap(4);
            rs.dec_u64(role as u64);
            append_mod_log(&mut meta, ep, b"set_role", target, caller, rs.as_slice())?;
            meta.save()?;
            write_bool(true);
            Ok(())
        }

        13 => {
            let _u = require_role(&meta, caller, 1)?;
            let target = param_bytes(req, 0)?;
            let ban = param_u32(req, 1)? != 0;
            let note = trim_ws(param_opt_bytes(req, 2));
            if !is_valid_addr(target) || target == meta.owner || note.len() > 200 { return Err(211); }
            let mut tu = User::load(target);
            if tu.role >= 2 && caller != meta.owner { return Err(212); }
            tu.banned = ban;
            tu.save(&mut meta, target, ep)?;
            append_mod_log(&mut meta, ep, if ban { b"ban" } else { b"unban" }, target, caller, note)?;
            meta.save()?;
            write_bool(true);
            Ok(())
        }

        14 => {
            let _u = require_role(&meta, caller, 2)?;
            let title = trim_ws(param_bytes(req, 0)?);
            let desc = trim_ws(param_opt_bytes(req, 1));
            let cats_raw = param_opt_bytes(req, 2);
            if title.is_empty() || title.len() > 80 || desc.len() > 280 { return Err(221); }
            meta.title = dup(title);
            meta.desc = dup(desc);
            if !trim_ws(cats_raw).is_empty() { meta.cats = clean_cats(cats_raw)?.as_slice_static(); }
            meta.save()?;
            emit_event(b"ConfigUpdated", title);
            write_bool(true);
            Ok(())
        }

        15 => {
            let _u = require_role(&meta, caller, 2)?;
            let target = param_bytes(req, 0)?;
            let allow = param_u32(req, 1)? != 0;
            if !is_valid_addr(target) { return Err(226); }
            let k = key_pref(b'a', target);
            if allow { kv_put_tracked(&mut meta, k.as_slice(), &[1u8])?; } else { kv_del(k.as_slice()); }
            append_mod_log(&mut meta, ep, if allow { b"member_add" } else { b"member_del" }, target, caller, &[])?;
            meta.save()?;
            write_bool(true);
            Ok(())
        }

        16 => {
            let _u = require_role(&meta, caller, 2)?;
            let gated = param_u32(req, 0)? != 0;
            let pmode = param_opt_u32(req, 1, meta.privacy_mode as u32);
            let salt = trim_ws(param_opt_bytes(req, 2));
            if pmode > 2 || salt.len() > 64 { return Err(228); }
            meta.gated = gated;
            meta.privacy_mode = pmode as u8;
            if !salt.is_empty() { meta.salt = dup(salt); }
            meta.save()?;
            emit_event(b"GateUpdated", caller);
            write_bool(true);
            Ok(())
        }

        17 => {
            let _u = require_role(&meta, caller, 2)?;
            let next = trim_ws(param_bytes(req, 0)?);
            if !is_valid_addr(next) { return Err(231); }
            meta.next = dup(next);
            meta.archived = true;
            meta.save()?;
            emit_event(b"ShardSealed", next);
            write_str(next);
            Ok(())
        }

        18 => {
            let _u = require_role(&meta, caller, 2)?;
            let code_b64 = trim_ws(param_bytes(req, 0)?);
            if code_b64.len() < 16 { return Err(241); }
            let mut payload = Buf::with_cap(code_b64.len() + 340);
            payload.ext(br#"{"runtime":"wasm_v1","privacy_class":""#);
            payload.ext(if meta.privacy_mode == 2 {
                br#"sealed","browser_mode":"native_sealed","resource_mode":"sealed_read"#
            } else {
                br#"public","browser_mode":"gateway_allowed","resource_mode":"public_resources"#
            });
            payload.ext(br#"","code_b64":""#);
            payload.ext(code_b64);
            payload.ext(br#"","policy_hash":null,"members_root":null,"export_policy":null,"limits":{"max_stable_bytes":"33554432","max_assets_bytes":"33554432","max_inline_value":"65536","max_wasm_bytes":"33554432"}}"#);
            let (stag, sbody, slen) = circle_invoke_small(b"circle_spawn", &[(4, payload.as_slice()), (4, b"caller")])?;
            if stag != 4 || !is_valid_addr(&sbody[..slen]) { return Err(242); }
            let next_id = &sbody[..slen];
            meta.next = dup(next_id);
            meta.archived = true;
            meta.save()?;
            emit_event(b"ShardSpawned", next_id);
            write_str(next_id);
            Ok(())
        }

        19 => {
            let _u = require_open(&meta, actor)?;
            let ct = trim_ws(param_bytes(req, 0)?);
            let data = param_bytes(req, 1)?;
            let ok_ct = matches!(ct, b"image/webp" | b"image/jpeg" | b"image/png" | b"image/gif")
                || (meta.privacy_mode == 1 && ct == b"application/octet-stream");
            if !ok_ct || data.is_empty() || data.len() > 60000 { return Err(245); }
            meta.media_count = meta.media_count.saturating_add(1);
            let mid = meta.media_count;
            let mut w = Buf::with_cap(ct.len() + data.len() + 8);
            w.bstr(ct);
            w.bstr(data);
            let k = key_num(b'x', mid);
            kv_put_tracked(&mut meta, k.as_slice(), w.as_slice())?;
            meta.save()?;
            let mut path = Buf::with_cap(20);
            path.ext(b"/kv/");
            path.dec_u64(mid as u64);
            emit_event(b"MediaAdded", path.as_slice());
            write_str(path.as_slice());
            Ok(())
        }

        _ => Err(99),
    }
}

impl Buf {
    fn as_slice_static(&self) -> &'static [u8] {
        if self.len == 0 { &[] } else { unsafe { slice::from_raw_parts(self.ptr, self.len) } }
    }
}

#[inline(never)]
fn do_vote(req: &Request, meta: &mut Meta, actor: &'static [u8], ep: u64) -> Result<(), i32> {
    let _u = require_open(meta, actor)?;
    let tt = param_u32(req, 0)?;
    let tid = param_u32(req, 1)?;
    let seq = param_u32(req, 2)?;
    let delta = param_i64(req, 3)?;
    if delta != -1 && delta != 0 && delta != 1 { return Err(160); }
    let new_val = delta as i8;
    let author = target_author(tt, tid, seq)?;
    let ttype = tt as u8;
    if author == actor { return Err(165); }

    let vseq = if ttype == 0 { 0 } else { seq };
    let vk = key_vote(ttype, tid, vseq);
    let mut prev: i8 = 0;
    let mut out = Buf::with_cap(128);
    let mut new_cnt: u16 = 0;
    let mut updated = false;
    out.u16(0);
    if let Some(raw) = kv_get(vk.as_slice()) {
        let mut r = BinR::new(raw);
        let cnt = r.u16() as usize;
        if r.ok {
            for _ in 0..cnt {
                let a = r.bstr();
                let v = r.u8();
                if !r.ok { break; }
                if a == actor {
                    prev = v as i8;
                    updated = true;
                    if new_val != 0 { out.bstr(a); out.u8(new_val as u8); new_cnt += 1; }
                } else {
                    out.bstr(a); out.u8(v); new_cnt += 1;
                }
            }
        }
    }
    if !updated && new_val != 0 {
        if (new_cnt as usize) >= MAX_VOTERS { return Err(166); }
        out.bstr(actor); out.u8(new_val as u8); new_cnt += 1;
    }
    let diff = (new_val as i32) - (prev as i32);
    if diff != 0 {
        let cb = new_cnt.to_le_bytes();
        unsafe { *out.ptr = cb[0]; *out.ptr.add(1) = cb[1]; }
        kv_put_tracked(meta, vk.as_slice(), out.as_slice())?;
        if ttype == 0 {
            let mut th = Thread::load(tid).ok_or(161)?;
            th.score = th.score.saturating_add(diff);
            th.save(meta)?;
        } else {
            let bucket = (seq - 1) / REPLY_BUCKET;
            let mut items = [empty_reply(); 16];
            let cnt = load_replies_bucket(tid, bucket, &mut items);
            for i in 0..cnt {
                if items[i].seq == seq { items[i].score = items[i].score.saturating_add(diff); break; }
            }
            save_replies_bucket(meta, tid, bucket, &items[..cnt])?;
        }
        let mut au = User::load(author);
        au.rep = au.rep.saturating_add(diff);
        au.save(meta, author, ep)?;
        meta.save()?;
        emit_event(b"Voted", author);
    }
    write_i64(diff as i64);
    Ok(())
}

#[inline(never)]
fn do_tip(req: &Request, meta: &mut Meta, actor: &'static [u8], ep: u64) -> Result<(), i32> {
    let mut sender = require_open(meta, actor)?;
    let tt = param_u32(req, 0)?;
    let tid = param_u32(req, 1)?;
    let seq = param_u32(req, 2)?;
    let (vtag, vbody, vlen) = circle_invoke_small(b"call_value", &[])?;
    if vtag != 3 { return Err(170); }
    let amount = parse_u64(&vbody[..vlen]).ok_or(170)?;
    if amount == 0 { return Err(171); }
    let recipient: &'static [u8] = if tt == 0 {
        let mut th = Thread::load(tid).ok_or(172)?;
        if th.author == actor { return Err(173); }
        th.tips = th.tips.saturating_add(amount);
        let rec = th.author;
        th.save(meta)?;
        rec
    } else if tt == 1 {
        if seq == 0 { return Err(174); }
        let bucket = (seq - 1) / REPLY_BUCKET;
        let mut items = [empty_reply(); 16];
        let cnt = load_replies_bucket(tid, bucket, &mut items);
        let mut rec: Option<&'static [u8]> = None;
        for i in 0..cnt {
            if items[i].seq == seq {
                if items[i].author == actor { return Err(173); }
                items[i].tips = items[i].tips.saturating_add(amount);
                rec = Some(items[i].author);
                break;
            }
        }
        let rec = rec.ok_or(175)?;
        save_replies_bucket(meta, tid, bucket, &items[..cnt])?;
        rec
    } else { return Err(176); };

    let mut amt_s = Buf::with_cap(24);
    amt_s.dec_u64(amount);
    let (ttag, _, _) = circle_invoke_small(b"oct_transfer", &[(4, recipient), (3, amt_s.as_slice())])?;
    if ttag != 2 { return Err(177); }
    let mut rec_u = User::load(recipient);
    rec_u.tips_in = rec_u.tips_in.saturating_add(amount);
    rec_u.save(meta, recipient, ep)?;
    sender.tips_out = sender.tips_out.saturating_add(amount);
    sender.save(meta, actor, ep)?;
    meta.save()?;
    let mut ev = Buf::with_cap(72);
    ev.ext(recipient); ev.push(b':'); ev.ext(amt_s.as_slice());
    emit_event(b"Tipped", ev.as_slice());
    write_u64(amount);
    Ok(())
}

#[inline(never)]
fn do_mod_action(req: &Request, meta: &mut Meta, caller: &'static [u8], ep: u64) -> Result<(), i32> {
    let _u = require_role(meta, caller, 1)?;
    let action = param_bytes(req, 0)?;
    let a1 = param_u32(req, 1)?;
    let a2 = param_opt_u32(req, 2, 0);
    let note = trim_ws(param_opt_bytes(req, 3));
    if note.len() > 200 { return Err(191); }
    let mut target = Buf::with_cap(24);
    target.dec_u64(a1 as u64);
    if a2 > 0 { target.push(b':'); target.dec_u64(a2 as u64); }

    match action {
        b"lock" | b"unlock" => {
            let mut th = Thread::load(a1).ok_or(192)?;
            if action == b"lock" { th.flags |= 1; } else { th.flags &= !1; }
            th.save(meta)?;
        }
        b"pin" | b"unpin" => {
            let mut th = Thread::load(a1).ok_or(192)?;
            let mut pins = [0u32; 16];
            let mut cnt = load_pins(&mut pins);
            if action == b"pin" {
                th.flags |= 2;
                let mut has = false;
                for i in 0..cnt { if pins[i] == a1 { has = true; break; } }
                if !has {
                    if cnt >= 16 { return Err(193); }
                    pins[cnt] = a1;
                    cnt += 1;
                }
            } else {
                th.flags &= !2;
                let mut w = 0;
                for i in 0..cnt { if pins[i] != a1 { pins[w] = pins[i]; w += 1; } }
                cnt = w;
            }
            save_pins(meta, &pins[..cnt])?;
            th.save(meta)?;
        }
        b"hide" | b"unhide" => {
            let hide = action == b"hide";
            if a2 == 0 {
                let mut th = Thread::load(a1).ok_or(192)?;
                if hide { th.flags |= 4; } else { th.flags &= !4; }
                th.save(meta)?;
            } else {
                let bucket = (a2 - 1) / REPLY_BUCKET;
                let mut items = [empty_reply(); 16];
                let cnt = load_replies_bucket(a1, bucket, &mut items);
                let mut found = false;
                for i in 0..cnt { if items[i].seq == a2 { items[i].hidden = hide; found = true; break; } }
                if !found { return Err(194); }
                save_replies_bucket(meta, a1, bucket, &items[..cnt])?;
            }
        }
        b"resolve" | b"dismiss" => {
            if a1 == 0 || a1 > meta.flag_count { return Err(195); }
            let bucket = (a1 - 1) / FLAG_BUCKET;
            let k = key_num(b'f', bucket);
            let raw = kv_get(k.as_slice()).ok_or(195)?;
            let mut r = BinR::new(raw);
            let cnt = r.u16();
            if !r.ok { return Err(195); }
            let mut w = Buf::with_cap(raw.len() + 64);
            w.u16(cnt);
            let mut found = false;
            for _ in 0..cnt {
                let fid = r.u32();
                let mut st = r.u8();
                let tt = r.u8();
                let tid = r.u32();
                let seq = r.u32();
                let fep = r.u64();
                let rep = r.bstr();
                let reas = r.bstr();
                let mut resv = r.bstr();
                if !r.ok { return Err(195); }
                if fid == a1 {
                    st = if action == b"resolve" { 1 } else { 2 };
                    resv = caller;
                    found = true;
                }
                w.u32(fid); w.u8(st); w.u8(tt); w.u32(tid); w.u32(seq);
                w.u64(fep); w.bstr(rep); w.bstr(reas); w.bstr(resv);
            }
            if !found { return Err(195); }
            kv_put_tracked(meta, k.as_slice(), w.as_slice())?;
        }
        _ => return Err(196),
    }
    append_mod_log(meta, ep, action, target.as_slice(), caller, note)?;
    meta.save()?;
    write_bool(true);
    Ok(())
}

#[inline(never)]
fn push_thread_json(out: &mut Buf, th: &Thread) {
    let au = User::load(th.author);
    out.ju(br#"{"tid":"#, th.tid as u64);
    out.ju(br#","cat":"#, th.cat as u64);
    out.js(br#","author":"#, th.author);
    out.js(br#","author_name":"#, au.name);
    out.ju(br#","author_role":"#, au.role as u64);
    out.ju(br#","created":"#, th.created);
    out.ju(br#","edited":"#, th.edited);
    out.jb(br#","locked":"#, th.locked());
    out.jb(br#","pinned":"#, th.pinned());
    out.jb(br#","hidden":"#, th.hidden());
    out.ji(br#","score":"#, th.score as i64);
    out.ju(br#","tips":"#, th.tips);
    out.ju(br#","replies":"#, th.replies as u64);
    out.js(br#","title":"#, th.title);
    out.js(br#","body":"#, th.body);
    out.js(br#","media":"#, th.media);
    out.push(b'}');
}

#[inline(never)]
fn push_reply_json(out: &mut Buf, rp: &Reply) {
    let au = User::load(rp.author);
    out.ju(br#"{"seq":"#, rp.seq as u64);
    out.ju(br#","parent":"#, rp.parent as u64);
    out.js(br#","author":"#, rp.author);
    out.js(br#","author_name":"#, au.name);
    out.ju(br#","author_role":"#, au.role as u64);
    out.ju(br#","created":"#, rp.created);
    out.ju(br#","edited":"#, rp.edited);
    out.jb(br#","hidden":"#, rp.hidden);
    out.ji(br#","score":"#, rp.score as i64);
    out.ju(br#","tips":"#, rp.tips);
    out.js(br#","body":"#, rp.body);
    out.js(br#","media":"#, rp.media);
    out.push(b'}');
}

#[inline(never)]
fn handle_query(req: &Request) -> Result<(), i32> {
    let meta = Meta::load();
    match find_method(Q_METHODS, req.method).ok_or(98)? {
        0 => {
            let mut out = Buf::with_cap(512);
            out.jb(br#"{"version":"forum-wasm/1","initialized":"#, meta.initialized);
            out.jb(br#","archived":"#, meta.archived);
            out.ju(br#","shard_index":"#, meta.shard_index as u64);
            out.js(br#","owner":"#, meta.owner);
            out.js(br#","title":"#, meta.title);
            out.js(br#","description":"#, meta.desc);
            out.ext(br#","categories":["#);
            let mut first = true;
            for c in meta.cats.split(|&b| b == b'\n') {
                if c.is_empty() { continue; }
                if !first { out.push(b','); }
                first = false;
                out.jstr(c);
            }
            out.js(br#"],"prev_circle":"#, meta.prev);
            out.js(br#","next_circle":"#, meta.next);
            out.ju(br#","thread_count":"#, meta.thread_count as u64);
            out.ju(br#","post_count":"#, meta.post_count as u64);
            out.ju(br#","flag_count":"#, meta.flag_count as u64);
            out.ju(br#","mod_count":"#, meta.mod_count as u64);
            out.ju(br#","user_count":"#, meta.user_count as u64);
            out.ju(br#","kv_entries":"#, meta.kv_entries as u64);
            out.ju(br#","kv_bytes":"#, meta.kv_bytes);
            out.ju(br#","privacy_mode":"#, meta.privacy_mode as u64);
            out.jb(br#","gated":"#, meta.gated);
            out.js(br#","salt":"#, meta.salt);
            out.ju(br#","media_count":"#, meta.media_count as u64);
            out.ju(br#","epoch":"#, current_epoch());
            out.push(b'}');
            write_str(out.as_slice());
            Ok(())
        }

        1 => {
            let addr = param_bytes(req, 0)?;
            let dk = key_pref(b'd', addr);
            let rk = key_pref(b'r', addr);
            let main = kv_get(dk.as_slice()).unwrap_or(&[]);
            let poster = kv_get(rk.as_slice()).unwrap_or(&[]);
            let mut out = Buf::with_cap(160);
            out.js(br#"{"addr":"#, addr);
            out.js(br#","main":"#, main);
            out.js(br#","poster":"#, poster);
            out.push(b'}');
            write_str(out.as_slice());
            Ok(())
        }

        2 => {
            let addr = param_bytes(req, 0)?;
            let u = User::load(addr);
            write_bool(is_member_allowed(&meta, addr, u.role));
            Ok(())
        }

        3 => {
            let q = trim_ws(param_bytes(req, 0)?);
            let poster: Option<&[u8]> = if is_valid_addr(q) {
                Some(q)
            } else if let Some(lh) = norm_handle(q) {
                let hk = key_pref(b'h', lh.as_slice());
                kv_get(hk.as_slice())
            } else {
                None
            };
            if let Some(p) = poster {
                let kk = key_pref(b'k', p);
                if let Some(raw) = kv_get(kk.as_slice()) {
                    let mut r = BinR::new(raw);
                    let handle = r.bstr();
                    let main_addr = r.bstr();
                    let proof_tx = r.bstr();
                    let vault = r.bstr();
                    let mut out = Buf::with_cap(160 + vault.len());
                    out.jb(br#"{"exists":"#, true);
                    out.js(br#","poster":"#, p);
                    out.js(br#","handle":"#, handle);
                    out.js(br#","main_addr":"#, main_addr);
                    out.js(br#","proof_tx":"#, proof_tx);
                    out.js(br#","vault":"#, vault);
                    out.push(b'}');
                    write_str(out.as_slice());
                    return Ok(());
                }
            }
            write_str(br#"{"exists":false}"#);
            Ok(())
        }

        4 => {
            let tid = param_u32(req, 0)?;
            let Some(th) = Thread::load(tid) else { write_str(b"null"); return Ok(()); };
            let mut out = Buf::with_cap(512);
            push_thread_json(&mut out, &th);
            write_str(out.as_slice());
            Ok(())
        }

        5 => {
            let cat = param_opt_i64(req, 0, -1);
            let page = param_opt_u32(req, 1, 1).max(1);
            let limit = param_opt_u32(req, 2, 20).clamp(1, 25) as usize;
            let start = ((page - 1) as usize) * limit;
            let mut pins = [0u32; 16];
            let pcnt = load_pins(&mut pins);
            let mut ids = [0u32; 25];
            let mut id_cnt = 0usize;
            let mut total = 0usize;

            let mut consider = |tid: u32| -> bool {
                if cat >= 0 {
                    let Some(th) = Thread::load(tid) else { return false; };
                    if th.cat != cat as u16 { return false; }
                }
                if total >= start && id_cnt < limit {
                    ids[id_cnt] = tid;
                    id_cnt += 1;
                }
                total += 1;
                id_cnt >= limit
            };

            for i in (0..pcnt).rev() {
                let pid = pins[i];
                if pid >= 1 && pid <= meta.thread_count { let _ = consider(pid); }
            }
            let mut tid = meta.thread_count;
            let mut scanned = 0u32;
            while tid >= 1 {
                let mut is_pin = false;
                for i in 0..pcnt { if pins[i] == tid { is_pin = true; break; } }
                if !is_pin {
                    let full = consider(tid);
                    scanned += 1;
                    if cat < 0 && full { break; }
                    if cat >= 0 && scanned >= 400 { break; }
                }
                tid -= 1;
            }
            if cat < 0 { total = meta.thread_count as usize; }

            let mut out = Buf::with_cap(2048);
            out.ju(br#"{"shard_index":"#, meta.shard_index as u64);
            out.ju(br#","total":"#, total as u64);
            out.ju(br#","page":"#, page as u64);
            out.ju(br#","limit":"#, limit as u64);
            out.ext(br#","threads":["#);
            let mut first = true;
            for i in 0..id_cnt {
                if let Some(th) = Thread::load(ids[i]) {
                    if !first { out.push(b','); }
                    first = false;
                    push_thread_json(&mut out, &th);
                }
            }
            out.ext(b"]}");
            write_str(out.as_slice());
            Ok(())
        }

        6 => {
            let tid = param_u32(req, 0)?;
            let offset = param_opt_u32(req, 1, 0);
            let limit = param_opt_u32(req, 2, 50).clamp(1, 50);
            let total = Thread::load(tid).map(|t| t.replies).unwrap_or(0);
            let mut out = Buf::with_cap(2048);
            out.ju(br#"{"tid":"#, tid as u64);
            out.ju(br#","total":"#, total as u64);
            out.ju(br#","offset":"#, offset as u64);
            out.ju(br#","limit":"#, limit as u64);
            out.ext(br#","replies":["#);
            if total > 0 && offset < total {
                let first_seq = offset + 1;
                let last_seq = offset.saturating_add(limit).min(total);
                let b_start = (first_seq - 1) / REPLY_BUCKET;
                let b_end = (last_seq - 1) / REPLY_BUCKET;
                let mut first = true;
                for b in b_start..=b_end {
                    let mut items = [empty_reply(); 16];
                    let cnt = load_replies_bucket(tid, b, &mut items);
                    for i in 0..cnt {
                        if items[i].seq >= first_seq && items[i].seq <= last_seq {
                            if !first { out.push(b','); }
                            first = false;
                            push_reply_json(&mut out, &items[i]);
                        }
                    }
                }
            }
            out.ext(b"]}");
            write_str(out.as_slice());
            Ok(())
        }

        7 => {
            let addr = param_bytes(req, 0)?;
            let u = User::load(addr);
            let mut out = Buf::with_cap(256);
            out.js(br#"{"addr":"#, addr);
            out.jb(br#","exists":"#, u.exists);
            out.ju(br#","role":"#, u.role as u64);
            out.jb(br#","banned":"#, u.banned);
            out.ju(br#","joined":"#, u.joined);
            out.ji(br#","rep":"#, u.rep as i64);
            out.ju(br#","posts":"#, u.posts as u64);
            out.ju(br#","tips_in":"#, u.tips_in);
            out.ju(br#","tips_out":"#, u.tips_out);
            out.js(br#","name":"#, u.name);
            out.js(br#","bio":"#, u.bio);
            out.push(b'}');
            write_str(out.as_slice());
            Ok(())
        }

        8 => {
            let tt = param_u32(req, 0)?;
            let tid = param_u32(req, 1)?;
            let seq = param_u32(req, 2)?;
            let addr = param_bytes(req, 3)?;
            let ttype = if tt == 0 { 0u8 } else { 1u8 };
            let vseq = if ttype == 0 { 0 } else { seq };
            let vk = key_vote(ttype, tid, vseq);
            let mut val: i64 = 0;
            if let Some(raw) = kv_get(vk.as_slice()) {
                let mut r = BinR::new(raw);
                let cnt = r.u16();
                if r.ok {
                    for _ in 0..cnt {
                        let a = r.bstr();
                        let v = r.u8();
                        if !r.ok { break; }
                        if a == addr { val = (v as i8) as i64; break; }
                    }
                }
            }
            write_i64(val);
            Ok(())
        }

        9 => {
            let offset = param_opt_u32(req, 0, 0);
            let limit = param_opt_u32(req, 1, 30).clamp(1, 50);
            let total = meta.flag_count;
            let mut out = Buf::with_cap(1024);
            out.ju(br#"{"total":"#, total as u64);
            out.ext(br#","flags":["#);
            if total > 0 && offset < total {
                let high = total - offset;
                let low = high.saturating_sub(limit - 1).max(1);
                let mut first = true;
                for b in ((low - 1) / FLAG_BUCKET..=(high - 1) / FLAG_BUCKET).rev() {
                    let k = key_num(b'f', b);
                    let Some(raw) = kv_get(k.as_slice()) else { continue; };
                    let mut r = BinR::new(raw);
                    let cnt = (r.u16() as usize).min(32);
                    if !r.ok { continue; }
                    let mut tmp = Buf::with_cap(512);
                    let mut spans = [(0usize, 0usize); 32];
                    let mut got = 0;
                    for _ in 0..cnt {
                        let (fid, st, tt, tid, seq, fep, rep, reas, resv) =
                            (r.u32(), r.u8(), r.u8(), r.u32(), r.u32(), r.u64(), r.bstr(), r.bstr(), r.bstr());
                        if !r.ok { break; }
                        if fid >= low && fid <= high {
                            let s0 = tmp.len;
                            tmp.ju(br#"{"fid":"#, fid as u64);
                            tmp.ju(br#","status":"#, st as u64);
                            tmp.ju(br#","tt":"#, tt as u64);
                            tmp.ju(br#","tid":"#, tid as u64);
                            tmp.ju(br#","seq":"#, seq as u64);
                            tmp.ju(br#","epoch":"#, fep);
                            tmp.js(br#","reporter":"#, rep);
                            tmp.js(br#","reason":"#, reas);
                            tmp.js(br#","resolver":"#, resv);
                            tmp.push(b'}');
                            spans[got] = (s0, tmp.len);
                            got += 1;
                        }
                    }
                    let ts = tmp.as_slice();
                    for i in (0..got).rev() {
                        if !first { out.push(b','); }
                        first = false;
                        out.ext(&ts[spans[i].0..spans[i].1]);
                    }
                }
            }
            out.ext(b"]}");
            write_str(out.as_slice());
            Ok(())
        }

        10 => {
            let offset = param_opt_u32(req, 0, 0);
            let limit = param_opt_u32(req, 1, 30).clamp(1, 50);
            let total = meta.mod_count;
            let mut out = Buf::with_cap(1024);
            out.ju(br#"{"total":"#, total as u64);
            out.ext(br#","logs":["#);
            if total > 0 && offset < total {
                let high = total - offset;
                let low = high.saturating_sub(limit - 1).max(1);
                let mut first = true;
                for b in ((low - 1) / MOD_BUCKET..=(high - 1) / MOD_BUCKET).rev() {
                    let k = key_num(b'l', b);
                    let Some(raw) = kv_get(k.as_slice()) else { continue; };
                    let mut r = BinR::new(raw);
                    let cnt = (r.u16() as usize).min(32);
                    if !r.ok { continue; }
                    let mut tmp = Buf::with_cap(512);
                    let mut spans = [(0usize, 0usize); 32];
                    let mut got = 0;
                    for _ in 0..cnt {
                        let (mid, mep, act, tgt, actor, note) =
                            (r.u32(), r.u64(), r.bstr(), r.bstr(), r.bstr(), r.bstr());
                        if !r.ok { break; }
                        if mid >= low && mid <= high {
                            let s0 = tmp.len;
                            tmp.ju(br#"{"mid":"#, mid as u64);
                            tmp.ju(br#","epoch":"#, mep);
                            tmp.js(br#","action":"#, act);
                            tmp.js(br#","target":"#, tgt);
                            tmp.js(br#","actor":"#, actor);
                            tmp.js(br#","note":"#, note);
                            tmp.push(b'}');
                            spans[got] = (s0, tmp.len);
                            got += 1;
                        }
                    }
                    let ts = tmp.as_slice();
                    for i in (0..got).rev() {
                        if !first { out.push(b','); }
                        first = false;
                        out.ext(&ts[spans[i].0..spans[i].1]);
                    }
                }
            }
            out.ext(b"]}");
            write_str(out.as_slice());
            Ok(())
        }

        11 => {
            let mid = param_u32(req, 0)?;
            let k = key_num(b'x', mid);
            let Some(raw) = kv_get(k.as_slice()) else { write_str(b""); return Ok(()); };
            let mut r = BinR::new(raw);
            let ct = r.bstr();
            let data = r.bstr();
            if !r.ok { write_str(b""); return Ok(()); }
            let mut out = Buf::with_cap(ct.len() + data.len() + 2);
            out.ext(ct);
            out.push(b'\n');
            out.ext(data);
            write_str(out.as_slice());
            Ok(())
        }

        _ => Err(98),
    }
}
