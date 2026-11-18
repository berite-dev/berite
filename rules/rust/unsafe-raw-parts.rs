// Test cases for berite.rust.unsafe-raw-parts (opengrep --test). AGPL-3.0, see LICENSE.
use std::slice;

fn view(p: *const u8, n: usize, buf: &[u8]) -> &[u8] {
    // ruleid: berite.rust.unsafe-raw-parts
    let a = unsafe { slice::from_raw_parts(p, n) };
    // ok: berite.rust.unsafe-raw-parts
    let b = unsafe { slice::from_raw_parts(buf.as_ptr(), buf.len()) };
    let m = n.min(buf.len());
    // ok: berite.rust.unsafe-raw-parts
    let c = unsafe { slice::from_raw_parts(buf.as_ptr(), m) };
    a
}

fn words(bytes: &[u8]) -> &[u32] {
    let len = bytes.len() / 4;
    // ok: berite.rust.unsafe-raw-parts
    unsafe { slice::from_raw_parts(bytes.as_ptr() as *const u32, len) }
}

fn grow(v: &mut Vec<u8>, n: usize, header_len: usize) {
    // ruleid: berite.rust.unsafe-raw-parts
    unsafe { v.set_len(header_len) };
    // ok: berite.rust.unsafe-raw-parts
    unsafe { v.set_len(0) };
    // ok: berite.rust.unsafe-raw-parts
    unsafe { v.set_len(n - 1) };
}

fn filled(n: usize) -> Vec<u8> {
    let mut v = Vec::with_capacity(n);
    // ok: berite.rust.unsafe-raw-parts
    unsafe { v.set_len(n) };
    v
}
