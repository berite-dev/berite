// Test cases for berite.rust.unsafe-transmute (opengrep --test). AGPL-3.0, see LICENSE.
use std::mem;

fn as_state(v: u8) -> State {
    // ruleid: berite.rust.unsafe-transmute
    unsafe { mem::transmute::<u8, State>(v) }
}

fn bits(f: f32) -> u32 {
    // ruleid: berite.rust.unsafe-transmute
    let a: u32 = unsafe { std::mem::transmute(f) };
    // ok: berite.rust.unsafe-transmute
    let b = f.to_bits();
    b
}
