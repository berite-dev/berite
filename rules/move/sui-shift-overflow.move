module pkg::fixed;

const E_OVERFLOW: u64 = 1;

public fun to_fixed(x: u64): u64 {
    // ruleid: berite.move.sui-shift-overflow
    x << 32
}

public fun scale(x: u128, bits: u8, ctx: &TxContext): u128 {
    // ruleid: berite.move.sui-shift-overflow
    let y = x << bits;
    y
}

public fun checked(x: u128): u128 {
    assert!(x <= (0xffffffffffffffff >> 0), E_OVERFLOW);
    // ok: berite.move.sui-shift-overflow
    x << 64
}

public fun mask(bits: u8): u64 {
    // ok: berite.move.sui-shift-overflow
    (1 << bits) - 1
}

public fun widened(x: u64): u256 {
    // ok: berite.move.sui-shift-overflow
    let w = (x as u256) << 16;
    w
}
