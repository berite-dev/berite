module 0xcafe::fixed {
    use aptos_std::math64;

    const MAX_U64: u128 = 18446744073709551615;
    const E_OVERFLOW: u64 = 1;

    public fun to_fixed(x: u64): u64 {
        // ruleid: berite.move.aptos-shift-overflow
        x << 32
    }

    public fun scale(x: u128, bits: u8): u128 {
        // ruleid: berite.move.aptos-shift-overflow
        let y = x << bits;
        y
    }

    public fun checked(x: u128): u128 {
        assert!(x <= (MAX_U64 >> 64), E_OVERFLOW);
        // ok: berite.move.aptos-shift-overflow
        x << 64
    }

    public fun mask(bits: u8): u64 {
        // ok: berite.move.aptos-shift-overflow
        (1 << bits) - 1
    }

    public fun widened(x: u64): u256 {
        // ok: berite.move.aptos-shift-overflow
        let w = (x as u256) << 16;
        w
    }
}
