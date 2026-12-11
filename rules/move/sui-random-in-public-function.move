module pkg::dice;

use sui::random::{Self, Random};

public fun roll(
    // ruleid: berite.move.sui-random-in-public-function
    r: &Random,
    ctx: &mut TxContext,
): u8 {
    let mut g = r.new_generator(ctx);
    g.generate_u8_in_range(1, 6)
}

// ruleid: berite.move.sui-random-in-public-function
public entry fun play(r: &random::Random, ctx: &mut TxContext) {
    let mut g = random::new_generator(r, ctx);
    let _x = g.generate_u64();
}

// ok: berite.move.sui-random-in-public-function
entry fun fair_play(r: &Random, ctx: &mut TxContext) {
    let mut g = r.new_generator(ctx);
    let _x = g.generate_u64();
}

// ok: berite.move.sui-random-in-public-function
fun helper(g: &mut random::RandomGenerator): u64 {
    g.generate_u64()
}
