module pkg::lottery;

use sui::clock::{Self, Clock};

public struct Pot has key { id: UID, players: vector<address>, last_draw: u64 }

public fun pick_winner(pot: &mut Pot, c: &Clock, _ctx: &mut TxContext): address {
    let n = pot.players.length();
    // ruleid: berite.move.sui-predictable-randomness
    let i = clock::timestamp_ms(c) % n;
    // ok: berite.move.sui-predictable-randomness
    pot.last_draw = c.timestamp_ms();
    pot.players[i]
}

public fun play(ctx: &mut TxContext) {
    // ruleid: berite.move.sui-predictable-randomness
    let seed = ctx.digest();
    // ruleid: berite.move.sui-predictable-randomness
    let roll = tx_context::epoch(ctx) % 6;
    // ok: berite.move.sui-predictable-randomness
    let started = ctx.epoch();
}

public fun expired(c: &Clock, deadline: u64): bool {
    // ok: berite.move.sui-predictable-randomness
    c.timestamp_ms() > deadline
}
