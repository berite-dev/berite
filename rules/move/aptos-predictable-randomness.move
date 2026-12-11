module 0xcafe::lottery {
    use std::signer;
    use std::vector;
    use aptos_framework::timestamp;
    use aptos_framework::transaction_context;
    use aptos_framework::randomness;

    struct Pot has key {
        players: vector<address>,
        last_draw: u64,
    }

    public entry fun pick_winner(caller: &signer) acquires Pot {
        let pot = borrow_global_mut<Pot>(signer::address_of(caller));
        let n = vector::length(&pot.players);
        // ruleid: berite.move.aptos-predictable-randomness
        let i = timestamp::now_microseconds() % n;
        // ok: berite.move.aptos-predictable-randomness
        pot.last_draw = timestamp::now_seconds();
    }

    public entry fun play(caller: &signer) {
        // ruleid: berite.move.aptos-predictable-randomness
        let roll = (timestamp::now_seconds() % 6) + 1;
        // ruleid: berite.move.aptos-predictable-randomness
        let seed = transaction_context::get_transaction_hash();
        // ok: berite.move.aptos-predictable-randomness
        let started = timestamp::now_seconds();
    }

    #[randomness]
    entry fun fair_pick(caller: &signer) acquires Pot {
        let pot = borrow_global_mut<Pot>(signer::address_of(caller));
        // ok: berite.move.aptos-predictable-randomness
        let i = randomness::u64_range(0, vector::length(&pot.players));
        // ok: berite.move.aptos-predictable-randomness
        pot.last_draw = timestamp::now_seconds();
    }

    public fun expired(deadline: u64): bool {
        // ok: berite.move.aptos-predictable-randomness
        timestamp::now_seconds() > deadline
    }

    public fun random_slot(n: u64): u64 {
        // ruleid: berite.move.aptos-predictable-randomness
        timestamp::now_microseconds() % n
    }

    public fun draw_window_open(start: u64): bool {
        // ok: berite.move.aptos-predictable-randomness
        timestamp::now_seconds() > start
    }
}
