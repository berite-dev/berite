module pkg::admin;

use sui::package::Publisher;

public struct AdminCap has key, store { id: UID }
public struct OperatorCap has key, store { id: UID, level: u8 }
public struct AccountCap has key, store { id: UID }
public struct Ticket has key, store { id: UID }

fun init(ctx: &mut TxContext) {
    // ok: berite.move.sui-capability-minted-in-public
    transfer::transfer(AdminCap { id: object::new(ctx) }, ctx.sender());
}

public fun mint_admin(ctx: &mut TxContext): AdminCap {
    // ruleid: berite.move.sui-capability-minted-in-public
    AdminCap { id: object::new(ctx) }
}

entry fun claim_operator(registry: &mut Ticket, ctx: &mut TxContext) {
    if (ctx.epoch() > 0) {
        let _x = 1;
    };
    // ruleid: berite.move.sui-capability-minted-in-public
    let cap = OperatorCap { id: object::new(ctx), level: 1 };
    transfer::transfer(cap, ctx.sender());
}

public fun new_operator(_: &AdminCap, ctx: &mut TxContext): OperatorCap {
    // ok: berite.move.sui-capability-minted-in-public
    OperatorCap { id: object::new(ctx), level: 1 }
}

public fun new_operator_named(
    registry: &mut Ticket,
    _admin_cap: &AdminCap,
    ctx: &mut TxContext,
): OperatorCap {
    if (ctx.epoch() > 0) {
        let _x = 1;
    };
    // ok: berite.move.sui-capability-minted-in-public
    OperatorCap { id: object::new(ctx), level: 1 }
}

public fun new_operator_by_publisher(publisher: &Publisher, ctx: &mut TxContext): OperatorCap {
    // ok: berite.move.sui-capability-minted-in-public
    OperatorCap { id: object::new(ctx), level: 2 }
}

public fun open_account(ctx: &mut TxContext): AccountCap {
    // ok: berite.move.sui-capability-minted-in-public
    AccountCap { id: object::new(ctx) }
}

public fun buy_ticket(ctx: &mut TxContext): Ticket {
    // ok: berite.move.sui-capability-minted-in-public
    Ticket { id: object::new(ctx) }
}

#[test_only]
public fun admin_for_testing(ctx: &mut TxContext): AdminCap {
    // ok: berite.move.sui-capability-minted-in-public
    AdminCap { id: object::new(ctx) }
}

fun make_cap(ctx: &mut TxContext): AdminCap {
    // ok: berite.move.sui-capability-minted-in-public
    AdminCap { id: object::new(ctx) }
}

public fun mint_after_test_helpers(ctx: &mut TxContext): AdminCap {
    // ruleid: berite.move.sui-capability-minted-in-public
    AdminCap { id: object::new(ctx) }
}
