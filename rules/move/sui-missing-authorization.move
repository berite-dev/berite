module pkg::vault;

use sui::coin::{Self, Coin};
use sui::balance::{Self, Balance};
use sui::sui::SUI;

public struct AdminCap has key, store { id: UID }
public struct Vault has key { id: UID, funds: Balance<SUI>, owner: address }

public fun withdraw(v: &mut Vault, amount: u64, to: address, ctx: &mut TxContext) {
    let c = coin::take(&mut v.funds, amount, ctx);
    // ruleid: berite.move.sui-missing-authorization
    transfer::public_transfer(c, to);
}

entry fun sweep(v: &mut Vault, to: address, ctx: &mut TxContext) {
    let c = coin::from_balance(v.funds.withdraw_all(), ctx);
    // ruleid: berite.move.sui-missing-authorization
    transfer::public_transfer(c, to);
}

public fun withdraw_split(v: &mut Vault, amount: u64, to: address, ctx: &mut TxContext) {
    let c = v.funds.split(amount).into_coin(ctx);
    // ruleid: berite.move.sui-missing-authorization
    transfer::public_transfer(c, to);
}

public fun withdraw_owner(v: &mut Vault, amount: u64, to: address, ctx: &mut TxContext) {
    assert!(ctx.sender() == v.owner, 0);
    let c = coin::take(&mut v.funds, amount, ctx);
    // ok: berite.move.sui-missing-authorization
    transfer::public_transfer(c, to);
}

public fun withdraw_admin(_: &AdminCap, v: &mut Vault, amount: u64, to: address, ctx: &mut TxContext) {
    let c = coin::take(&mut v.funds, amount, ctx);
    // ok: berite.move.sui-missing-authorization
    transfer::public_transfer(c, to);
}

public fun withdraw_admin_named(v: &mut Vault, _admin_cap: &AdminCap, amount: u64, to: address, ctx: &mut TxContext) {
    let c = coin::take(&mut v.funds, amount, ctx);
    // ok: berite.move.sui-missing-authorization
    transfer::public_transfer(c, to);
}

public fun pay_owner(v: &mut Vault, amount: u64, ctx: &mut TxContext) {
    let c = coin::take(&mut v.funds, amount, ctx);
    // ok: berite.move.sui-missing-authorization
    transfer::public_transfer(c, v.owner);
}

public fun take(v: &mut Vault, amount: u64, ctx: &mut TxContext): Coin<SUI> {
    // ok: berite.move.sui-missing-authorization
    coin::take(&mut v.funds, amount, ctx)
}
