module 0xcafe::vault {
    use std::signer;
    use aptos_framework::account;
    use aptos_framework::coin;
    use aptos_framework::object;
    use aptos_framework::primary_fungible_store;
    use aptos_framework::aptos_coin::AptosCoin;

    struct Vault has key {
        cap: account::SignerCapability,
        admin: address,
    }

    struct Config has key {
        owner: address,
        fee: u64,
        payee: address,
    }

    public entry fun drain(to: address, amount: u64) acquires Vault {
        let v = borrow_global<Vault>(@0xcafe);
        let s = account::create_signer_with_capability(&v.cap);
        // ruleid: berite.move.aptos-missing-signer-check
        coin::transfer<AptosCoin>(&s, to, amount);
    }

    public fun pay_out(meta: object::Object<object::ObjectCore>, to: address, amount: u64): u64 acquires Vault {
        let s = account::create_signer_with_capability(&borrow_global<Vault>(@0xcafe).cap);
        // ruleid: berite.move.aptos-missing-signer-check
        primary_fungible_store::transfer(&s, meta, to, amount);
        amount
    }

    public entry fun drain_checked(admin: &signer, to: address, amount: u64) acquires Vault {
        let v = borrow_global<Vault>(@0xcafe);
        assert!(signer::address_of(admin) == v.admin, 1);
        let s = account::create_signer_with_capability(&v.cap);
        // ok: berite.move.aptos-missing-signer-check
        coin::transfer<AptosCoin>(&s, to, amount);
    }

    public entry fun drain_by_helper(admin: &signer, to: address, amount: u64) acquires Vault {
        assert_admin(admin);
        let s = account::create_signer_with_capability(&borrow_global<Vault>(@0xcafe).cap);
        // ok: berite.move.aptos-missing-signer-check
        coin::transfer<AptosCoin>(&s, to, amount);
    }

    public entry fun pay_fee(amount: u64) acquires Vault, Config {
        let s = account::create_signer_with_capability(&borrow_global<Vault>(@0xcafe).cap);
        // ok: berite.move.aptos-missing-signer-check
        coin::transfer<AptosCoin>(&s, borrow_global<Config>(@0xcafe).payee, amount);
    }

    public entry fun set_admin(new_admin: address) acquires Vault {
        // ruleid: berite.move.aptos-missing-signer-check
        borrow_global_mut<Vault>(@0xcafe).admin = new_admin;
    }

    public entry fun set_fee(fee: u64) acquires Config {
        // ok: berite.move.aptos-missing-signer-check
        borrow_global_mut<Config>(@0xcafe).fee = fee;
    }

    entry fun take_over(new_owner: address) acquires Config {
        let c = borrow_global_mut<Config>(@0xcafe);
        // ruleid: berite.move.aptos-missing-signer-check
        c.owner = new_owner;
    }

    entry fun hand_over(caller: &signer, new_owner: address) acquires Config {
        let c = borrow_global_mut<Config>(@0xcafe);
        assert!(signer::address_of(caller) == c.owner, 2);
        // ok: berite.move.aptos-missing-signer-check
        c.owner = new_owner;
    }

    public fun transfer_with_ref(r: &object::TransferRef, c: &mut Config, to: address) {
        // ok: berite.move.aptos-missing-signer-check
        c.owner = to;
    }

    fun internal_pay(to: address, amount: u64) acquires Vault {
        let s = account::create_signer_with_capability(&borrow_global<Vault>(@0xcafe).cap);
        // ok: berite.move.aptos-missing-signer-check
        coin::transfer<AptosCoin>(&s, to, amount);
    }

    fun assert_admin(admin: &signer) acquires Vault {
        assert!(signer::address_of(admin) == borrow_global<Vault>(@0xcafe).admin, 1);
    }
}
