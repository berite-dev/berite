# Berite rules for Move

Opengrep rules that Berite runs on Move smart contracts (`.move` files), for both dialects: Aptos Move and Sui Move.
They cover:

- functions anyone can call that pay out with stored authority or hand out admin rights;
- capability objects minted outside `init`;
- clock times and transaction values used as randomness, and `Random` in public functions;
- left shifts, the one arithmetic operator Move doesn't check for overflow.

Rule ids start with `berite.move.`, then `aptos-` or `sui-`, for example `berite.move.sui-missing-authorization`.

## Run the tests

```sh
sh rules/test.sh move
```

Each rule `<name>.yaml` has a test file next to it: `<name>.move`. A line marked `ruleid:` must be flagged, and a line
marked `ok:` must not.

## One pattern kind, two dialects

All rules here are pattern rules. Aptos and Sui Move share the `.move` extension, but Opengrep has a parser for each,
and each fails on most files of the other dialect. So every rule carries a dialect guard: a whole-file regex the rule
must also match. Aptos rules need a file that names an `aptos_...::` module or takes a `&signer`; Sui rules need a file
that names `sui::` or `TxContext`. Opengrep skips parsing a file that doesn't match, so the other dialect's parser
never runs on it and never reports false coverage gaps. `gen.py` writes the guards and the test skip (`tests/`,
`*_tests.move`, `*_test.move`) into each rule between the `>>> shared` and `<<< shared` comments.

### Aptos

| Rule | Finds | Severity | Confidence |
|---|---|---|---|
| aptos-missing-signer-check | a public or entry function that pays out with a stored signer (SignerCapability, ExtendRef) to an address parameter, or an entry function that sets an owner or admin field, with no `signer::address_of`, `object::is_owner` or check of its `&signer` | High | Medium |
| aptos-predictable-randomness | `timestamp::now_*`, the block height or the transaction hash used as a random value | Medium | Medium |
| aptos-shift-overflow | `x << n` with no bound check in the function | Low | Low |

### Sui

| Rule | Finds | Severity | Confidence |
|---|---|---|---|
| sui-missing-authorization | a public or entry function that takes coins from an object's balance and sends them to an address parameter, with no sender check and no capability parameter | High | Medium |
| sui-capability-minted-in-public | an admin-like capability (`AdminCap`, `OwnerCap`, `TreasuryCap`-style names) created in a public or entry function other than `init`, with no capability parameter | High | Medium |
| sui-random-in-public-function | a public function that takes `&Random` | Medium | High |
| sui-predictable-randomness | the clock time, epoch, transaction digest or a fresh object address used as a random value | Medium | Medium |
| sui-shift-overflow | `x << n` with no bound check in the function | Low | Low |

A function "checks" its caller when it reads the sender (`ctx.sender()`, `tx_context::sender`), the signer's address,
or an object's owner, or when it takes a capability by reference (`_: &AdminCap`, `_cap: &PauseCap`, `&Publisher`).
Randomness rules look only at functions and variables named for randomness (`random`, `lottery`, `winner`, `roll`,
`seed`, `draw`, `pick` and similar), where the value is taken modulo, hashed or stored under such a name.

## Known limits

- Opengrep's Move patterns match a function with a return type only if the pattern names one, so every function shape
  is written twice (with `: $_` and without).
- The checks are by shape, not by data flow: a sender check that doesn't guard the payout still counts as a check.
- Opengrep's Aptos parser fails on a cast written after a closing bracket (`(x << 16) as u64`) and on some newer
  syntax; its Sui parser fails on `abort` without an error code. Such a file is a coverage gap; the rest of it is still
  checked.
- A Move file that names neither dialect (plain `std` code) is not parsed at all; no rule here could match it.

## Licence

AGPL-3.0, see LICENSE. Written from scratch from the Move book, the Aptos and Sui framework documentation and the
CWE texts: never copy from semgrep-rules, opengrep-rules, the Semgrep Registry or any other rule set.
