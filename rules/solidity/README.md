# Berite rules for Solidity

Opengrep rules that Berite runs on Solidity smart contracts. They cover:

- access control: `tx.origin` checks, and `delegatecall` or `selfdestruct` that any caller can reach;
- external calls: reentrancy after a low-level `.call`, and ignored call results;
- arithmetic in `unchecked` blocks, randomness from block data, and `ecrecover` results.

Rule ids start with `berite.solidity.`, for example `berite.solidity.reentrancy`.

## Run the tests

```sh
sh rules/test.sh solidity
```

Each rule `<name>.yaml` has a test file next to it: `<name>.sol`. A line marked `ruleid:` must be flagged, and a line
marked `ok:` must not.

## Rules

All rules are pattern rules: a contract's inputs are its function arguments and `msg.sender`, so there are no request
sources to follow.

| Rule | Finds | Severity | Confidence |
|---|---|---|---|
| tx-origin-auth | `tx.origin` used to check who may call the code | High | High |
| delegatecall-input | a public or external function that delegatecalls an address its caller passes in, with no access check | High | High |
| selfdestruct-unprotected | `selfdestruct` in a public or external function with no access check | High | Medium |
| reentrancy | a state write after a low-level `.call`, in a function without a reentrancy guard | High | Medium |
| unchecked-arithmetic-input | an argument of a public or external function used in arithmetic inside `unchecked`, with no bounds check before it | High | Medium |
| weak-randomness | a random number made from block data (`block.timestamp`, `blockhash`, `block.prevrandao`) | High | Medium |
| unchecked-call-result | the success flag of a low-level `call`, `delegatecall` or `send` ignored | Medium | High |
| ecrecover-zero-address | the address `ecrecover` returns used without a check against `address(0)` | Medium | Medium |

## Shared blocks

`gen.py` writes two blocks into the rules, between the comments `>>> shared Solidity access checks` /
`<<< shared Solidity access checks` and `>>> shared Solidity test skip` / `<<< shared Solidity test skip`:

- access checks (delegatecall-input, selfdestruct-unprotected): a function is guarded when it has an access modifier
  (`onlyOwner`, `onlyRole(...)`, `auth`, a name with owner, admin, role, govern...), checks `msg.sender` in a
  `require` or `if`, calls a `_check*`/`_only*`/`_require*` helper, or is `internal` or `private`;
- test skip (every rule): Foundry tests and scripts (`*.t.sol`, `*.s.sol`) and contracts that inherit `Test`.

### Change a block

1. Edit `ACCESS` or `TESTSKIP` in `rules/solidity/gen.py`, never the blocks inside a rule.
2. Run `python3 rules/solidity/gen.py rules/solidity`.
3. Run the tests.

## Known limits

- The rules read one function at a time: a guard set in a base contract's modifier with an unusual name, or a
  reentrancy across two functions, is missed.
- reentrancy only looks at a low-level `.call` followed by a mapping write (`balances[a] = 0`, `delete m[k]`);
  `transfer`/`send`, calls through an interface and writes to plain state variables are not checked.
- Opengrep 2.x parses some newer syntax only in part (named mapping parameters, `assembly ("memory-safe")`,
  `layout at`); Berite shows those files as a coverage gap.
- Several rules use Opengrep's `match:` syntax, the only way to negate a modifier checked by a regex.

## Licence

AGPL-3.0, see LICENSE. Written from scratch from the Solidity documentation, the SWC registry descriptions and the CWE
texts: never copy from semgrep-rules, opengrep-rules, the Semgrep Registry, Slither or Solhint rules.
