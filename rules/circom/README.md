# Berite rules for Circom

Opengrep rules that Berite runs on Circom circuits (`.circom` files). They cover the ways a circuit ends up
underconstrained: values a dishonest prover can choose freely while the proof still verifies.

Rule ids start with `berite.circom.`, for example `berite.circom.unconstrained-assignment`.

## Run the tests

```sh
sh rules/test.sh circom
```

Each rule `<name>.yaml` has a test file next to it: `<name>.circom`. A line marked `ruleid:` must be flagged, and a
line marked `ok:` must not.

## Pattern rules

All rules here are pattern rules: a circuit has no request data, the prover controls every witness value.

| Rule | Finds | Severity | Confidence |
|---|---|---|---|
| unconstrained-assignment | a signal set with `<--` that no `===`, `<==` or `==>` in the template names | High | Medium |
| assert-on-signal | `assert(...)` on a signal: it runs only during witness generation and adds no constraint | Medium | Medium |
| field-overflow-bits | `Num2Bits` or `Bits2Num` over 253 bits without an `AliasCheck`, or a comparator (`LessThan` and friends) over 252 bits | Medium | High |
| division-unchecked-zero | a witness `<--` that divides by a non-constant with no `!= 0` guard | Low | Low |
| assign-instead-of-constrain | `<--` with a quadratic expression where `<==` would also constrain it | Low | Medium |

## Known limits

- A constraint counts when it names the signal anywhere in the same template; whether it pins the value down is not
  checked. A signal constrained only in another template (through a component) is flagged.
- Opengrep's Circom parser reads `a === b[0]` as `(a === b)[0]`; the rules match inside such statements, so this
  doesn't cause false findings.
- division-unchecked-zero is Low: in most circuits the constraint next to the division fails when the divisor is zero,
  so a zero divisor only matters when the numerator can be zero too.
- Opengrep parses some hex numbers in Circom only in part; such a file is a coverage gap.

## Licence

AGPL-3.0, see LICENSE. Written from scratch from the Circom documentation and the CWE texts: never copy from
semgrep-rules, opengrep-rules, the Semgrep Registry, circomspect or any other rule set.
