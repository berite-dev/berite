#!/usr/bin/env python3
# gen.py: writes the shared Solidity access-check block into every rule between the marker comments, so the block has
# one source of truth (rules/solidity/README.md). Run after editing ACCESS or TESTSKIP. Licence: AGPL-3.0.
import glob, re, sys

ACCESS = '''        # >>> shared Solidity access checks (rules/solidity/README.md); edit in gen.py, not here
        # not in a function guarded by an access modifier (onlyOwner, onlyRole(...), auth, ...)
        - not:
            all:
              - inside: 'function $FN(...) $MOD(...) { ... }'
            where:
              - metavariable: $MOD
                regex: ^(?i)(only(?!(proxy|initializing|delegatecall|delegated|notdelegated|eoa|initialized|once)$)|.*(auth|owner|admin|role|govern|guardian|operator|restricted|whitelist|allowlist|permission|keeper|manager|controller|minter|dao|timelock))
        # nor after a check of msg.sender in the body
        - not:
            inside: |
              require(<... msg.sender ...>, ...);
              ...
        - not:
            inside: |
              if (<... msg.sender ...>) $THEN;
              ...
        - not:
            all:
              - inside: |
                  $CHK(...);
                  ...
            where:
              - metavariable: $CHK
                regex: ^_?(check|only|require|authorize|auth|assert)
        # nor in a function only this contract can reach
        - not:
            inside: 'function $FN(...) internal { ... }'
        - not:
            inside: 'function $FN(...) private { ... }'
        # nor in a test contract
        - not:
            inside: 'contract $TC is ..., Test, ... { ... }'
        # <<< shared Solidity access checks
'''

TESTSKIP = '''    # >>> shared Solidity test skip (rules/solidity/README.md); edit in gen.py, not here
    # Foundry tests and scripts; each rule also skips contracts that inherit forge-std's Test
    paths:
      exclude: ["*.t.sol", "*.s.sol"]
    # <<< shared Solidity test skip
'''

for f in sorted(glob.glob(sys.argv[1] + '/*.yaml')):
    t = open(f).read()
    n = re.sub(r'        # >>> shared Solidity access checks.*?        # <<< shared Solidity access checks\n', lambda m: ACCESS, t, flags=re.S)
    n = re.sub(r'    # >>> shared Solidity test skip.*?    # <<< shared Solidity test skip\n', lambda m: TESTSKIP, n, flags=re.S)
    if n != t:
        open(f, 'w').write(n)
