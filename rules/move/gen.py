#!/usr/bin/env python3
# gen.py: writes the shared dialect guards into every Move rule between the marker comments, so each guard has one
# source of truth (rules/move/README.md). Run after editing them. Licence: AGPL-3.0.
#
# Aptos and Sui Move share the .move extension but need different parsers, and each parser fails on most files of the
# other dialect. A guard is a whole-file regex the rule must also match: Opengrep then skips parsing a file without the
# dialect's names, so it never reports the other parser's errors as coverage gaps.
import glob, re, sys

GUARDS = {
    'Aptos': r'''      # >>> shared Aptos guard (rules/move/README.md); edit in gen.py, not here
      # an Aptos module names the Aptos framework or takes a &signer
      - pattern-regex: (?s)\A(?=.*(\baptos_\w+::|&signer\b)).*
      # <<< shared Aptos guard
''',
    'Sui': r'''      # >>> shared Sui guard (rules/move/README.md); edit in gen.py, not here
      # a Sui module names the Sui framework or a TxContext
      - pattern-regex: (?s)\A(?=.*(\bsui::|\bTxContext\b)).*
      # <<< shared Sui guard
''',
}

PATHS = r'''    # >>> shared Move test skip (rules/move/README.md); edit in gen.py, not here
    # Move unit tests run with made-up signers and objects
    paths:
      exclude: ["tests/", "*_tests.move", "*_test.move"]
    # <<< shared Move test skip
'''

for f in sorted(glob.glob(sys.argv[1] + '/*.yaml')):
    t = open(f).read()
    n = t
    for name, block in GUARDS.items():
        n = re.sub(r'      # >>> shared %s guard.*?      # <<< shared %s guard\n' % (name, name), lambda m: block, n,
                   flags=re.S)
    n = re.sub(r'    # >>> shared Move test skip.*?    # <<< shared Move test skip\n', lambda m: PATHS, n, flags=re.S)
    if n != t:
        open(f, 'w').write(n)
