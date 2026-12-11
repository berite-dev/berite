#!/usr/bin/env python3
# gen.py: writes the shared Apex request-source and sanitizer blocks into every taint rule between their marker
# comments, so each block has one source of truth (rules/apex/README.md). Run after editing SOURCES or SANITIZERS.
# Licence: AGPL-3.0.
import glob, re, sys

SOURCES = r'''    # >>> shared Apex request sources (rules/apex/README.md); edit in gen.py, not here
    pattern-sources:
      # the current Visualforce page request: URL parameters, headers, cookies, the URL itself
      - pattern: ApexPages.currentPage()
      # the request of an Apex REST service: parameters, body, headers, URI
      - pattern: RestContext.request
      - pattern: System.RestContext.request
      # parameters of methods a browser, a Lightning component or an outside caller can call directly; a number,
      # boolean, id or date can't carry an attack string
      - patterns:
          - pattern-either:
              - pattern-inside: |
                  @$A
                  $RET $M(..., $T $P, ...) { ... }
              - pattern-inside: |
                  @$A(...)
                  $RET $M(..., $T $P, ...) { ... }
          - metavariable-regex:
              metavariable: $A
              regex: (?i)^(AuraEnabled|RemoteAction|HttpGet|HttpPost|HttpPut|HttpPatch|HttpDelete|InvocableMethod)$
          - metavariable-regex:
              metavariable: $T
              regex: (?i)^(?!(Integer|Long|Decimal|Double|Boolean|Id|Date|Datetime|Time)$)
          - pattern: $P
          # after an if that matches it against a fixed pattern (if (!P.matcher(x).matches()) throw ...)
          - pattern-not-inside: |
              if (<... $PAT.matcher($P).matches() ...>) { ... }
              ...
    # <<< shared Apex request sources
'''

# Values that can't carry an attack string: numbers, ids, booleans and dates parsed from a string, and the result of a
# call whose name says it checks or cleans the value. Each rule puts this block under its pattern-sanitizers key.
SANITIZERS = r'''    # >>> shared Apex sanitizers (rules/apex/README.md); edit in gen.py, not here
      - patterns:
          - pattern: $T.valueOf(...)
          - metavariable-regex:
              metavariable: $T
              regex: (?i)^(Integer|Long|Decimal|Double|Boolean|Id|Date|Datetime)$
      - patterns:
          - pattern-either:
              - pattern: $F(...)
              - pattern: $O.$F(...)
          - metavariable-regex:
              metavariable: $F
              regex: (?i)^((is|has|equals|contains|startsWith|endsWith)([A-Z_]\w*)?|(?!.*unsafe).*(safe|sanitiz|validat|allowed|allowlist|whitelist).*)$
      # a record's Id field holds an 18-character id, never text a user chose
      - patterns:
          - pattern: $O.$F
          - metavariable-regex:
              metavariable: $F
              regex: (?i)^id$
    # <<< shared Apex sanitizers
'''

for f in sorted(glob.glob(sys.argv[1] + '/*.yaml')):
    t = open(f).read()
    n = re.sub(r'    # >>> shared Apex request sources.*?    # <<< shared Apex request sources\n', lambda m: SOURCES, t, flags=re.S)
    n = re.sub(r'    # >>> shared Apex sanitizers.*?    # <<< shared Apex sanitizers\n', lambda m: SANITIZERS, n, flags=re.S)
    if n != t:
        open(f, 'w').write(n)
        print('updated', f)
