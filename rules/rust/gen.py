#!/usr/bin/env python3
# gen.py: writes the shared Rust request-source block into every taint rule between the two marker comments, so the
# block has one source of truth (rules/rust/README.md). Run after editing SOURCES. Licence: AGPL-3.0.
import glob, re, sys

# Each source family: the lines of a `patterns` list (8-space indent + "- ") that bind $P, the request value.
FAMILIES = [
    '''          - pattern-either:
              - pattern-inside: 'fn $FN(..., $W($P): $E<$X>, ...) { ... }'
              - pattern-inside: 'fn $FN(..., $W($P): $M::$E<$X>, ...) { ... }'
              - pattern-inside: 'fn $FN(..., $P: $E<$X>, ...) { ... }'
              - pattern-inside: 'fn $FN(..., $P: $M::$E<$X>, ...) { ... }'
          - metavariable-regex:
              metavariable: $E
              regex: ^(Query|Path|Json|Form|Multipart|TypedHeader|Request)$
          - metavariable-regex:
              metavariable: $X
              regex: ^(?!([iu](8|16|32|64|128|size)|f32|f64|bool|Uuid|uuid::Uuid)$)
''',
    '''          - pattern-inside: 'fn $FN(..., $P: $T, ...) { ... }'
          - metavariable-regex:
              metavariable: $T
              regex: ^&?(HttpRequest|HeaderMap|Request|Uri|RawQuery|Bytes)$
''',
    # QA-D67-03: #[rocket::get(...)] too
    '''          - pattern-either:
              - pattern-inside: |
                  #[$ROUTE(...)]
                  fn $FN(..., $P: $T, ...) { ... }
              - pattern-inside: |
                  #[$RM::$ROUTE(...)]
                  fn $FN(..., $P: $T, ...) { ... }
          - metavariable-regex:
              metavariable: $ROUTE
              regex: ^(get|post|put|delete|patch|head|route)$
          - metavariable-regex:
              metavariable: $T
              regex: ^(String|&str|&'\\\\w+ str|Option<(String|&str|&'\\\\w+ str)>|Vec<String>|Form<.*>|Json<.*>)$
''',
    # QA-D67-02: Axum's raw-body extractors (String, Bytes) have no attribute or wrapper type, so the parameter name
    # decides. shortcut: a body named otherwise is missed; a non-handler async fn with such a parameter is a source.
    '''          - pattern-inside: 'async fn $FN(..., $P: $T, ...) { ... }'
          - metavariable-regex:
              metavariable: $P
              regex: ^(body|payload|raw_body)$
          - metavariable-regex:
              metavariable: $T
              regex: ^(String|(axum::body::|bytes::)?Bytes)$
''',
]

# QA-D67-01: the parser keeps a format! argument with a method call or an index (owner.into_inner(), p["o"]) as raw
# tokens, so `pattern: $P` never sees it there. The format! call (to the end of its statement) is then a source when
# its first or last such argument starts with $P. shortcut: a middle one of 3+ such arguments, a raw-string format
# string and a closure argument are missed.
FORMAT = r'''          - pattern-either:
              - pattern-regex: 'format!\(\s*"(?:[^"\\]|\\.)*"[^;{}]*?,\s*[&*]*(?P<A>[A-Za-z_]\w*)\s*[.\[][^;{}]*'
              - pattern-regex: 'format!\(\s*"(?:[^"\\]|\\.)*"[^;{}]*,\s*[&*]*(?P<A>[A-Za-z_]\w*)\s*[.\[][^;{}]*'
          - metavariable-comparison:
              comparison: str($A) == str($P)
'''

SOURCES = ('''    # >>> shared Rust request sources (D67, rules/rust/README.md); edit in gen.py, not here
    pattern-sources:
''' + ''.join('      - patterns:\n' + f + '          - pattern: $P\n' + '      - patterns:\n' + f + FORMAT for f in FAMILIES) +
'''    # with --taint-intrafile (the adapter's flag) taint is lost through a closure argument, e.g.
    # req.headers().get(h).and_then(|v| v.to_str().ok()) (measured; opengrep --test runs without the flag)
    pattern-propagators:
      - pattern: let $TO = <... $FROM.$PM(|$PV| $PBODY) ...>;
        from: $FROM
        to: $TO
    # <<< shared Rust request sources
''')

TESTCODE = '''# >>> Rust test code (D67): #[cfg(test)] modules, #[test]/#[tokio::test] functions; edit in gen.py, not here
- pattern-not-regex: (?sm)^([ \\t]*)#\\[cfg\\((all\\()?test\\b[^\\]]*\\]\\s*(pub(\\([\\w:]+\\))?\\s+)?mod\\s+\\w+\\s*\\{.*?\\n\\1\\}
- pattern-not-inside: |
    #[test]
    fn $TESTFN(...) { ... }
- pattern-not-inside: |
    #[$TESTATTR::test]
    async fn $TESTFN(...) { ... }
# <<< Rust test code
'''


def testcode(m):
    ind = m.group(1)
    return ''.join(ind + l + '\n' for l in TESTCODE.splitlines())


for f in sorted(glob.glob(sys.argv[1] + '/*.yaml')):
    t = open(f).read()
    n = re.sub(r'    # >>> shared Rust request sources.*?    # <<< shared Rust request sources\n', lambda m: SOURCES, t, flags=re.S)
    n = re.sub(r'([ ]*)# >>> Rust test code.*?# <<< Rust test code\n', testcode, n, flags=re.S)
    if n != t:
        open(f, 'w').write(n)
        print('updated', f)
