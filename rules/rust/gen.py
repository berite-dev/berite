#!/usr/bin/env python3
# gen.py: writes the shared Rust request-source block into every taint rule between the two marker comments, so the
# block has one source of truth (rules/rust/README.md). Run after editing SOURCES. Licence: AGPL-3.0.
import glob, re, sys

# Each source family: the lines of a `patterns` list (8-space indent + "- ") that bind $P, the request value.
# A type regex allows any `a::b::` path before the name. Opengrep 1.x bound a path type's last segment
# (`web::Bytes` → `Bytes`), 2.x binds the type as written (`web::Bytes`); with the prefix both read the same.
# A body (Bytes, or the raw-body names below) in a method (a self receiver) is the caller's data, e.g. an
# HTTP client's send(&self, body: Bytes); handlers are free fns. Request-typed parameters stay sources in methods
# (Tower/actix middleware: call(&mut self, req: Request)).
NOT_METHOD = '''          - pattern-not-inside: 'fn $FN(&self, ...) { ... }'
          - pattern-not-inside: 'fn $FN(&mut self, ...) { ... }'
          - pattern-not-inside: 'fn $FN(self, ...) { ... }'
          - pattern-not-inside: 'fn $FN(mut self, ...) { ... }'
'''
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
              regex: ^(?!(\\w+::)*([iu](8|16|32|64|128|size)|f32|f64|bool|Uuid)$)
''',
    '''          - pattern-inside: 'fn $FN(..., $P: $T, ...) { ... }'
          - metavariable-regex:
              metavariable: $T
              regex: ^&?(\\w+::)*(HttpRequest|HeaderMap|Request|Uri|RawQuery)$
''',
    '''          - pattern-inside: 'fn $FN(..., $P: $T, ...) { ... }'
''' + NOT_METHOD + '''          - metavariable-regex:
              metavariable: $T
              regex: ^&?(\\w+::)*Bytes$
''',
    # Rocket routes, #[rocket::get(...)] too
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
              regex: ^(\\w+::)*(String|&str|&'\\w+ str|Option<(String|&str|&'\\w+ str)>|Vec<String>|Form<.*>|Json<.*>)$
''',
    # Axum's raw-body extractors (String, Bytes) have no attribute or wrapper type, so the parameter name
    # decides. shortcut: a body named otherwise is missed; a non-handler free async fn with such a parameter is a
    # source.
    '''          - pattern-inside: 'async fn $FN(..., $P: $T, ...) { ... }'
''' + NOT_METHOD + '''          - metavariable-regex:
              metavariable: $P
              regex: ^(body|payload|raw_body)$
          - metavariable-regex:
              metavariable: $T
              regex: ^(\\w+::)*(String|Bytes)$
''',
]

# The parser keeps a format! argument with a method call or an index (owner.into_inner(), p["o"]) as raw
# tokens, so `pattern: $P` never sees it there. The format! call (up to its own `)`) is then a source when its first or
# last such argument starts with $P. ARG keeps the match inside the macro's parentheses (no taint from a later
# argument of the enclosing call) and makes a failed start stop at the first unbalanced `)` (not quadratic).
# shortcut: a middle one of 3+ such arguments, a raw-string format string, a closure argument, a 3rd paren level in an
# argument (`a.f(g(h(x)))`) and a `(` or `)` inside a string argument are missed; upgrade if misses show up.
ARG = r'(?:[^;{}()]|\((?:[^;{}()]|\([^;{}()]*\))*\))'
FMT = r'''format!\(\s*"(?:[^"\\]|\\.)*"''' + ARG + '%s' + r''',\s*[&*]*(?P<A>[A-Za-z_]\w*)\s*[.\[]''' + ARG + r'*\)'
FORMAT = f'''          - pattern-either:
              - pattern-regex: '{FMT % '*?'}'
              - pattern-regex: '{FMT % '*'}'
          - metavariable-comparison:
              comparison: str($A) == str($P)
'''

SOURCES = ('''    # >>> shared Rust request sources (rules/rust/README.md); edit in gen.py, not here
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

TESTCODE = '''# >>> Rust test code: #[cfg(test)] modules, #[test]/#[tokio::test] functions; edit in gen.py, not here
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

def sources(m):
    # a pattern twin keeps its own sources (README) in the shared list, before the propagators
    own = re.search(r"      # this rule's own .*?\n(?=(    #[^\n]*\n)*    pattern-propagators:)", m.group(0), flags=re.S)
    if not own:
        return SOURCES
    return re.sub(r'(?m)^(?=(    #[^\n]*\n)*    pattern-propagators:)', lambda _: own.group(0), SOURCES, count=1)

for f in sorted(glob.glob(sys.argv[1] + '/*.yaml')):
    t = open(f).read()
    n = re.sub(r'    # >>> shared Rust request sources.*?    # <<< shared Rust request sources\n', sources, t, flags=re.S)
    n = re.sub(r'([ ]*)# >>> Rust test code.*?# <<< Rust test code\n', testcode, n, flags=re.S)
    if n != t:
        open(f, 'w').write(n)
        print('updated', f)
