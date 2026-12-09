#!/usr/bin/env python3
# gen.py: writes the shared Visual Basic request-source and sanitizer blocks into every taint rule between their
# marker comments, so each block has one source of truth (rules/vb/README.md). Run after editing SOURCES or
# SANITIZERS. Licence: AGPL-3.0.
import glob, re, sys

SOURCES = r'''    # >>> shared VB request sources (rules/vb/README.md); edit in gen.py, not here
    pattern-sources:
      # the request of ASP.NET Core, MVC 5 and Web Forms (Request, HttpContext.Request, a request variable): query,
      # form, headers, cookies, route values, body, path and uploaded files
      - patterns:
          - pattern: $R.$P
          - metavariable-regex:
              metavariable: $R
              regex: ^(.*\.)?(Request|request|req|httpRequest|HttpRequest)(\.Unvalidated)?$
          - metavariable-regex:
              metavariable: $P
              regex: ^(Query|QueryString|Form|Headers|Cookies|Params|ServerVariables|RouteValues|Path|PathInfo|RawUrl|Url|UrlReferrer|Body|InputStream|Files)$
      - patterns:
          - pattern: $R($K)
          - metavariable-regex:
              metavariable: $R
              regex: ^(.*\.)?Request$
      # String parameters of a public action of a controller or Razor Pages model: model binding fills them
      - patterns:
          - pattern-inside: |
              Class $C
                Inherits $B
                ...
              End Class
          - metavariable-regex:
              metavariable: $B
              regex: ^(\w+\.)*\w*(Controller|ControllerBase|PageModel|ApiController)$
          - pattern-inside: |
              Public Function $M(..., $P As $T, ...) As $RET
                ...
              End Function
          - metavariable-regex:
              metavariable: $T
              regex: ^(String|String\(\))$
          - pattern: $P
      # Web Forms input controls by their usual names (txtName.Text, hfId.Value, ddlSort.SelectedValue)
      - patterns:
          - pattern-either:
              - pattern: $CTL.Text
              - pattern: $CTL.Value
              - pattern: $CTL.SelectedValue
          - metavariable-regex:
              metavariable: $CTL
              regex: ^(txt|tb|hf|hdn|ddl)[A-Z_]\w*$|^\w*(TextBox|Txt)$
    # <<< shared VB request sources
'''

# Values that can't carry an attack string: numbers, booleans, GUIDs and dates parsed from a string, and the result
# of a call whose name says it checks or cleans the value. Each rule puts this block under its pattern-sanitizers key.
SANITIZERS = r'''    # >>> shared VB sanitizers (rules/vb/README.md); edit in gen.py, not here
      - patterns:
          - pattern: $T.Parse(...)
          - metavariable-regex:
              metavariable: $T
              regex: ^(Integer|Long|Short|Byte|Boolean|Decimal|Double|Int32|Int64|Guid|Date|DateTime)$
      # VB's conversion operators (CInt and the rest are operators, so each is listed)
      - pattern-either:
          - pattern: CInt(...)
          - pattern: CLng(...)
          - pattern: CShort(...)
          - pattern: CByte(...)
          - pattern: CBool(...)
          - pattern: CDec(...)
          - pattern: CDbl(...)
          - pattern: CSng(...)
          - pattern: CDate(...)
          - pattern: Val(...)
          - pattern: Convert.ToInt32(...)
          - pattern: Convert.ToInt64(...)
      - patterns:
          - pattern-either:
              - pattern: $F(...)
              - pattern: $O.$F(...)
          - metavariable-regex:
              metavariable: $F
              regex: (?i)^((is|has|equals|contains|startsWith|endsWith|any|count)([A-Z_]\w*)?|(?!.*unsafe).*(safe|sanitiz|validat|allowed|allowlist|whitelist).*)$
          - pattern-not: Regex.$F(...)
    # <<< shared VB sanitizers
'''

for f in sorted(glob.glob(sys.argv[1] + '/*.yaml')):
    t = open(f).read()
    n = re.sub(r'    # >>> shared VB request sources.*?    # <<< shared VB request sources\n', lambda m: SOURCES, t, flags=re.S)
    n = re.sub(r'    # >>> shared VB sanitizers.*?    # <<< shared VB sanitizers\n', lambda m: SANITIZERS, n, flags=re.S)
    if n != t:
        open(f, 'w').write(n)
        print('updated', f)
