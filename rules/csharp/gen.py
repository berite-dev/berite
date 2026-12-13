#!/usr/bin/env python3
# gen.py: writes the shared C# request-source and sanitizer blocks into every taint rule between their marker
# comments, so each block has one source of truth (rules/csharp/README.md). Run after editing SOURCES or SANITIZERS.
# Licence: AGPL-3.0.
import glob, re, sys

# Value types model binding fills from a number, a date or an id: they can't carry an attack string. Services
# injected into an action ([FromServices], HttpContext, CancellationToken) are not request data either.
CLEAN_TYPES = (r'int|uint|long|ulong|short|ushort|byte|sbyte|bool|decimal|double|float|char|Int16|Int32|Int64|UInt16|'
               r'UInt32|UInt64|Boolean|Decimal|Double|Single|Guid|DateTime|DateTimeOffset|DateOnly|TimeOnly|TimeSpan|'
               r'CancellationToken|HttpContext|ClaimsPrincipal|I[A-Z]\w*(Service|Repository|Factory|Logger|Provider|'
               r'Manager|Context|Store|Client|Mediator|Bus|Sender)(<.*>)?|ILogger<.*>')

SOURCES = r'''    # >>> shared C# request sources (rules/csharp/README.md); edit in gen.py, not here
    pattern-sources:
      # the request of ASP.NET Core, MVC 5 and Web Forms (Request, HttpContext.Request, Context.Request, a request
      # variable): query, form, headers, cookies, route values, body, path and uploaded files
      - patterns:
          - pattern: $R.$P
          - metavariable-regex:
              metavariable: $R
              regex: ^(.*\.)?(Request|request|req|httpRequest|HttpRequest)(\.Unvalidated)?$
          - metavariable-regex:
              metavariable: $P
              regex: ^(Query|QueryString|Form|Headers|Cookies|Params|ServerVariables|RouteValues|Path|PathBase|PathInfo|RawUrl|Url|UrlReferrer|Body|BodyReader|InputStream|Files|ReadFormAsync|ReadFromJsonAsync)$
      - patterns:
          - pattern: $R[$K]
          - metavariable-regex:
              metavariable: $R
              regex: ^(.*\.)?Request$
      # parameters of a controller action or a Razor Pages handler: model binding fills them from the request
      - patterns:
          - pattern-either:
              - patterns:
                  - pattern-inside: |
                      class $C : $B { ... }
                  - metavariable-regex:
                      metavariable: $B
                      regex: ^(\w+\.)*\w*(Controller|ControllerBase|PageModel|ApiController)(<.*>)?$
              - pattern-inside: |
                  [ApiController]
                  class $C { ... }
          - pattern-inside: |
              public $RET $M(..., $T $P, ...) { ... }
          - pattern-not-inside: |
              public $RET $M(..., [FromServices] $T $P, ...) { ... }
          - metavariable-regex:
              metavariable: $T
              regex: ^(?!(CLEAN_TYPES)\??$)
          - pattern: $P
      # minimal API handlers: string parameters of the lambda given to MapGet, MapPost, ...
      - patterns:
          - pattern-inside: $APP.$MAP($ROUTE, (..., $T $P, ...) => $BODY)
          - metavariable-regex:
              metavariable: $MAP
              regex: ^Map(Get|Post|Put|Delete|Patch|Methods)?$
          - metavariable-regex:
              metavariable: $T
              regex: ^(string|string\[\]|StringValues)\??$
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
    # a value added to a list, a dictionary or a StringBuilder taints it
    pattern-propagators:
      - pattern: $C.Add($X)
        from: $X
        to: $C
      - pattern: $C.Append($X)
        from: $X
        to: $C
      - pattern: $C.AppendFormat($F, $X)
        from: $X
        to: $C
      - pattern: $C.Add($K, $X)
        from: $X
        to: $C
    # <<< shared C# request sources
'''.replace('CLEAN_TYPES', CLEAN_TYPES)

# Values that can't carry an attack string: numbers, booleans, GUIDs and dates parsed from a string, the result of a
# call whose name says it checks or cleans the value, and what a lookup returns (stored data, not the key). Each rule
# puts this block under its pattern-sanitizers key, then its own.
SANITIZERS = r'''    # >>> shared C# sanitizers (rules/csharp/README.md); edit in gen.py, not here
      - patterns:
          - pattern-either:
              - pattern: $T.Parse(...)
              - pattern: $T.ParseExact(...)
              - pattern: Convert.$F(...)
          - metavariable-regex:
              metavariable: $T
              regex: ^(int|uint|long|ulong|short|byte|bool|decimal|double|float|Int16|Int32|Int64|UInt32|UInt64|Boolean|Decimal|Double|Guid|DateTime|DateTimeOffset|DateOnly|TimeSpan)$
      - patterns:
          - pattern: Convert.$F(...)
          - metavariable-regex:
              metavariable: $F
              regex: ^To(Int16|Int32|Int64|UInt16|UInt32|UInt64|Boolean|Decimal|Double|Single|Byte|DateTime)$
      - patterns:
          - pattern-either:
              - pattern: $F(...)
              - pattern: $O.$F(...)
          - metavariable-regex:
              metavariable: $F
              regex: (?i)^((is|has|equals|contains|startsWith|endsWith|any|all|count|compare)([A-Z_]\w*)?|(?!.*unsafe).*(safe|sanitiz|validat|allowed|allowlist|whitelist).*)$
          # Regex.IsMatch(text, pattern) is the regex rule's sink
          - pattern-not: Regex.$F(...)
      # what a lookup returns is stored data, not the key (Find(id), FirstOrDefault(u => u.Name == name), GetUserByName(n))
      - patterns:
          - pattern: $O.$F(...)
          - metavariable-regex:
              metavariable: $F
              regex: ^(Find|FindAsync|First|FirstOrDefault|FirstOrDefaultAsync|FirstAsync|Single|SingleOrDefault|SingleOrDefaultAsync|SingleAsync|Where|Get\w*By[A-Z]\w*)$
    # <<< shared C# sanitizers
'''

def sources(m):
    # a pattern twin keeps its own sources (README) in the shared list, before the propagators
    own = re.search(r"      # this rule's own .*?\n(?=(    #[^\n]*\n)*    pattern-propagators:)", m.group(0), flags=re.S)
    if not own:
        return SOURCES
    return re.sub(r'(?m)^(?=(    #[^\n]*\n)*    pattern-propagators:)', lambda _: own.group(0), SOURCES, count=1)

for f in sorted(glob.glob(sys.argv[1] + '/*.yaml')):
    t = open(f).read()
    n = re.sub(r'    # >>> shared C# request sources.*?    # <<< shared C# request sources\n', sources, t, flags=re.S)
    n = re.sub(r'    # >>> shared C# sanitizers.*?    # <<< shared C# sanitizers\n', lambda m: SANITIZERS, n, flags=re.S)
    if n != t:
        open(f, 'w').write(n)
        print('updated', f)
