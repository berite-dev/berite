#!/usr/bin/env python3
# gen.py: writes the shared PHP request-source and sanitizer blocks into every taint rule between the marker comments,
# so each block has one source of truth (rules/php/README.md). Run after editing them. Licence: AGPL-3.0.
import glob, re, sys

# Request objects by name: Laravel and Symfony ($request), PSR-7 ($request, $req), CakePHP and CodeIgniter
# ($this->request, $this->input), Laravel's request() helper.
REQ = r'^(\$(request|req|httpRequest|serverRequest)|\$this->(request|input)|request\(\))$'
# The request getters that return client text. Not user(), ip(), method(), has(), boolean() and other typed or
# server-side getters.
GETTERS = (r'^(input|get|query|post|all|only|except|cookie|cookies|header|headers|server|string|str|json|getContent|'
           r'getPayload|toArray|keys|collect|segment|segments|route|url|fullUrl|fullUrlWithQuery|path|decodedPath|'
           r'getPathInfo|getRequestUri|getUri|getQueryString|getQueryParams|getParsedBody|getBody|getCookieParams|'
           r'getHeader|getHeaderLine|getHeaders|getServerParams|getAttribute|getUploadedFiles|userAgent|getData|'
           r'getQuery|getVar|getGet|getPost|getPostGet|getGetPost|getCookie|getParam|get_post|post_get|'
           r'request_headers|get_request_header|user_agent)$')

SOURCES = '''    # >>> shared PHP request sources (rules/php/README.md); edit in gen.py, not here
    # a value read from a fixed array with a request key ($pages[$_GET['p']]) is the array's, not the request's
    options:
      taint_assume_safe_indexes: true
    pattern-sources:
      # the request superglobals; of an upload only the parts the client sets (name, full_path, type), not the
      # server's tmp_name, size or error
      - patterns:
          - pattern-either:
              - pattern: $_GET
              - pattern: $_POST
              - pattern: $_REQUEST
              - pattern: $_COOKIE
              - pattern: $_FILES
          - pattern-not-inside: $_FILES[$F][$K]
      - patterns:
          - pattern: $_FILES[$F][$K]
          - metavariable-regex:
              metavariable: $K
              regex: ^["'](name|full_path|type)["']$
      # the $_SERVER keys the client sets: headers, the URL and its parts
      - patterns:
          - pattern: $_SERVER[$K]
          - metavariable-regex:
              metavariable: $K
              regex: ^["'](HTTP_\\w+|QUERY_STRING|REQUEST_URI|PATH_INFO|ORIG_PATH_INFO|PATH_TRANSLATED|PHP_SELF|REDIRECT_URL)["']$
      - pattern: getallheaders()
      - pattern: apache_request_headers()
      - pattern: file_get_contents("php://input")
      # filter_input without a filter, or with one that keeps text (a number, boolean or IP filter can't carry an
      # attack string)
      - patterns:
          - pattern-either:
              - pattern: filter_input(...)
              - pattern: filter_input_array(...)
          - pattern-not: filter_input($T, $N, FILTER_VALIDATE_INT, ...)
          - pattern-not: filter_input($T, $N, FILTER_VALIDATE_FLOAT, ...)
          - pattern-not: filter_input($T, $N, FILTER_VALIDATE_BOOLEAN, ...)
          - pattern-not: filter_input($T, $N, FILTER_VALIDATE_BOOL, ...)
          - pattern-not: filter_input($T, $N, FILTER_VALIDATE_IP, ...)
          - pattern-not: filter_input($T, $N, FILTER_SANITIZE_NUMBER_INT, ...)
          - pattern-not: filter_input($T, $N, FILTER_SANITIZE_NUMBER_FLOAT, ...)
      # a request object (by name): its getters, and its properties (Laravel input by name, Symfony's query,
      # request, cookies, headers, files, server and attributes bags)
      - patterns:
          - pattern: $R->$M(...)
          - pattern-not: $R->route()
          - metavariable-regex:
              metavariable: $R
              regex: %s
          - metavariable-regex:
              metavariable: $M
              regex: %s
      - patterns:
          - pattern: $R->$P
          - pattern-not-inside: $R->$P(...)
          - metavariable-regex:
              metavariable: $R
              regex: %s
      # Laravel's request('name') helper and Request / Input facades
      - pattern: request($NAME, ...)
      - patterns:
          - pattern-either:
              - pattern: Request::$M(...)
              - pattern: Input::$M(...)
          - metavariable-regex:
              metavariable: $M
              regex: %s
      # the client's name and type of an uploaded file (Laravel, Symfony, PSR-7)
      - patterns:
          - pattern: $U->$M()
          - metavariable-regex:
              metavariable: $M
              regex: ^(getClientOriginalName|getClientOriginalExtension|getClientMimeType|getClientFilename|getClientMediaType|getClientOriginalPath)$
      # a Laravel route closure's parameters, Route::get('/user/{name}', function ($name) { ... })
      - patterns:
          - pattern-inside: |
              Route::$VERB($URI, function (..., $P, ...) { ... })
          - metavariable-regex:
              metavariable: $URI
              regex: .*\\{
          - pattern: $P
      # a controller action's string parameters (Laravel and Symfony bind route and query values to them)
      - patterns:
          - pattern-inside: |
              class $C extends $BASE { ... }
          - metavariable-regex:
              metavariable: $BASE
              regex: ^\\\\?(\\w+\\\\)*(Abstract)?Controller$
          - pattern-inside: |
              public function $F(..., string $P, ...) { ... }
          - metavariable-regex:
              metavariable: $F
              regex: ^(?!__construct$)
          - pattern: $P
    # <<< shared PHP request sources
''' % (REQ, GETTERS, REQ, GETTERS)

SANITIZERS = '''    # >>> shared PHP sanitizers (rules/php/README.md); edit in gen.py, not here
      # numbers and booleans can't carry an attack string
      - pattern-either:
          - pattern: (int) $X
          - pattern: (integer) $X
          - pattern: (float) $X
          - pattern: (double) $X
          - pattern: (bool) $X
          - pattern: (boolean) $X
          - pattern: filter_var($X, FILTER_VALIDATE_INT, ...)
          - pattern: filter_var($X, FILTER_VALIDATE_FLOAT, ...)
          - pattern: filter_var($X, FILTER_VALIDATE_BOOLEAN, ...)
          - pattern: filter_var($X, FILTER_VALIDATE_BOOL, ...)
          - pattern: filter_var($X, FILTER_SANITIZE_NUMBER_INT, ...)
      - patterns:
          - pattern: $F(...)
          - metavariable-regex:
              metavariable: $F
              regex: ^(intval|floatval|boolval|abs|round|count|strlen|mb_strlen|in_array|array_key_exists|ctype_\\w+|is_\\w+|md5|sha1|crc32|hash|hash_hmac|password_hash|password_verify|bin2hex|number_format)$
      # the typed getters of Symfony's parameter bags and Laravel's request
      - patterns:
          - pattern: $O->$M(...)
          - metavariable-regex:
              metavariable: $M
              regex: ^(getInt|getBoolean|getDigits|getAlnum|getAlpha|integer|boolean|float|date|enum|has|hasAny|filled|anyFilled|missing|exists|isNotFilled|isMethod|count)$
      # a call named like a check or a cleaner (sanitize_text_field, isValidName, $v->escape, esc_html, safePath)
      - patterns:
          - pattern-either:
              - pattern: $F(...)
              - pattern: $O->$F(...)
              - pattern: $C::$F(...)
          - metavariable-regex:
              metavariable: $F
              regex: ^((is|has)(_[a-z]\\w*|[A-Z]\\w*)|esc_\\w+|(?i:(?!.*unsafe).*(safe|sanitiz|valid|escape|clean|allowed|allowlist|whitelist).*))$
      # a lookup returns stored data, not the key ($repo->findBySlugOrFail($slug), Model::find($id)). The receiver
      # must be a plain name: a sanitizer also clears the calls inside it, so a query built in the receiver
      # (whereRaw(...)->first()) would hide; not fetch*, which also names SQL calls
      - patterns:
          - pattern-either:
              - patterns:
                  - pattern: $O->$F(...)
                  - metavariable-regex:
                      metavariable: $O
                      regex: ^\\$[\\w>-]+$
              - pattern: $C::$F(...)
          - metavariable-regex:
              metavariable: $F
              regex: ^(find\\w*|get\\w+By\\w*|get\\w*OrFail)$
      # inside an if that checks the value: a number, a plain word, one of a fixed list, or a whole-string regex
      - patterns:
          - pattern-either:
              - patterns:
                  - pattern-inside: |
                      if (<... $CHECK($X, ...) ...>) { ... }
                  - metavariable-regex:
                      metavariable: $CHECK
                      regex: ^(is_numeric|is_int|ctype_digit|ctype_alnum|ctype_alpha|ctype_xdigit|in_array)$
              - patterns:
                  - pattern-inside: |
                      if (<... preg_match($RE, $X, ...) ...>) { ... }
                  - metavariable-regex:
                      metavariable: $RE
                      regex: ^["'](.)\\^.*\\$\\1[a-zA-Z]*["']$
          - pattern: $X
    # <<< shared PHP sanitizers
'''

for f in sorted(glob.glob(sys.argv[1] + '/*.yaml')):
    t = open(f).read()
    n = re.sub(r'    # >>> shared PHP request sources.*?    # <<< shared PHP request sources\n', lambda m: SOURCES, t, flags=re.S)
    n = re.sub(r'    # >>> shared PHP sanitizers.*?    # <<< shared PHP sanitizers\n', lambda m: SANITIZERS, n, flags=re.S)
    if n != t:
        open(f, 'w').write(n)
        print('updated', f)
