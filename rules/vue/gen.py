#!/usr/bin/env python3
# gen.py: writes every rule of the Vue pack from the shared regex pieces below, so the sources, sanitizers and the
# one-step data flow have one source of truth (rules/vue/README.md). Edit here, not in the yaml, then run it and the
# tests. Licence: AGPL-3.0.
import os

HERE = os.path.dirname(os.path.abspath(__file__))

# Opengrep 2.x has no Vue parser (a `languages: [vue]` rule fails on every .vue file), so every rule reads the
# single-file component as text: template, script and script setup alike.
HEAD = 'Opengrep has no Vue parser, so this rule reads the component as text (template and script blocks).'

# --- shared sources: data an attacker can choose ---
# Vue Router: the query string, path parameters and hash of the current route (Options API, useRoute(), the router).
ROUTE = r'(?:\$route|\broute|\bcurrentRoute(?:\.value)?|\buseRoute\(\))\.(?:query|params|hash)\b'
# The address bar, a window name another site can set, and the data of a postMessage or WebSocket message event.
BROWSER = (r'\b(?:window\.|document\.|self\.|top\.)?location\.(?:hash|search)\b|\bwindow\.name\b|'
           r'\buseUrlSearchParams\(|\b(?:e|ev|evt|event|msg|message|messageEvent)\.data\b')
# Also read as HTML sources only: the whole URL, the referrer, and a response body fetched in the same statement.
PAGE = (r'\b(?:window\.|document\.)?location\.href\b|\bdocument\.(?:URL|documentURI|baseURI|referrer)\b|'
        r'\$route\.fullPath\b|\b(?:res|resp|response)\.(?:text\(\)|data\b)')
URLSRC = ROUTE + '|' + BROWSER
SRC = URLSRC + '|' + PAGE
# A sanitizer, an encoder or a value whose name says it was cleaned: the rules stay quiet.
SANIT = (r'(?i:saniti[sz]|purif|dompurify|\bxss\b|xss\(|(?<!un)escape|encodeURI|striptags|\bsafe|trusted|'
         r'textContent)')
# A declaration on one line that reads a source: group 1 is the name (const/let/var x, const { x }, this.x / x.value =,
# an object key x:). The name is then followed to a sink later in the file, the one step of data flow a text rule can
# see.
DECL = (r'(?|(?:const|let|var)\s+(\w+)(?:\s*:[^=\n]+)?\s*=(?!=)|(?:const|let|var)\s+\{\s*(\w+)\s*\}\s*=|'
        r'(?:this\.)?\b(\w+)(?:\.value)?\s*=(?![=>])|\b(\w+)\s*:(?!:))')


def declref(n):
    """A declaration (as DECL) of the name in group n."""
    g = '\\' + str(n)
    return (r'(?:(?:const|let|var)\s+(?:' + g + r'|\{\s*' + g + r'\s*\})(?:\s*:[^=\n]+)?\s*=(?!=)|'
            r'(?:this\.)?\b' + g + r'(?:\.value)?\s*=(?![=>])|\b' + g + r'\s*:(?!:))')


# What may stand before the source in that declaration: anything but a call, so the value is the source itself (maybe
# cast, joined into a string or wrapped in computed(() => ...), String() or decodeURIComponent()), not the result of a
# call that only took it as an argument (an API request for that id).
PRE = (r'(?:[^\n;()]|\(\s*\)\s*=>|(?<![\w$\])])\(|\b(?:computed|ref|String|decodeURIComponent|decodeURI|atob|'
       r'URLSearchParams)\s*\()*?')


def fed(src):
    """A declaration that reads src on the same line and doesn't sanitize it."""
    return DECL + r'(?![^\n;]*' + SANIT + r')' + PRE + r'(?:' + src + ')'


def fedref(n, src):
    return declref(n) + r'(?![^\n;]*' + SANIT + r')' + PRE + r'(?:' + src + ')'


# From a declaration (name in group 1) on to its use: no new declaration of the name and no check that takes it
# (isValid(x), isSameOrigin(x), sanitize(x)) in between.
AFTER = (r'(?:(?!\b(?:const|let|var)\s+\1\b|\w*(?i:valid|safe|allow|same|trust|check|saniti[sz])\w*\s*\(\s*\1\b)'
         r'[\s\S])*?')


def attr(names, value):
    """One template attribute of names with value in double or single quotes (value uses § for its quote)."""
    return (r'(?<=\s)(?:' + names + r')\s*=\s*(?:"' + value.replace('§', '"') + r'"|\'' +
            value.replace('§', "'") + r"')")


# Comment lines (//, /* */ and * lines, HTML comments): text there is no code.
COMMENTS = [r'(?m)^[ \t]*(?://|\*|/\*).*$', r'(?m)^[ \t]*/\*[\s\S]*?\*/', r'<!--[\s\S]*?-->']


def q(s):
    """A YAML single-quoted scalar."""
    return "'" + s.replace("'", "''") + "'"


RULES = []


def rule(name, message, severity, confidence, cwe, fix, alts, nots=(), comment=HEAD, extra=None):
    RULES.append(dict(name=name, comment=comment, message=message, severity=severity, confidence=confidence,
                      cwe=cwe, fix=fix, alts=alts, nots=list(nots) + COMMENTS, extra=extra))


# --- HTML from untrusted data ---
VHTML = r'v-html|(?::|v-bind:|\.)innerHTML(?:\.prop)?|(?::|v-bind:)srcdoc'
VHTML_SRC = [
    attr(VHTML, r'(?![^§]*' + SANIT + r')[^§]*?(?:' + SRC + r')[^§]*'),
    # script (or data()) first: the declaration, then the attribute
    r'(?s)' + fed(SRC) + AFTER + r'(?<=\s)\K(?:' + VHTML + r')\s*=\s*["\']\s*\1(?:\.value)?\s*["\']',
    # template first: the attribute, then the declaration
    r'(?<=\s)(?:' + VHTML + r')\s*=\s*["\']\s*(\w+)(?:\.value)?\s*["\'](?=[\s\S]*?' + fedref(1, SRC) + ')',
]
rule('v-html-untrusted-data',
     'v-html (or an innerHTML or srcdoc binding) renders data from the URL, the route or a message as HTML. Vue '
     'escapes {{ }} text but not v-html, so a script in that data runs in the page (DOM-based XSS).',
     'MEDIUM', 'MEDIUM', ['CWE-79'],
     'Show the value as text with {{ }} or v-text. If it must be HTML, clean it with a sanitizer such as DOMPurify '
     'right before it is bound, and keep the allowed tags to a minimum.',
     VHTML_SRC)

rule('v-html-dynamic',
     'v-html (or an innerHTML or srcdoc binding) renders a value that is not a constant as HTML. Vue does not escape '
     'it, so if any part of it can come from a user, a script in it runs in the page (XSS).',
     'LOW', 'LOW', ['CWE-79'],
     'Use {{ }} or v-text for text. For HTML that may hold user content, clean it with a sanitizer such as DOMPurify '
     'before it is bound; leave v-html only for HTML your own code builds.',
     [attr(VHTML, r'(?!\s*(?:\'[^\'§]*\'|`[^`$§]*`|"[^"§]*")?\s*§)(?!\s*\$?t\(\s*[\'"`][^\'"`$§]*[\'"`]\s*\)\s*§)'
                  r'(?![^§]*(?:' + SANIT + '|' + SRC + r'))[^§]+')],
     # and a name (or a call of one) whose declaration runs a sanitizer within its first lines
     nots=VHTML_SRC[1:] + [
         r'(?<=\s)(?:' + VHTML + r')\s*=\s*["\']\s*(\w+)(?:\.value)?(?:\([^"\']*\))?\s*["\'](?=[\s\S]*?' +
         declref(1) + r'[^;]{0,600}?' + SANIT + ')',
         r'(?s)' + DECL + r'(?=[^;]{0,600}?' + SANIT + r').*?(?<=\s)\K(?:' + VHTML + r')\s*=\s*["\']\s*\1(?:\.value)?'
         r'(?:\([^"\']*\))?\s*["\']'])

HTMLSINK = (r'\.(?:innerHTML|outerHTML)\s*\+?=(?![=>])|\.insertAdjacentHTML\s*\(\s*[^,\n]+,|'
            r'\bdocument\.write(?:ln)?\s*\(|\binnerHTML\s*:(?!:)')
HTML_SRC = [
    r'(?:' + HTMLSINK + r')(?![^;\n]*' + SANIT + r')[^;\n]*?(?:' + SRC + ')',
    r'(?s)' + fed(SRC) + AFTER + r'\K(?:' + HTMLSINK + r')(?![^;\n]*' + SANIT + r')[^;\n]*?\b\1\b',
]
# The JavaScript rules read the script blocks too, and berite.js.dom-xss-sink follows the URL, the route and a
# message to these sinks with taint; this rule keeps only what that rule leaves out (a response body), so one bug
# is one finding.
RESP = r'\b(?:res|resp|response)\.(?:text\(\)|data\b)'
rule('inner-html-untrusted-data',
     'A response body is written into the page as HTML (innerHTML, outerHTML, insertAdjacentHTML, document.write, or '
     'an innerHTML property of a render function). If other users can put content in that response, a script in '
     'it runs in this page (stored XSS).',
     'MEDIUM', 'MEDIUM', ['CWE-79'],
     'Set textContent instead, or render the value in the template with {{ }}. If it must be HTML, clean it with a '
     'sanitizer such as DOMPurify right before it is written.',
     [r'(?:' + HTMLSINK + r')(?![^;\n]*' + SANIT + r')[^;\n]*?(?:' + RESP + ')',
      r'(?s)' + fed(RESP) + AFTER + r'\K(?:' + HTMLSINK + r')(?![^;\n]*' + SANIT + r')[^;\n]*?\b\1\b'])

rule('inner-html-dynamic',
     'A value that is not a constant is written into the page as HTML (innerHTML, outerHTML, insertAdjacentHTML, '
     'document.write, or an innerHTML property of a render function). If any part of it can come from a user, a '
     'script in it runs in the page (XSS).',
     'LOW', 'LOW', ['CWE-79'],
     'Set textContent, or build the elements with the template or document.createElement. For HTML that may hold '
     'user content, clean it with a sanitizer such as DOMPurify first.',
     [r'(?:' + HTMLSINK + r')\s*+(?!(?:\'[^\'\n]*\'|"[^"\n]*"|`[^`$\n]*`)\s*[;,)}\n])(?![^;\n]*(?:' + SANIT + '|' +
      SRC + r'))(?!\s*[\w$.]*\.(?:innerHTML|outerHTML)\s*[;\n])[^;\n]*\S'],
     nots=HTML_SRC[1:])

# --- URLs ---
NAVSINK = (r'(?:(?<![\w$.])|(?<=window\.)|(?<=document\.)|(?<=self\.)|(?<=top\.))location(?:\.href)?\s*=(?![=>])\s*|'
           r'\blocation\.(?:assign|replace)\s*\(\s*|\bwindow\.open\s*\(\s*')
URL_SRC = [
    # a bound URL attribute that starts with the data (no fixed scheme, host or path before it)
    r'(?<=\s)(?::|v-bind:)(?:href|action|formaction|xlink:href)\s*=\s*(?:"\s*\(?\s*(?![^"]*' + SANIT + r')(?:' +
    URLSRC + r')[^"]*"|\'\s*\(?\s*(?![^\']*' + SANIT + r')(?:' + URLSRC + r')[^\']*\')',
    r'<(?:iframe|frame|embed|object)\b[^>]*?\s\K(?::|v-bind:)(?:src|data)\s*=\s*["\']\s*\(?\s*(?![^"\']*' + SANIT +
    r')(?:' + URLSRC + r')[^"\']*["\']',
    r'(?:' + NAVSINK + r')\(?\s*(?![^;\n]*' + SANIT + r')(?:' + URLSRC + ')',
    r'\bnavigateTo\s*\(\s*(?![^;\n]*' + SANIT + r')(?:' + URLSRC + r')[^;\n]*\bexternal\s*:\s*true',
    # one step of data flow: a name read from a source, then a navigation or a bound URL that starts with it
    r'(?s)' + fed(URLSRC) + AFTER + r'\K(?:' + NAVSINK + r')\(?\s*\1(?:\.value)?\b',
    r'(?s)' + fed(URLSRC) + AFTER + r'(?<=\s)\K(?::|v-bind:)(?:href|action|formaction)\s*=\s*["\']\s*\1(?:\.value)?\s*'
    r'(?:\|\||\?\?|["\'])',
    r'(?<=\s)(?::|v-bind:)(?:href|action|formaction)\s*=\s*["\']\s*(\w+)(?:\.value)?\s*(?:\|\||\?\?|["\'])'
    r'(?=[\s\S]*?' + fedref(1, URLSRC) + ')',
]
rule('url-from-untrusted-data',
     'A link, form or frame URL, or a page navigation, starts with data from the URL, the route or a message. An '
     'attacker can send users to any site (open redirect) or run script with a javascript: URL (XSS).',
     'MEDIUM', 'MEDIUM', ['CWE-601', 'CWE-79'],
     'Accept only a relative path on your own site (starts with one / and not //) or an allow-list of hosts, and '
     'check the scheme is http or https before you use the value. For in-app moves, use router.push with a route '
     'name.',
     URL_SRC)

JSURL = r'(?i:javascript):(?:[^"\'`\n]*?[\'"]\s*\+|[^`\n]*?\$\{)'
rule('javascript-url',
     'A javascript: URL is built with a value that is not a constant. A quote in the value ends the string and the '
     'rest runs as script when the link is followed (XSS).',
     'MEDIUM', 'MEDIUM', ['CWE-79'],
     'Use a button with a @click handler and pass the value as an argument, not a javascript: URL.',
     [r'(?<=\s)(?::|v-bind:)(?:href|src|action|formaction|xlink:href)\s*=\s*(?:"[^"]*?[\'`]\s*' + JSURL +
      r'[^"]*"|\'[^\']*?[`"]\s*' + JSURL + r"[^']*')",
      r'(?:\.(?:href|src|action)\s*=(?![=>])\s*|' + NAVSINK + r')[\'"`]\s*' + JSURL])

# --- code from strings ---
# No rule here: eval, new Function and string timers in the script blocks are berite.js.eval-dynamic's (one bug,
# one finding), and a template expression can't reach them (Vue resolves its names on the component).

rule('dynamic-template',
     'A Vue template is built from a string with a value in it and compiled in the browser. Any {{ }} or directive '
     'that reaches the value runs as JavaScript in the page (client-side template injection).',
     'MEDIUM', 'MEDIUM', ['CWE-1336', 'CWE-94'],
     'Keep templates constant (in the <template> block or a fixed string) and pass the values as props or data.',
     [r'\btemplate\s*:\s*(?:`[^`]*?\$\{|\'[^\'\n]*\'\s*\+|"[^"\n]*"\s*\+|[A-Za-z_$][\w$.]*\s*\+)'],
     extra=['      - pattern-not-regex: ' + q(r'\btemplate\s*:\s*`[^`]*?\$\{\s*(?:[A-Z_][A-Z0-9_]*|\w+\.length)\s*\}[^`$]*`')])

# --- storage and secrets ---
TOKENKEY = (r'(?![\w.:-]*?(?i:expir|_at\b|At\b|time|date|type|count|ttl|lang|theme|name\b|key_name))'
            r'[\w.:-]*?(?i:token|jwt|bearer|session[_-]?id|credential|authorization|\bauth\b)[\w.:-]*')
STOREKEY = (r'(?:(?:local|session)Storage\s*(?:\.setItem\s*\(\s*|\[\s*(?=[\'"`]))|\buse(?:Local|Session)Storage\s*'
            r'\(\s*)')
rule('token-in-web-storage',
     'An access token, session id or other credential is kept in localStorage or sessionStorage. Any script that '
     'runs in the page (one XSS, a compromised dependency) can read it and use it elsewhere.',
     'LOW', 'MEDIUM', ['CWE-922'],
     'Keep session tokens in an HttpOnly, Secure, SameSite cookie set by the server, or in memory only, and keep '
     'their lifetime short.',
     [STOREKEY + r'[\'"`]' + TOKENKEY + r'[\'"`]\s*(?:[,)]|\]\s*=(?!=))',
      r'\b(?:local|session)Storage\s*\.setItem\s*\(\s*(?![\'"`])[\w$.]*?(?i:token|jwt)(?![\w$.]*?(?i:expir|time|'
      r'type|name\b))[\w$.]*\s*,',
      r'\b(?:local|session)Storage\.(?![\w$]*?(?i:expir|time|type))[\w$]*?(?i:token|jwt)[\w$]*\s*=(?!=)'])

SECRETKEY = (r'(?![\w.:-]*?(?i:remember|show|hide|policy|strength|reset|forgot|changed|expir|length|visible|hint|'
             r'rule|label))[\w.:-]*?(?i:passw|passwd|pwd|secret|private[_-]?key|card[_-]?number|cvv|cvc|\bssn\b)'
             r'[\w.:-]*')
rule('secret-in-web-storage',
     'A password, secret, private key or card number is kept in localStorage or sessionStorage. It stays on the '
     'device in plain text, and any script that runs in the page can read it.',
     'MEDIUM', 'MEDIUM', ['CWE-922', 'CWE-312'],
     'Never keep passwords, keys or card data in the browser. Send them to the server once and keep only a '
     'short-lived session there.',
     [STOREKEY + r'[\'"`]' + SECRETKEY + r'[\'"`]\s*(?:,\s*+(?!(?:true|false|null|undefined|\d+)\s*\))|\]\s*=(?!=))',
      r'\b(?:local|session)Storage\.' + SECRETKEY.replace(r'[\w.:-]', r'[\w$]') + r'\s*=(?!=)'])

SECRETNAME = (r'(?=[\w$]*?(?i:secret|passw(?:or)?d|passwd|pwd|private_?key|bearer|access_?token|'
              r'auth_?token|refresh_?token|api_?token))'
              r'(?![\w$]*?(?i:label|placeholder|hint|rule|field|input|name|type|text|title|message|msg|error|url|uri|'
              r'path|route|policy|regex|pattern|length|visible|confirm|reset|forgot|strength|show|hide|icon|class|'
              r'header|param|storage|cookie|endpoint|prefix|mode|enabled|required|min|max|id)\b)[\w$]+')
# A literal of 8 or more characters without spaces that is not a placeholder, a mask, a label such as 'new-password'
# or a plain word or constant name ('password', 'AUTH_TOKEN'): a secret has digits, symbols or mixed case.
SECRETVAL = (r'([\'"`])(?![^\'"`\n]*?(?i:x{4}|\*{3}|•{3}|your[_-]|example|placeholder|changeme|<|\{\{|\$\{|redacted|'
             r'dummy|test|fake|sample|\bnull\b|undefined))(?![a-z_.:-]+\1|[A-Z_.:-]+\1)[^\'"`\s]{8,}\1')
rule('hardcoded-secret',
     'A password, secret or access token is written in the component. Everything in a Vue component ships to every '
     'visitor\'s browser, so the value is public.',
     'MEDIUM', 'MEDIUM', ['CWE-798'],
     'Move the secret to the server and call it through your own API. A value the browser must have is not secret: '
     'use a public key or a token the server issues per session instead.',
     # a variable, property or object key (not a bound template attribute such as :secret="x", not obj.secret, not
     # a quoted word in a ternary)
     [r'(?<![\w$.:@#\'"-])' + SECRETNAME + r'\s*(?::\s*string\s*)?[:=](?![=>])\s*' + SECRETVAL,
      r'(?m)(?:^|[{,])[ \t]*\K[\'"]' + SECRETNAME + r'[\'"]\s*:\s*' + SECRETVAL])

# --- messages between windows ---
ADD = (r'(?:(?:(?<![\w$.])|(?<=window\.)|(?<=self\.)|(?<=globalThis\.))addEventListener\s*\(\s*[\'"]message[\'"]|'
       r'\buseEventListener\s*\(\s*(?:window\s*,\s*)?[\'"]message[\'"])\s*,\s*')
ONMSG = r'(?:(?<![\w$.])|(?<=window\.)|(?<=self\.)|(?<=globalThis\.))onmessage\s*=(?!=)\s*'
INLINE = r'(?:async\s*)?(?:function\b|\(?\s*[\w$]*\s*(?::\s*[\w$<>]+\s*)?\)?\s*=>)'
rule('message-listener-unchecked',
     'A window message listener is added in a script block that never checks the sender (event.origin or '
     'event.source). Any site that can open or frame this page can post messages to it, and the listener acts on '
     'them as if they were its own.',
     'MEDIUM', 'MEDIUM', ['CWE-346'],
     'In the listener, compare event.origin to the exact origin you expect (and event.source to the window you '
     'opened) and ignore every other message before you read event.data.',
     # the handler is written here: inline, or a function or method of this file (one from another file may check)
     [r'(?:' + ADD + '|' + ONMSG + ')' + INLINE,
      ADD + r'(?:this\.)?(\w+)\s*[,)](?=[\s\S]*?(?:function\s+\1\b|\b\1\s*(?:[:=]\s*(?:async\s*)?(?:function\b|'
      r'\([^)]*\)\s*=>|[\w$]+\s*=>)|\([^)]*\)\s*\{)))',
      # defined before the listener, within a few screens (unbounded, the search costs too much on big files)
      r'(?s)(?|function\s+(\w+)\b|(?:const|let|var)\s+(\w+)\s*=\s*(?:async\s*)?(?:function\b|\([^)]*\)\s*=>|'
      r'[\w$]+\s*=>)).{0,4000}?\K' + ADD + r'(?:this\.)?\1\s*[,)]'],
     # it sits in a <script> block that never reads origin or .source, and the handler doesn't start by passing the
     # event to a check of its own (if (!isValid(event)) return)
     extra=['      - pattern-regex: ' + q(r'<script\b[^>]*>(?:(?!</script\s*>|\borigin\b|\.source\b)[\s\S])*+</script\s*>'),
            '      - pattern-not-regex: ' + q(r'(?:' + ADD + '|' + ONMSG + r')(?:async\s*)?(?:function\s*\w*)?\s*\(?\s*'
                                            r'(\w+)\s*(?::\s*[\w$<>]+\s*)?\)?\s*(?:=>)?\s*\{\s*if\s*\(\s*!?\s*'
                                            r'[\w$.]+\(\s*\1\s*\)')])

rule('postmessage-any-origin',
     'postMessage sends data with the target origin "*". If the other window has moved to another site, that site '
     'receives the data.',
     'LOW', 'MEDIUM', ['CWE-201'],
     'Pass the exact origin of the receiving page as the second argument, for example "https://app.example.com".',
     [r'\.postMessage\s*\([^;]{0,300}?,\s*[\'"]\*[\'"]\s*[,)]'])

# --- links ---
rule('target-blank-noopener',
     'A link to another site opens in a new tab (target="_blank") without rel="noopener". In older browsers the '
     'opened page can reach back through window.opener and send this tab to a look-alike page (reverse tabnabbing).',
     'LOW', 'MEDIUM', ['CWE-1022'],
     'Add rel="noopener noreferrer" (or at least rel="noopener") to every link with target="_blank" that points to '
     'another site.',
     [r'<a\b(?=[^>]*\starget\s*=\s*["\']?_blank\b)(?=[^>]*\s(?::|v-bind:)?href\s*=\s*["\']?\s*[\'"`]?(?:https?:)?//)'
      r'(?![^>]*\s(?::|v-bind:)?rel\s*=\s*(?:"[^"]*\bno(?:opener|referrer)\b|\'[^\']*\bno(?:opener|referrer)\b|'
      r'no(?:opener|referrer)\b))[^>]*>'])


def fold(text, indent):
    """Text wrapped at 118 columns under a >- block scalar."""
    out, line = [], ''
    for w in text.split():
        if line and len(indent) + len(line) + 1 + len(w) > 118:
            out.append(indent + line)
            line = w
        else:
            line = (line + ' ' + w).strip()
    out.append(indent + line)
    return '\n'.join(out)


for r in RULES:
    y = ['# Berite rule pack, Vue. Written from scratch for Berite.',
         '# Licensed AGPL-3.0, like the rest of this repository (see LICENSE).',
         '# Generated by gen.py: edit that file, not this one.',
         '# ' + r['comment'],
         'rules:',
         '  - id: berite.vue.' + r['name'],
         '    message: >-', fold(r['message'], '      '),
         '    severity: ' + r['severity'],
         '    languages: [regex]',
         '    metadata:',
         '      cwe: [' + ', '.join('"%s"' % c for c in r['cwe']) + ']',
         '      confidence: ' + r['confidence'],
         '      category: security',
         '      fix_hint: >-', fold(r['fix'], '        '),
         '    paths:',
         '      include: ["*.vue"]',
         '    patterns:']
    if len(r['alts']) == 1:
        y.append('      - pattern-regex: ' + q(r['alts'][0]))
    else:
        y.append('      - pattern-either:')
        y += ['          - pattern-regex: ' + q(a) for a in r['alts']]
    y += r['extra'] or []
    y += ['      - pattern-not-regex: ' + q(n) for n in r['nots']]
    with open(os.path.join(HERE, r['name'] + '.yaml'), 'w') as f:
        f.write('\n'.join(y) + '\n')
print(len(RULES), 'rules written')
