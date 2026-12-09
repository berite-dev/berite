#!/usr/bin/env python3
# gen.py: writes every rule of the template pack from the shared regex pieces below, so the template-value matcher
# has one source of truth (rules/templates/README.md). Edit here, not in the yaml, then run it and the tests.
# Licence: AGPL-3.0.
import os

HERE = os.path.dirname(os.path.abspath(__file__))

# Template files that produce HTML. Go templates (.tmpl, .gohtml, .gotmpl) are left out of the context rules: Go's
# html/template escapes by context (script, attribute, URL), so a value there is safe.
EXTS = ['*.html', '*.htm', '*.xhtml', '*.jinja', '*.jinja2', '*.j2', '*.njk', '*.twig', '*.liquid', '*.hbs',
        '*.handlebars', '*.mustache', '*.ejs']

# One template output tag: {{ }} of Jinja, Django, Nunjucks, Twig, Liquid and Handlebars/Mustache (not {{{ }}}, comments,
# block helpers or partials), or EJS <%= %>. A Go value ({{ .X }}, {{ $x }}) is left out (see EXTS), and so is one that
# starts with a string literal ({{ 'on' if x else 'off' }}).
OPEN = r'(?:\{\{(?![{!#/^>&])[-~]?\s*+(?![.$#/^>!"\']|else\b|end\b)|<%=\s*+(?!["\'`]))'
# A value whose name says it is a number (user.id, forloop.counter, page_count): no script can hide in it.
NUM = (r'(?![\w.]*?(?:\b|_)(?:id|pk|count|counter0?|index0?|revindex0?|length|size|total|page|num|number|year|month|'
       r'day|width|height)\s*[-~]?(?:\}\}|%>))')
# Filters that make a value safe in JavaScript (JSON, JS string escaping, numbers), JSON.stringify in EJS (its
# HTML-escaped quotes break the script rather than run it), URL builders (their output is a URL-encoded path), a
# choice between string literals (x ? 'a' : 'b'), and |safe and |raw (the unescaped-output rules report those).
JSSAFE = (r'\|\s*(?:tojson|json_script|escapejs|json|jsonify|json_encode|dump|int|float|integer|abs|round|length|'
          r'count|size|floatformat|yesno|safe|raw)\b|\|\s*e(?:scape)?\s*\(\s*["\'](?:js|javascript)\b|'
          r'JSON\.stringify\(|\b(?:url_for|path|url|static|asset)\(|\?\s*(?:\'[^\'\n]*\'|"[^"\n]*")\s*:')


def body(stop):
    """The rest of one output tag on one line, up to its closer, without any of the stop filters."""
    return r'(?:(?!\}\}|%>|' + stop + r')[^\n])*+(?:\}\}|%>)'


VALUE = OPEN + NUM + body(JSSAFE)
URLSAFE = (r'\|\s*(?:url|relative_url|absolute_url|url_encode|urlencode|urlize|safe_url|sanitize_url)\b|url_for\(|'
           r'\burl\(|\bpath\(|\bstatic\b|\basset\b')
# A URL value whose name says it comes from a user or the request (a profile's website, a next/return parameter).
USERURL = (r'(?=[\w.]*?(?:\b|_)(?i:website|homepage|home_?page|web_?site|blog|next|redirect(?:_?to|_?url|_?uri)?|'
           r'return(?:_?to|_?url|_?uri)?|callback(?:_?url)?|continue|came_from|goto|dest(?:ination)?)\s*'
           r'(?:\||[-~]?\}\}|-?%>))')


def q(s):
    """A YAML single-quoted scalar."""
    return "'" + s.replace("'", "''") + "'"


RULES = []


def rule(name, comment, message, severity, confidence, cwe, fix, include, matching, exclude=None):
    RULES.append(dict(name=name, comment=comment, message=message, severity=severity, confidence=confidence,
                      cwe=cwe, fix=fix, include=include, exclude=exclude, matching=matching))


def either(*alts):
    return ['    pattern-either:'] + ['      - pattern-regex: ' + q(a) for a in alts]


# --- escaping turned off ---

JINJA_EXTS = ['*.html', '*.htm', '*.xhtml', '*.jinja', '*.jinja2', '*.j2', '*.njk']
# filters that escape or clean the value before |safe, or turn it into JSON or a number
JINJA_CLEAN = (r'\|\s*(?:tojson|json_script|escape|e|force_escape|striptags|bleach\w*|sanitize\w*|clean\w*|linebreaks\w*|'
               r'urlize\w*|escapejs|length|wordcount|int|float)\b')
# request data printed with |safe is the Python pack's template-unescaped-output (High): skipped here so the bug is one finding
PY_REQUEST = (r'(?!request\.(?:args|form|values|cookies|headers|GET|POST|COOKIES|META|query_params|path_params|view_args|'
              r'json|data)\b)')
rule('jinja-unescaped-output',
     'Opengrep has no Jinja or Django template parser, so this rule reads templates as text (one {{ }} tag at a time).\n'
     '# Request data printed raw is the Python pack\'s template-unescaped-output (High); this rule covers every other value.',
     'A Jinja, Django or Nunjucks template prints a value with escaping turned off (the safe filter, or an '
     'autoescape off block). If the value holds user text, markup in it runs as script in the page (XSS).',
     'LOW', 'LOW', ['CWE-79'],
     'Drop |safe and let the template escape the value. For rich text, clean it with an HTML sanitizer with an allow '
     'list (bleach, nh3) and mark only the cleaned result as safe; keep autoescape on.',
     JINJA_EXTS,
     either(
         # |safe or |safeseq on anything but a string literal, a block or macro body, or a *html value built by code
         r'\{\{-?\s*+' + PY_REQUEST + r'(?!["\'][^"\'\n]*["\']\s*\|)(?!(?:caller|super)\(\)|block\.super\b|self\.|[\w.]*html\b)'
         + r'(?:(?!\}\}|' + JINJA_CLEAN + r')[^\n])*?\|\s*safe(?:seq)?\b(?:(?!\}\})[^\n])*\}\}',
         # an autoescape off block (Django: off, Jinja: false) that prints a value
         r'\{%-?\s*autoescape\s+(?:off|false)\s*-?%\}(?:(?!\{%-?\s*endautoescape)[\s\S])*?'
         + r'\{\{-?\s*+' + PY_REQUEST + r'(?!["\'][^"\'\n]*["\']\s*-?\}\})(?:(?!\}\})[^\n])*\}\}'),
     exclude=['*.twig'])

TWIG_CLEAN = (r'\|\s*(?:escape|e|sanitize_html|striptags|json_encode|length|abs|round|number_format|date|'
              r'url_encode)\b|app\.request\.')
rule('twig-unescaped-output',
     'Opengrep has no Twig parser, so this rule reads templates as text (one {{ }} tag or autoescape block at a time).\n'
     '# Request data printed raw is the PHP pack\'s twig-raw-output (High); this rule covers every other value.',
     'A Twig template prints a value with escaping turned off (the raw filter, or an autoescape false block). If the '
     'value holds user text, markup in it runs as script in the page (XSS).',
     'LOW', 'LOW', ['CWE-79'],
     'Drop |raw: Twig escapes by default. For rich text, clean it with an HTML sanitizer (Symfony\'s |sanitize_html) '
     'and print only the cleaned result.',
     ['*.twig'],
     either(
         # |raw on anything but a string literal, a template, form or *html value built by code, JSON or request data
         r'\{\{-?\s*+(?!["\'][^"\'\n]*["\']\s*\|)(?!(?:include|block|parent|source|form\w*|render\w*|csrf_token)\s*\()'
         + r'(?![\w.]*html\b)(?:(?!\}\}|' + TWIG_CLEAN + r')[^\n])*?\|\s*raw\b(?:(?!\}\})[^\n])*\}\}',
         r'\{%-?\s*autoescape\s+false\s*-?%\}(?:(?!\{%-?\s*endautoescape)[\s\S])*?'
         + r'\{\{-?\s*+(?!["\'][^"\'\n]*["\']\s*-?\}\})(?:(?!\}\}|app\.request\.)[^\n])*\}\}'))

rule('handlebars-unescaped-output',
     'Opengrep has no Handlebars or Mustache parser, so this rule reads templates as text (one tag at a time).',
     'A Handlebars or Mustache template prints a value without HTML escaping ({{{ }}} or {{& }}). If the value holds '
     'user text, markup in it runs as script in the page (XSS).',
     'LOW', 'LOW', ['CWE-79'],
     'Print with {{ value }} (escaped). For rich text, clean it with an HTML sanitizer with an allow list on the server '
     'and print only the cleaned result unescaped.',
     ['*.hbs', '*.handlebars', '*.mustache', '*.html', '*.htm'],
     either(
         # anything but a layout's body, a string literal or a *html value built by code
         r'\{\{\{~?\s*+(?!(?:body|yield|outlet)\s*~?\}\}\})(?![\w.@]*[hH]tml\b)(?!["\'])(?:(?!\}\}\})[^\n])+\}\}\}',
         r'\{\{&\s*+(?!(?:body|yield)\s*\}\})(?![\w.@]*[hH]tml\b)(?!["\'])(?:(?!\}\})[^\n])+\}\}'))

rule('ejs-unescaped-output',
     'Opengrep has no EJS parser, so this rule reads templates as text (one <%- %> tag at a time).',
     'An EJS template prints a value without HTML escaping (<%- %>). If the value holds user text, markup in it runs '
     'as script in the page (XSS).',
     'LOW', 'LOW', ['CWE-79'],
     'Print with <%= value %> (escaped). For rich text, clean it with an HTML sanitizer with an allow list (DOMPurify on '
     'the server, sanitize-html) and print only the cleaned result with <%-.',
     ['*.ejs'],
     either(
         # a plain value (a name, a member chain, an index), JSON.stringify or a Markdown renderer; other calls are
         # helpers that build their own markup (include, partials, layout blocks, i18n, link and asset tags)
         r'<%-\s*+(?:JSON\.stringify|marked|markdown|md\.render|markdownIt\.render|converter\.makeHtml)\s*\([^\n]*?%>',
         r'<%-\s*+(?!(?:body|content|excerpt|permalink|yield)\s*[-_]?%>)(?![\w$.]*[hH]tml\b)'
         + r'(?![\w$.]*\.(?:content|excerpt|permalink)\s*[-_]?%>)[\w$.]+(?:\[[^\]\n]*\][\w$.]*)*\s*'
         + r'(?:(?:\|\||\?\?)[^(\n]*?)?[-_]?%>'))

rule('go-template-unescaped',
     'Opengrep has no Go template parser, so this rule reads templates as text (one {{ }} action at a time).',
     'A Go template marks a value as safe HTML, JavaScript, CSS or URL (safeHTML, safeJS, safeHTMLAttr, safeCSS, '
     'safeURL), so html/template no longer escapes it. If the value holds user text, it runs as script in the page '
     '(XSS).',
     'LOW', 'LOW', ['CWE-79'],
     'Remove the safe* function and let html/template escape the value. For rich text, clean it with an HTML '
     'sanitizer with an allow list (bluemonday) before marking it safe.',
     ['*.tmpl', '*.gohtml', '*.gotmpl', '*.html', '*.htm'],
     either(
         # on anything but a string literal, page content the site renders itself, or a partial or translation
         r'\{\{-?\s*+(?!["`][^"`\n]*["`]\s*\|)(?![^}\n]*\.(?:Content|Summary|TableOfContents|Inner)\b)'
         + r'(?![^}\n]*\b(?:partial|T|i18n|'
         + r'markdownify|highlight)\b)(?:[^{}\n]*?\|\s*)?safe(?:HTML|HTMLAttr|JS|CSS|URL)\b(?!\s*["`])[^{}\n]*\}\}'))

# --- template values in a script, event handler, javascript: URL, URL or style ---

SCRIPT = (r'<script\b(?![^>]*\btype\s*=\s*["\']?(?!(?:text/javascript|application/javascript|text/ecmascript|'
          r'application/ecmascript|module)(?:["\'\s>]|$))[^"\'\s>])[^>]*>(?:(?!</script)[\s\S])*+</script\s*>')
rule('template-value-in-script',
     'Opengrep has no template parser, so this rule reads templates as text: a {{ }} or <%= %> value outside quotes in\n'
     '# an inline script.',
     'A template value is written into an inline script outside a string. HTML escaping does not protect JavaScript '
     'code, so a value like alert(1) runs as script (XSS).',
     'MEDIUM', 'LOW', ['CWE-79'],
     'Pass data to scripts as JSON: Django {{ value|json_script:"id" }}, Jinja {{ value|tojson }}, Twig '
     '{{ value|json_encode|raw }} or a data- attribute read with JSON.parse. Never write a template value into script '
     'code.',
     EXTS,
     ['    patterns:',
      '      - pattern-regex: ' + q(SCRIPT),
      '      - pattern-regex: ' + q(r'(?:[=(,:\[?+]|\breturn)[ \t]*+' + VALUE + r'(?=[ \t]*(?:[;,)\]}]|\r?\n))')])

rule('template-value-in-event-handler',
     'Opengrep has no template parser, so this rule reads templates as text (one attribute at a time).',
     'A template value is written into an inline event handler (onclick, onload, ...). The browser decodes HTML '
     'escapes in the attribute before it runs the code, so a quote in the value ends the string and the rest runs as '
     'script (XSS).',
     'LOW', 'LOW', ['CWE-79'],
     'Put the value in a data- attribute and read it from a script file (element.dataset), or escape it for '
     'JavaScript (Django |escapejs, Twig |e(\'js\'), Jinja |tojson) and attach the handler with addEventListener.',
     EXTS,
     either(r'\s(?i:on[a-z]{3,})\s*=\s*(?:"[^"\n]*?' + VALUE + r"|'[^'\n]*?" + VALUE + ')'))

rule('template-value-in-javascript-url',
     'Opengrep has no template parser, so this rule reads templates as text (one attribute at a time).',
     'A template value is written into a javascript: URL. The browser decodes HTML escapes in the URL before it runs '
     'the code, so a quote in the value ends the string and the rest runs as script (XSS).',
     'MEDIUM', 'MEDIUM', ['CWE-79'],
     'Use a button with a handler attached from a script file and the value in a data- attribute instead of a '
     'javascript: URL.',
     EXTS,
     either(r'\s(?:href|src|action|formaction|data)\s*=\s*(?:"\s*(?i:javascript):[^"\n]*?' + VALUE
            + r"|'\s*(?i:javascript):[^'\n]*?" + VALUE + ')'))

URLATTR = (r'(?:<(?:a|area|base)\b[^>]*?\shref|\sformaction|<form\b[^>]*?\saction|<(?:iframe|frame|embed)\b[^>]*?\ssrc|'
           r'<object\b[^>]*?\sdata)\s*=\s*["\']?\s*')
rule('template-url-unchecked',
     'Opengrep has no template parser, so this rule reads templates as text (one attribute at a time).',
     'A link, form or frame URL is a template value from a user or the request (a website, next, return_to or '
     'redirect value) with no URL filter. HTML escaping does not stop a javascript: URL, which runs as script when '
     'clicked (XSS), and any other site can be linked (open redirect).',
     'LOW', 'LOW', ['CWE-79', 'CWE-601'],
     'Check the URL on the server before it reaches the template: allow only http and https (or a relative path on '
     'your own site), or build it with the framework\'s URL helper.',
     EXTS,
     either(URLATTR + OPEN + NUM + USERURL + body(URLSAFE)))

STYLESAFE = JSSAFE + r'|\|\s*(?:percent\w*|widthratio)\b'
NUMSTYLE = NUM.replace('day|width|height)', 'day|width|height|percent|pct|progress|opacity|ratio|size)')
STYLEVALUE = OPEN + NUMSTYLE + body(STYLESAFE)
rule('template-value-in-style',
     'Opengrep has no template parser, so this rule reads templates as text (one style attribute or block at a time).',
     'A template value is written into CSS (a style attribute or a style block). HTML escaping does not protect CSS, '
     'so the value can add rules that load outside resources, overlay the page or leak data from it (CSS injection).',
     'LOW', 'LOW', ['CWE-79'],
     'Map the value to a fixed list of class names or allowed values on the server, or check it against a strict '
     'pattern (a number, a #rrggbb colour) before it reaches the template.',
     EXTS,
     ['    pattern-either:',
      '      - pattern-regex: ' + q(r'\sstyle\s*=\s*(?:"[^"\n]*?' + STYLEVALUE + r"|'[^'\n]*?" + STYLEVALUE + ')'),
      '      - patterns:',
      '          - pattern-regex: ' + q(r'<style\b[^>]*>(?:(?!</style)[\s\S])*+</style\s*>'),
      '          - pattern-regex: ' + q(STYLEVALUE)])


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
    y = ['# Berite rule pack, Templates. Written from scratch for Berite.',
         '# Licensed AGPL-3.0, like the rest of this repository (see LICENSE).',
         '# Generated by gen.py: edit that file, not this one.',
         '# ' + r['comment'],
         'rules:',
         '  - id: berite.templates.' + r['name'],
         '    message: >-', fold(r['message'], '      '),
         '    severity: ' + r['severity'],
         '    languages: [regex]',
         '    metadata:',
         '      cwe: [' + ', '.join('"%s"' % c for c in r['cwe']) + ']',
         '      confidence: ' + r['confidence'],
         '      category: security',
         '      fix_hint: >-', fold(r['fix'], '        '),
         '    paths:',
         '      include: [' + ', '.join('"%s"' % e for e in r['include']) + ']']
    if r['exclude']:
        y.append('      exclude: [' + ', '.join('"%s"' % e for e in r['exclude']) + ']')
    y += r['matching']
    with open(os.path.join(HERE, r['name'] + '.yaml'), 'w') as f:
        f.write('\n'.join(y) + '\n')
print(len(RULES), 'rules written')
