#!/usr/bin/env python3
# gen.py: writes the request-data matching of the OCaml request rules between the marker comments: the shared
# sources (rules/ocaml/README.md) around each rule's sinks. Opengrep's taint mode misses most OCaml handlers (it
# follows only `let f = fun ...` functions), so these are pattern rules that follow a request value through one
# binding. Run after editing SOURCES or SINKS. Licence: AGPL-3.0.
import glob, re, sys

# request data: Dream, Opium and Cohttp readers
SOURCES = [
    'Dream.query $R $K', 'Dream.queries $R $K', 'Dream.param $R $K', 'Dream.header $R $K', 'Dream.headers $R $K',
    'Dream.cookie $R $K', 'Dream.body $R', 'Dream.form $R', 'Dream.form ~csrf:$C $R', 'Dream.all_queries $R',
    'Dream.target $R',
    'Opium.Request.query $K $R', 'Request.query $K $R', 'Opium.Router.param $R $K', 'Router.param $R $K',
    'Opium.Request.header $K $R', 'Request.header $K $R', 'Opium.Request.to_plain_text $R',
    'Request.to_plain_text $R', 'Request.urlencoded $K $R',
    'Uri.get_query_param $U $K', 'Uri.get_query_param\' $U $K', 'Cohttp_lwt.Body.to_string $B',
]

# each rule's sinks; $X is the value that must not hold request data
SINKS = {
    'command-injection': [
        'Sys.command $X', 'Unix.system $X', 'Unix.open_process_in $X', 'Unix.open_process_out $X',
        'Unix.open_process $X', 'Unix.open_process_full $X $E', 'Unix.execv $X $A', 'Unix.execvp $X $A',
        'Unix.create_process $X $A $I $O $E', 'Lwt_process.shell $X',
    ],
    'unsafe-deserialization': [
        'Marshal.from_string $X ...', 'Marshal.from_bytes $X ...', 'Marshal.from_channel $X', 'input_value $X',
        'Stdlib.input_value $X',
    ],
}

SAFE = ['Filename.quote $Q', 'Filename.quote_command $P ...', 'int_of_string $Q', 'int_of_string_opt $Q',
        'float_of_string $Q']


def safe(indent):
    # a value quoted for the shell or parsed as a number is no longer request text
    return [f'{indent}- pattern-not-inside: {s}' for s in SAFE]


def block(name):
    sinks = SINKS[name]
    out = ['    # >>> shared OCaml request data (rules/ocaml/README.md); edit in gen.py, not here',
           '    # test suites call handlers with made-up requests',
           '    paths:', '      exclude: ["test/", "tests/"]',
           '    pattern-either:',
           '      # a request value used in place',
           '      - patterns:', '          - pattern-either:']
    out += [f'              - pattern: {s}' for s in sinks]
    out += ['          - metavariable-pattern:', '              metavariable: $X', '              patterns:',
            '                - pattern-either:']
    out += [f"                    - pattern: {s}" for s in SOURCES]
    out += safe('                ')
    out += ['      # a request value bound by let, match or >>= first',
            '      - patterns:', '          - pattern-either:',
            '              - pattern-inside: |', '                  let $V = $S in', '                  ...',
            '              - pattern-inside: |', '                  match $S with', '                  | Some $V -> ...',
            '              - pattern-inside: |', '                  match $S with', '                  | Ok $V -> ...',
            '              - pattern-inside: |', '                  $S >>= fun $V -> ...',
            '              - pattern-inside: |', '                  $S >|= fun $V -> ...',
            '          - metavariable-pattern:', '              metavariable: $S', '              pattern-either:']
    out += [f"                - pattern: {s}" for s in SOURCES]
    out += ['          - pattern-either:']
    out += [f'              - pattern: {s}' for s in sinks]
    out += ['          - metavariable-pattern:', '              metavariable: $X', '              patterns:',
            '                - pattern: $V']
    out += safe('                ')
    out += ['    # <<< shared OCaml request data']
    return '\n'.join(out) + '\n'


for f in sorted(glob.glob(sys.argv[1] + '/*.yaml')):
    name = f.rsplit('/', 1)[-1][:-5]
    if name not in SINKS:
        continue
    t = open(f).read()
    n = re.sub(r'    # >>> shared OCaml request data.*?    # <<< shared OCaml request data\n', lambda m: block(name), t,
               flags=re.S)
    if n != t:
        open(f, 'w').write(n)
