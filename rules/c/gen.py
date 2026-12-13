#!/usr/bin/env python3
# gen.py: writes the shared C/C++ input-source and propagator block into every taint rule between the marker comments,
# so the block has one source of truth (rules/c/README.md). Run after editing SOURCES. Licence: AGPL-3.0.
import glob, re, sys

SOURCES = '''    # >>> shared C input sources (rules/c/README.md); edit in gen.py, not here
    pattern-sources:
      # the command line: main's argv, as the parameter, so a check on argv[i] later sanitizes it
      - patterns:
          - pattern-either:
              - pattern: |
                  $T main(int $C, char **$V, ...) { ... }
              - pattern: |
                  $T main(int $C, char *$V[], ...) { ... }
              - pattern: |
                  $T main(int $C, const char **$V, ...) { ... }
              - pattern: |
                  $T main(int $C, const char *$V[], ...) { ... }
          - focus-metavariable: $V
      # the environment; a CGI program gets the query string, the form fields' length and the headers there
      - pattern-either:
          - pattern: getenv(...)
          - pattern: secure_getenv(...)
          - pattern: std::getenv(...)
      # bytes read from a socket, a file, a pipe or stdin into the buffer passed in. only: the buffer is input after
      # the call, but the call's result (a byte count, an item count, the buffer's pointer) is not
      - by-side-effect: only
        patterns:
          - pattern-either:
              - pattern: recv($FD, $B, ...)
              - pattern: recvfrom($FD, $B, ...)
              - pattern: read($FD, $B, ...)
              - pattern: fread($B, ...)
              - pattern: fgets($B, ...)
              - pattern: gets($B)
              - pattern: scanf($F, ..., $B, ...)
              - pattern: fscanf($S, $F, ..., $B, ...)
          - focus-metavariable: $B
      # the same into a variable or struct passed by address: read(fd, &len, sizeof len)
      - by-side-effect: only
        patterns:
          - pattern-either:
              - pattern: recv($FD, &$B, ...)
              - pattern: recvfrom($FD, &$B, ...)
              - pattern: read($FD, &$B, ...)
              - pattern: fread(&$B, ...)
              - pattern: scanf($F, ..., &$B, ...)
              - pattern: fscanf($S, $F, ..., &$B, ...)
          - focus-metavariable: $B
    # copies carry the input into their destination buffer
    pattern-propagators:
      - {pattern: "strcpy($D, $S)", from: $S, to: $D}
      - {pattern: "strncpy($D, $S, ...)", from: $S, to: $D}
      - {pattern: "strcat($D, $S)", from: $S, to: $D}
      - {pattern: "strncat($D, $S, ...)", from: $S, to: $D}
      - {pattern: "strlcpy($D, $S, ...)", from: $S, to: $D}
      - {pattern: "strlcat($D, $S, ...)", from: $S, to: $D}
      - {pattern: "memcpy($D, $S, ...)", from: $S, to: $D}
      - {pattern: "memmove($D, $S, ...)", from: $S, to: $D}
      - {pattern: "sprintf($D, ..., $S, ...)", from: $S, to: $D}
      - {pattern: "snprintf($D, $N, ..., $S, ...)", from: $S, to: $D}
      - {pattern: "sscanf($S, $F, ..., $D, ...)", from: $S, to: $D}
    # <<< shared C input sources
'''

def sources(m):
    # a pattern twin keeps its own sources (README) in the shared list, before the propagators
    own = re.search(r"      # this rule's own .*?\n(?=(    #[^\n]*\n)*    pattern-propagators:)", m.group(0), flags=re.S)
    if not own:
        return SOURCES
    return re.sub(r'(?m)^(?=(    #[^\n]*\n)*    pattern-propagators:)', lambda _: own.group(0), SOURCES, count=1)

for f in sorted(glob.glob(sys.argv[1] + '/*.yaml')):
    t = open(f).read()
    n = re.sub(r'    # >>> shared C input sources.*?    # <<< shared C input sources\n', sources, t, flags=re.S)
    if n != t:
        open(f, 'w').write(n)
