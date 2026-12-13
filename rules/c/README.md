# Berite rules for C and C++

Opengrep rules that Berite runs on C and C++ code. They cover:

- the C standard library and POSIX: string copies, `printf` and `scanf`, `system` and `popen`, `alloca`, temporary
  files, `chmod`;
- databases through their C APIs: SQLite, MySQL and PostgreSQL (libpq);
- TLS and crypto: OpenSSL, wolfSSL, mbed TLS and libcurl.

Each rule runs on both languages (`languages: [c, cpp]`). Rule ids start with `berite.c.`, for example
`berite.c.format-string-input`.

## Run the tests

```sh
sh rules/test.sh c
```

Each rule `<name>.yaml` has a test file next to it, `<name>.c` or `<name>.cpp`. A line marked `ruleid:` must be
flagged, and a line marked `ok:` must not.

## Two kinds of rules

- A taint rule follows input (the command line, the environment, bytes read from a socket, file or stdin) to a
  dangerous call.
- A pattern rule flags risky code even when no input is involved.

Several taint rules have a pattern twin. The taint rule is more precise; the pattern rule finds more cases. It skips
what its taint rule reports, so one bug gives one finding.

### Taint rules: input reaches a dangerous call

| Rule | Finds | Severity | Confidence |
|---|---|---|---|
| command-injection | input in `system`, `popen` or the script of `sh -c` | High | Medium |
| format-string-input | input as the format of `printf`, `fprintf`, `snprintf`, `syslog`, `err` and the `v*` forms | High | High |
| buffer-copy-input | input copied with `strcpy`, `strcat`, `sprintf` with `%s` or `vsprintf`, with no length check | High | Medium |
| memcpy-input-length | a length from input in `memcpy`, `memmove`, `strncpy` or `strncat`, with no bounds check | High | Medium |
| alloca-input | a size from input in `alloca` | Medium | Medium |
| malloc-size-overflow | a count from input multiplied in a `malloc` or `realloc` size, with no overflow check | High | Medium |
| array-index-input | a number from input as the index of an array declared in the same function, with no bounds check | Medium | Medium |
| sql-injection | input in the SQL text of `sqlite3_exec` / `sqlite3_prepare*`, `mysql_query` / `mysql_real_query` or `PQexec` / `PQexecParams` / `PQprepare` | High | High |

### Pattern rules: risky code

| Rule | Finds | Severity | Confidence |
|---|---|---|---|
| gets | any call to `gets` | High | High |
| unbounded-copy | `strcpy`, `strcat`, `sprintf` with `%s` or `vsprintf` into a fixed-size local array from a source whose length isn't checked | Medium | Medium |
| scanf-unbounded | `scanf`, `fscanf` or `sscanf` with `%s` or `%[` and no width | High | High |
| format-string-variable | a `printf`-style call whose only argument is a variable format | Medium | Medium |
| shell-command-built | `system` or `popen` running text built with `sprintf` `%s` or C++ string concatenation | Medium | Medium |
| insecure-random | `rand`, `random` or `drand48` stored in a token, password, key, salt or nonce, or used in a function named like one | Medium | Medium |
| insecure-tempfile | `tmpnam`, `tempnam` or `mktemp` | Medium | High |
| tls-verify-disabled | `SSL_VERIFY_NONE` on a client, `CURLOPT_SSL_VERIFYPEER` / `VERIFYHOST` set to 0, `MBEDTLS_SSL_VERIFY_NONE` | High | Medium |
| weak-hash-secret | MD5 or SHA-1 (OpenSSL, CommonCrypto, mbed TLS) over a password, secret, token or salt | Medium | Medium |
| weak-cipher | DES, 3DES, RC4, RC2, Blowfish, CAST5, IDEA, SEED or ECB mode, in OpenSSL or mbed TLS | Medium | High |
| hardcoded-secret | a literal password, API key, private key or token in a variable, a struct initializer or a `#define`; the finding's code snippet hides string literals | Medium | Medium |
| strncat-sizeof | `strncat` given the whole size of the destination | Medium | High |
| world-writable-chmod | `chmod` / `fchmod` with a mode that lets every user write (`0666`, `0777`, `S_IWOTH`); a mask (`st.st_mode & 07777`) is not flagged | Medium | High |

Rule notes:

- tls-verify-disabled skips server contexts (`SSL_CTX_new(TLS_server_method())`, `SSL_accept`), where
  `SSL_VERIFY_NONE` only means the server doesn't ask clients for a certificate.
- tls-verify-disabled, weak-hash-secret, weak-cipher and hardcoded-secret skip test code (`test/`, `tests/`,
  `*_test.c` and similar), which uses them on purpose.

## Where input comes from

The taint rules share one block of sources and propagators. `gen.py` writes it into each rule between the comments
`>>> shared C input sources` and `<<< shared C input sources`. It covers:

- `argv` of `main`;
- `getenv` and `secure_getenv` (a CGI program gets the query string and the headers there);
- the buffer that `recv`, `recvfrom`, `read`, `fread`, `fgets`, `gets`, `scanf` or `fscanf` fill, also a variable or
  struct passed by address (`read(fd, &len, sizeof len)`). What the call returns (a byte count, an item count,
  `fgets`'s pointer) is not input: the program chose its bound. memcpy-input-length is the exception: there the byte
  count is a length the sender chooses, and it overflows a destination smaller than the read buffer.

Copies carry the input on: `strcpy`, `strncpy`, `strcat`, `strncat`, `strlcpy`, `strlcat`, `memcpy`, `memmove`,
`sprintf`, `snprintf` and `sscanf` taint their destination.

What counts as checked depends on the rule: a comparison of the value with a bound (`if (n > sizeof buf) return;`),
`MIN` / `std::min`, a number parsed with `atoi` or `strtol` for the shell and SQL rules, `strlen(s) < sizeof buf`
for the copy rules, also in a sum (`strlen(buf) + strlen(s) + 1 > sizeof buf`).

### Change the sources

1. Edit `SOURCES` in `rules/c/gen.py`, never the block inside a rule.
2. Run `python3 rules/c/gen.py rules/c`.
3. Run the tests above.

## Known limits

- Opengrep reads C and C++ without the preprocessor. Code inside `#ifdef` branches is read as if every branch were
  on, and a file that uses project macros in unusual places is parsed only in part (a `code` coverage gap).
- Taint is followed inside one file only. The tests check flows inside one function, because `opengrep --test`
  runs without `--taint-intrafile`; scans follow calls between functions of the same file.
- Wrappers are not followed: a project that reads the network through its own function (not `recv` or `read`) has
  no input source.
- Types are not known: array-index-input can't tell a 256-entry table indexed by a byte from a smaller one unless
  the byte is cast to `unsigned char`.
- A write at a computed index (`b[n] = 0` after a `read`) makes Opengrep forget the input in the whole buffer, so
  later uses of `b` are not followed.

## Licence

AGPL-3.0, see LICENSE. Write rules from scratch: never copy from semgrep-rules, opengrep-rules, the Semgrep Registry,
CodeQL queries or Flawfinder's and cppcheck's checks.
