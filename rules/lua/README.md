# Berite rules for Lua

Opengrep rules that Berite runs on Lua code, mainly OpenResty: nginx Lua modules, Kong plugins and Apache APISIX
plugins. They cover:

- shell commands, `load`/`loadstring`/`dofile`, file paths and SQL (lua-resty-mysql, pgmoon, LuaSQL);
- subrequests and outgoing HTTP (`ngx.location.capture`, `ngx.exec`, lua-resty-http, LuaSocket) and redirects;
- TLS verification and `math.random` for secrets.

Rule ids start with `berite.lua.`, for example `berite.lua.command-injection`.

## Run the tests

```sh
sh rules/test.sh lua
```

Each rule `<name>.yaml` has a test file next to it: `<name>.lua`. A line marked `ruleid:` must be flagged, and a line
marked `ok:` must not.

## Two kinds of rules

- A taint rule follows request data (a query argument, a header, the body) to a dangerous call.
- A pattern rule flags risky code even when no request data is involved.

### Taint rules: request data reaches a dangerous call

| Rule | Finds | Severity | Confidence |
|---|---|---|---|
| command-injection | request data in a shell command (`os.execute`, `io.popen`, `ngx.pipe.spawn` with a string, resty.shell) | High | High |
| code-injection | request data run as Lua code (`load`, `loadstring`, `dofile`, `loadfile`) | High | High |
| sql-injection | request data in the text of an SQL query, or in SQL text built with `..` or `string.format` | High | High |
| path-traversal | request data in a file path that is opened, read, deleted or renamed | High | Medium |
| ssrf | request data picks the target of a subrequest or an outgoing HTTP request | High | Medium |
| open-redirect | request data as a redirect target (`ngx.redirect`, a `Location` header) | Medium | High |

### Pattern rules: risky code

| Rule | Finds | Severity | Confidence |
|---|---|---|---|
| tls-verify-disabled | certificate checks turned off (`ssl_verify = false`, `sslhandshake` with verify false, `verify = "none"`) | Medium | High |
| insecure-random | `math.random` making a token, session id, password, key, nonce or code | Medium | Medium |

## Where request data comes from

The taint rules share one block of sources. `gen.py` writes it into each rule between the comments
`>>> shared Lua request sources` and `<<< shared Lua request sources`. The sources are:

- the nginx variables a client sets: `ngx.var.arg_*`, `http_*`, `cookie_*`, the URI and the query string (also as
  `ctx.var.*` in APISIX), not the ones nginx or the app set;
- `ngx.req.get_uri_args`, `get_post_args`, `get_headers`, `get_body_data` and `raw_header`;
- Kong's `kong.request.get_*` and APISIX's `core.request.*` readers.

The block also skips test suites (`t/`, `spec/`, `test/`, `*_spec.lua`, `*_test.lua`). In ssrf, a value an app
function returns and a table looked up by request data (`backends[name]`) are clean: they hold the app's own values.

### Change the sources

1. Edit `SOURCES` in `rules/lua/gen.py`, never the block inside a rule.
2. Run `python3 rules/lua/gen.py rules/lua`.
3. Run the tests.

## Known limits

- Taint is followed inside one file only.
- A function that returns several values taints all of them when one is request data, so a URL returned next to a
  request header is flagged by ssrf.
- Opengrep reads Lua only from `.lua` files. The Lua inside nginx configs (`content_by_lua_block` and the other
  `*_by_lua` directives) is not read; Berite lists those configs as a coverage gap. A `.lua` file that starts with a
  `#!` line is not parsed at all, which Berite shows as a coverage gap for that file.
- tls-verify-disabled skips a setting passed through (`if conf.ssl_verify == false then`).

## Licence

AGPL-3.0, see LICENSE. Written from scratch from the Lua, OpenResty, Kong and APISIX documentation and the CWE texts:
never copy from semgrep-rules, opengrep-rules, the Semgrep Registry or luacheck.
