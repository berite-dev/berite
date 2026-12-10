# Berite rules for Elixir

Opengrep rules that Berite runs on Elixir code and Phoenix templates. They cover:

- Phoenix controllers and LiveViews: action params, event and URL params, the conn's params, headers, cookies and body;
- Ecto and raw SQL drivers, `System`/`:os`/`Port` commands, `Code`/`EEx` evaluation, `File` and `send_file`,
  HTTP clients, redirects, HTML output and `:erlang.binary_to_term`;
- secrets in release configs, weak hashes and `raw/1` in templates.

Rule ids start with `berite.elixir.`, for example `berite.elixir.sql-injection`.

## Run the tests

```sh
sh rules/test.sh elixir
```

Each rule `<name>.yaml` has a test file next to it: `<name>.ex` or `<name>.heex`. A line marked `ruleid:` must be
flagged, and a line marked `ok:` must not.

## Two kinds of rules

- A taint rule follows request data (a controller's params, a LiveView event, a header) to a dangerous call.
- A pattern rule flags risky code even when no request data is involved.

### Taint rules: request data reaches a dangerous call

| Rule | Finds | Severity | Confidence |
|---|---|---|---|
| sql-injection | request data in the text of an SQL query (`Ecto.Adapters.SQL`, `Repo.query`, Postgrex, MyXQL, an Ecto `fragment`) | High | High |
| command-injection | request data in the program or shell script a command runs (`System.cmd`, `System.shell`, `:os.cmd`, `Port.open`) | High | High |
| code-injection | request data evaluated as code or as an EEx template (`Code.eval_string`, `EEx.eval_string`) | High | High |
| unsafe-deserialization | request data decoded with `:erlang.binary_to_term` | High | High |
| atom-exhaustion | request data turned into atoms (`String.to_atom`, `Module.concat`, JSON decoded with `keys: :atoms`) | Medium | High |
| reflected-xss | request data sent back as HTML without escaping (`raw/1`, a `{:safe, value}` tuple, `html/2`) | High | High |
| path-traversal | request data in a file path that is read, written, deleted or sent | High | Medium |
| ssrf | request data as the URL of an outgoing HTTP request (HTTPoison, Req, Tesla, Finch, `:httpc`) | High | Medium |
| open-redirect | request data as the target of `redirect(conn, external: ...)` | Medium | High |

### Pattern rules: risky code

| Rule | Finds | Severity | Confidence |
|---|---|---|---|
| sql-string-built | SQL text built by interpolation or concatenation of a variable, run as a raw query | Medium | Medium |
| hardcoded-secret | a secret (`secret_key_base`, a signing or encryption key, a password, an API key) written in a release config or app code | High | Medium |
| weak-hash | a password, token or key hashed with MD5 or SHA-1 (`:crypto`) | Medium | Medium |
| template-raw-output | a template printing a plain assign or field with `raw/1` (`.heex`, `.eex`, `.leex`, `~H`) | Low | Low |

## Where request data comes from

The taint rules share one block of sources and one sanitizer block. `gen.py` writes them into each rule between the
comments `>>> shared Elixir request sources` / `<<< shared Elixir request sources` and
`>>> shared Elixir app-call sanitizer` / `<<< shared Elixir app-call sanitizer`. The sources are:

- the params argument of a controller action: the one after `conn` (not a plug's `call`/`init`);
- the params of the LiveView callbacks `handle_event`, `handle_params` and `mount`;
- the conn's `params`, `query_params`, `body_params`, `path_params`, headers, cookies, query string and path, and
  `get_req_header` and `read_body`.

A call into the app's own modules (`Accounts.get_user!(id)`) returns app data, not the request text, so it is clean.
Calls into the standard library, Ecto, Phoenix, Plug, Jason and the HTTP clients pass the data through. A helper
named `validate_*`, `verify_*`, `sanitize_*` or `safe_*` is clean too.

### Change the sources

1. Edit `SOURCES` or `APPCALL` in `rules/elixir/gen.py`, never the blocks inside a rule.
2. Run `python3 rules/elixir/gen.py rules/elixir`.
3. Run the tests.

## Known limits

- Taint is followed inside one file only. A controller that hands params to a context module which builds the SQL is
  missed; sql-string-built still flags the query.
- Opengrep has no EEx or HEEx parser. Only template-raw-output reads templates (as text), and Berite lists them as a
  coverage gap. A `~H` sigil is a string to the Elixir parser, so only that rule sees `raw` inside it.
- hardcoded-secret reads `config.exs`, `prod.exs`, `runtime.exs`, `releases.exs` and `.ex` files. Dev and test configs,
  seeds and factories hold throwaway values on purpose.
- A keyword pair inside a longer keyword list can't be matched by key, which is why hardcoded-secret is a text rule.

## Licence

AGPL-3.0, see LICENSE. Written from scratch from the Elixir, Phoenix, Ecto and Erlang/OTP documentation and the CWE
texts: never copy from semgrep-rules, opengrep-rules, the Semgrep Registry, Sobelow or Credo rules.
