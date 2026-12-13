# Berite rules for Ruby

Opengrep rules that Berite runs on Ruby code. They cover:

- Rails: ActiveRecord, ActionController and ERB templates;
- Roda and Sequel, and also Sinatra and Rack.

Rule ids start with `berite.ruby.`, for example `berite.ruby.sql-injection`.

## Run the tests

```sh
sh rules/test.sh ruby
```

Each rule `<name>.yaml` has a test file next to it: `<name>.rb`, or `<name>.erb` for templates. A line marked
`ruleid:` must be flagged, and a line marked `ok:` must not.

## Two kinds of rules

- A taint rule follows request data (params, cookies, headers) to a dangerous call.
- A pattern rule flags risky code even when no request data is involved.

Several taint rules have a pattern twin. The taint rule is more precise; the pattern rule finds more cases. It skips
what its taint rule reports, so one bug gives one finding.

### Taint rules: request data reaches a dangerous call

| Rule | Finds | Severity | Confidence |
|---|---|---|---|
| sql-injection | request data in Sequel `DB[]`, `run`, `lit`, `where`, `order`, or ActiveRecord `where`, `order`, `find_by_sql`, `execute` | High | High |
| command-injection | request data in `system`, `exec`, `spawn`, backticks, `%x`, `Open3`, `IO.popen`, `Kernel#open`, or SSH `exec!` / `cmd` | High | High |
| code-injection | request data in `eval`, string `instance_eval` / `class_eval`, `ERB.new` or `render inline:` | High | High |
| unsafe-reflection | request data in `constantize`, `const_get`, `send`, `public_send`, `try` or `method` | High | Medium |
| unsafe-deserialization | request data in `Marshal.load`, `YAML.load` / `unsafe_load`, `Oj.load` (object mode) or `JSON.load` | High | High |
| reflected-xss | request data in `html_safe`, `raw`, `render html:`, or returned by a Roda or Sinatra route | High | High |
| open-redirect | request data in `redirect_to`, `r.redirect`, Sinatra `redirect` or a `Location` header | Medium | High |
| ssrf | a URL built from request data in Net::HTTP, `URI.open`, HTTParty, Faraday, RestClient, Excon, HTTP.rb or Typhoeus | High | Medium |
| path-traversal | request data in `File.read` / `open` / `write`, `send_file`, `render file:` or FileUtils | High | High |
| regex-injection | request data compiled as a regular expression (`Regexp.new`, an interpolated `/.../`) | Medium | High |

### Pattern rules: risky code

| Rule | Finds | Severity | Confidence |
|---|---|---|---|
| sql-string-built | SQL text built by interpolation in the same calls as sql-injection, with any value | High | Medium |
| shell-command-built | a one-string shell command that interpolates an unescaped value | High | Medium |
| ssh-command-built | an SSH command string (`ssh.exec!`, `sshable.cmd`) that interpolates a value without `shellescape` | High | Medium |
| eval-dynamic | `eval` or a string `*_eval` on any non-literal string | Medium | Low |
| unsafe-deserializer | `Marshal.load`, `YAML.unsafe_load` or `Oj` object mode on any non-literal input | Medium | Medium |
| erb-unescaped-output | `<%==`, `raw(...)` or `.html_safe` on dynamic values in a template (a regex rule, `*.erb` files only) | Medium | Medium |
| mass-assignment-permit-all | `params.permit!` | High | High |
| mass-assignment-privileged | a `permit(...)` list with an admin, role, owner or account id field | High | Medium |
| mass-assignment-raw-params | Sequel `new` / `set` / `update` / `insert` or ActiveRecord `update` with raw `r.params` or `to_unsafe_h` | High | Medium |
| insecure-random-secret | `rand`, `Random`, `sample` or `shuffle` making a token, password, code or key | Medium | Medium |
| weak-hash-secret | MD5 or SHA-1 over a password, token, salt or key | Medium | Medium |
| weak-cipher | DES, 3DES, RC4, RC2, Blowfish or ECB mode | Medium | High |
| hardcoded-secret | `secret_key_base` or a secret constant written in the source | Medium | Medium |
| jwt-verify-disabled | `JWT.decode` with verification `false` or the `none` algorithm allowed | High | Low |
| tls-verify-disabled | `VERIFY_NONE`, `verify: false` or `verify_ssl: false`, except under `development?` | High | Low |
| cookie-insecure | a session or cookie with `httponly: false` or `secure: false` | Medium | High |
| xml-external-entities | Nokogiri or LibXML with `NOENT`, `DTDLOAD` or `config.noent` | High | High |
| compound-hash | a `def hash` that mixes values with `^`, `+`, `*` or `\|` instead of `[...].hash` | Low | Medium |

## Where request data comes from

The 10 taint rules share one block of sources. It's the same in every rule, between the comments
`--- shared Ruby request sources: …` and `--- end of the shared Ruby sources ---`. It covers:

- Rails `params`, `cookies` and `request.*`;
- Rack `env["HTTP_*"]`;
- Roda `r.params`, `typecast_params.str` and `r.on String` captures.

These are not request data, so they are not sources:

- a local `params = …` assigned in the method;
- a block's own `|params|` (in both `do … end` and `{ }` blocks);
- a lambda's own `->(params)`.

To change the shared block, edit it the same way in all 10 rules, then run the tests.

## Known limits

- Ruby inside ERB `<% %>` tags is not parsed; templates are checked with regexes only.
- Taint is followed inside one file only.

## Licence

AGPL-3.0, see LICENSE. Write rules from scratch: never copy from semgrep-rules, opengrep-rules, the Semgrep Registry
or Brakeman.
