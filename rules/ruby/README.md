# Berite Ruby rule pack

Clean-room Opengrep rules for Rails (ActiveRecord, ActionController, ERB) and Roda/Sequel (also Sinatra/Rack).
Each `<name>.yaml` has its test file `<name>.rb` (or `.erb`) with `ruleid:` / `ok:` lines. Run `rules/test.sh ruby`.
Licence: AGPL-3.0, see LICENSE. Never copy from semgrep-rules, opengrep-rules, the Semgrep Registry or Brakeman.

Taint rules share one source block (Rails `params`/`cookies`/`request.*`, Rack `env["HTTP_*"]`, Roda `r.params`,
`typecast_params.str`, `r.on String` captures; a local `params = …` assigned in the method, a block's own `|params|` or a lambda's own `->(params)` is not the request's params). Pattern rules flag a risky shape with no source needed; they have a
taint twin where one exists (TP from the taint rule, wider recall from the pattern rule).

| id (`berite.ruby.…`) | mode | sev / conf | flags |
|---|---|---|---|
| sql-injection | taint | HIGH / HIGH | request data into Sequel `DB[]`/`run`/`lit`/`where`/`order`, AR `where`/`order`/`find_by_sql`/`execute` |
| sql-string-built | pattern | HIGH / MEDIUM | SQL text built by interpolation in the same sinks, any value |
| command-injection | taint | HIGH / HIGH | request data into `system`/`exec`/`spawn`/backticks/`%x`/`Open3`/`IO.popen`/`Kernel#open`, SSH `exec!`/`cmd` |
| shell-command-built | pattern | HIGH / MEDIUM | one-string shell command interpolating an unescaped value |
| ssh-command-built | pattern | HIGH / MEDIUM | SSH command string (`ssh.exec!`, `sshable.cmd`) interpolating a value without `shellescape` |
| code-injection | taint | HIGH / HIGH | request data into `eval`, string `instance_eval`/`class_eval`, `ERB.new`, `render inline:` |
| eval-dynamic | pattern | MEDIUM / LOW | `eval`/string `*_eval` on any non-literal string |
| unsafe-reflection | taint | HIGH / MEDIUM | request data into `constantize`/`const_get`/`send`/`public_send`/`try`/`method` |
| unsafe-deserialization | taint | HIGH / HIGH | request data into `Marshal.load`, `YAML.load`/`unsafe_load`, `Oj.load` (object mode), `JSON.load` |
| unsafe-deserializer | pattern | MEDIUM / MEDIUM | `Marshal.load`, `YAML.unsafe_load`, `Oj` object mode on any non-literal input |
| reflected-xss | taint | HIGH / HIGH | request data into `html_safe`, `raw`, `render html:`, a Roda/Sinatra route returning it |
| erb-unescaped-output | regex (`*.erb`) | MEDIUM / MEDIUM | `<%==`, `raw(...)`, `.html_safe` on dynamic values in templates |
| open-redirect | taint | MEDIUM / HIGH | request data into `redirect_to`, `r.redirect`, Sinatra `redirect`, `Location` header |
| ssrf | taint | HIGH / MEDIUM | request-derived URL into Net::HTTP, `URI.open`, HTTParty, Faraday, RestClient, Excon, HTTP.rb, Typhoeus |
| path-traversal | taint | HIGH / HIGH | request data into `File.read`/`open`/`write`, `send_file`, `render file:`, FileUtils |
| regex-injection | taint | MEDIUM / HIGH | request data compiled as a regex (`Regexp.new`, interpolated `/.../`) |
| mass-assignment-permit-all | pattern | HIGH / HIGH | `params.permit!` |
| mass-assignment-privileged | pattern | HIGH / MEDIUM | `permit(...)` lists admin/role/owner/account id |
| mass-assignment-raw-params | pattern | HIGH / MEDIUM | Sequel `new`/`set`/`update`/`insert`, AR `update` with raw `r.params` / `to_unsafe_h` |
| insecure-random-secret | pattern | MEDIUM / MEDIUM | `rand`/`Random`/`sample`/`shuffle` making a token, password, code or key |
| weak-hash-secret | pattern | MEDIUM / MEDIUM | MD5/SHA-1 over a password, token, salt or key |
| weak-cipher | pattern | MEDIUM / HIGH | DES/3DES/RC4/RC2/Blowfish or ECB mode |
| hardcoded-secret | pattern | MEDIUM / MEDIUM | `secret_key_base`/secret constants written in source |
| jwt-verify-disabled | pattern | HIGH / LOW | `JWT.decode` with verify `false` or `none` allowed |
| tls-verify-disabled | pattern | HIGH / LOW | `VERIFY_NONE`, `verify: false`, `verify_ssl: false` (not under `development?`) |
| cookie-insecure | pattern | MEDIUM / HIGH | session/cookie with `httponly: false` or `secure: false` |
| xml-external-entities | pattern | HIGH / HIGH | Nokogiri/LibXML `NOENT`/`DTDLOAD`, `config.noent` |
| compound-hash | pattern | LOW / MEDIUM | `def hash` mixing values with `^`, `+`, `*` or `\|` instead of `[...].hash` |

Known gaps: Ruby inside ERB `<% %>` tags is not parsed (regex only); taint stays inside one file.
