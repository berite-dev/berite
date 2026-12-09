# Test cases for berite.elixir.hardcoded-secret (opengrep --test). AGPL-3.0, see LICENSE.
import Config

config :store, StoreWeb.Endpoint,
  url: [host: "store.example.org", port: 443],
  # ruleid: berite.elixir.hardcoded-secret
  secret_key_base: "Qm9vdHN0cmFwU2VjcmV0S2V5QmFzZUZvclRlc3RzT25seQ1234",
  render_errors: [formats: [html: StoreWeb.ErrorHTML]]

config :store, Store.Repo,
  username: "store",
  # ruleid: berite.elixir.hardcoded-secret
  password: "s3cr3t-Pr0d-pw",
  hostname: "db.internal"

config :store, Store.Mailer,
  # ruleid: berite.elixir.hardcoded-secret
  api_key: "mk_live_51HxQ2bLs9TqWbZ"

config :store, StoreWeb.Endpoint,
  # ok: berite.elixir.hardcoded-secret
  secret_key_base: System.fetch_env!("SECRET_KEY_BASE")

config :store, Store.Payments,
  # ok: berite.elixir.hardcoded-secret
  api_key: "changeme-in-production",
  # ok: berite.elixir.hardcoded-secret
  password: "",
  # ok: berite.elixir.hardcoded-secret
  secret: "#{System.get_env("A")}xyzxyzxyz"

defmodule Store.Client do
  def opts do
    # ruleid: berite.elixir.hardcoded-secret
    [client_secret: "9f8e7d6c5b4a39281706", timeout: 5000]
  end
end
