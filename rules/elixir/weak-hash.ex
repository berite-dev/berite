# Test cases for berite.elixir.weak-hash (opengrep --test). AGPL-3.0, see LICENSE.
defmodule Accounts.Tokens do
  def hash_password(password) do
    # ruleid: berite.elixir.weak-hash
    :crypto.hash(:md5, password) |> Base.encode16()
  end

  def store(token) do
    # ruleid: berite.elixir.weak-hash
    :crypto.hash(:sha, token)
  end

  def sign(key, api_key) do
    # ruleid: berite.elixir.weak-hash
    :crypto.mac(:hmac, :md5, key, api_key)
  end

  def salted(user) do
    # ruleid: berite.elixir.weak-hash
    :crypto.hash(:sha, user.salt <> user.password)
  end

  def store_safe(token) do
    # ok: berite.elixir.weak-hash
    :crypto.hash(:sha256, token)
  end

  def etag(body) do
    # ok: berite.elixir.weak-hash
    :crypto.hash(:md5, body) |> Base.encode16(case: :lower)
  end
end
