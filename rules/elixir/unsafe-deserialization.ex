# Test cases for berite.elixir.unsafe-deserialization (opengrep --test). AGPL-3.0, see LICENSE.
defmodule SyncWeb.StateController do
  use SyncWeb, :controller

  def restore(conn, %{"state" => state}) do
    bin = Base.url_decode64!(state)
    # ruleid: berite.elixir.unsafe-deserialization
    term = :erlang.binary_to_term(bin)
    # ruleid: berite.elixir.unsafe-deserialization
    term2 = :erlang.binary_to_term(bin, [:safe])
    # ok: berite.elixir.unsafe-deserialization
    term3 = Plug.Crypto.non_executable_binary_to_term(bin, [:safe])
    json(conn, %{a: inspect(term), b: inspect(term2), c: inspect(term3)})
  end

  def upload(conn, _params) do
    {:ok, body, conn} = read_body(conn)
    # ruleid: berite.elixir.unsafe-deserialization
    data = :erlang.binary_to_term(body)
    # ok: berite.elixir.unsafe-deserialization
    {:ok, json} = Jason.decode(body)
    json(conn, %{data: inspect(data), json: json})
  end
end

defmodule Sync.Cache do
  def load(blob) do
    # ok: berite.elixir.unsafe-deserialization
    :erlang.binary_to_term(blob)
  end
end
