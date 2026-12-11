# Test cases for berite.elixir.atom-exhaustion (opengrep --test). AGPL-3.0, see LICENSE.
defmodule BoardWeb.TaskController do
  use BoardWeb, :controller

  def index(conn, %{"sort" => sort} = params) do
    # ruleid: berite.elixir.atom-exhaustion
    order = String.to_atom(sort)
    # ok: berite.elixir.atom-exhaustion
    order2 = String.to_existing_atom(sort)
    # ok: berite.elixir.atom-exhaustion
    order3 = Map.fetch!(%{"asc" => :asc, "desc" => :desc}, params["dir"])
    # ruleid: berite.elixir.atom-exhaustion
    field = :erlang.binary_to_atom(params["field"], :utf8)
    # ruleid: berite.elixir.atom-exhaustion
    mod = Module.concat(Board.Filters, params["filter"])
    json(conn, %{o: order, o2: order2, o3: order3, f: field, m: mod})
  end

  def import(conn, _params) do
    {:ok, body, conn} = read_body(conn)
    # ruleid: berite.elixir.atom-exhaustion
    data = Jason.decode!(body, keys: :atoms)
    # ok: berite.elixir.atom-exhaustion
    data2 = Jason.decode!(body, keys: :atoms!)
    # ok: berite.elixir.atom-exhaustion
    data3 = Jason.decode!(body)
    json(conn, %{d: data, d2: data2, d3: data3})
  end
end

defmodule Board.Settings do
  def key(name) do
    # ok: berite.elixir.atom-exhaustion
    String.to_atom("setting_" <> name)
  end
end
