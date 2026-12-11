# Test cases for berite.elixir.sql-injection (opengrep --test). AGPL-3.0, see LICENSE.
defmodule ShopWeb.ProductController do
  use ShopWeb, :controller
  import Ecto.Query
  alias Shop.Repo

  def search(conn, %{"q" => q}) do
    # ruleid: berite.elixir.sql-injection
    Ecto.Adapters.SQL.query!(Repo, "SELECT * FROM products WHERE name LIKE '%#{q}%'", [])
    # ok: berite.elixir.sql-injection
    Ecto.Adapters.SQL.query!(Repo, "SELECT * FROM products WHERE name LIKE $1", ["%" <> q <> "%"])
    json(conn, %{})
  end

  def sort(conn, params) do
    sql = "SELECT id FROM products ORDER BY " <> params["order"]
    # ruleid: berite.elixir.sql-injection
    {:ok, res} = Repo.query(sql)
    # ruleid: berite.elixir.sql-injection
    Shop.Repo.query!("DELETE FROM carts WHERE id = #{conn.params["cart"]}")
    # ruleid: berite.elixir.sql-injection
    Postgrex.query!(:pg, "SELECT * FROM t WHERE k = '" <> params["k"] <> "'", [])
    # ruleid: berite.elixir.sql-injection
    from(p in "products", where: fragment("lower(name) = '#{params["n"]}'"))
    # ok: berite.elixir.sql-injection
    from(p in "products", where: fragment("lower(?) = ?", p.name, ^params["n"]))
    # ok: berite.elixir.sql-injection
    Repo.query("SELECT * FROM products WHERE id = #{String.to_integer(params["id"])}")
    # ok: berite.elixir.sql-injection
    Repo.query("SELECT * FROM products WHERE price < $1", [params["max"]])
    json(conn, res)
  end

  def call(conn, opts) do
    # ok: berite.elixir.sql-injection
    Repo.query("SELECT 1 FROM #{opts}")
    conn
  end
end

defmodule ShopWeb.CartLive do
  use ShopWeb, :live_view

  def handle_event("remove", %{"id" => id}, socket) do
    # ruleid: berite.elixir.sql-injection
    Repo.query!("DELETE FROM items WHERE id = " <> id)
    {:noreply, socket}
  end
end

defmodule Shop.Reports do
  def monthly(month) do
    # ok: berite.elixir.sql-injection
    Shop.Repo.query("SELECT * FROM sales WHERE month = '#{month}'")
  end
end
