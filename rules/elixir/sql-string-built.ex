# Test cases for berite.elixir.sql-string-built (opengrep --test). AGPL-3.0, see LICENSE.
defmodule Shop.Catalog do
  alias Shop.Repo

  @table "products"

  def search(name) do
    q = """
    SELECT id, name FROM products
    WHERE name LIKE '%#{name}%'
    """
    # ruleid: berite.elixir.sql-string-built
    {:ok, res} = Ecto.Adapters.SQL.query(Repo, q)
    res
  end

  def by_owner(owner) do
    # ruleid: berite.elixir.sql-string-built
    Repo.query!("SELECT * FROM products WHERE owner = '" <> owner <> "'")
  end

  def safe(name) do
    # ok: berite.elixir.sql-string-built
    Repo.query!("SELECT * FROM products WHERE name LIKE $1", ["%" <> name <> "%"])
  end

  def count do
    # ok: berite.elixir.sql-string-built
    Repo.query!("SELECT count(*) FROM #{@table}")
  end

  def lock(wait) do
    # ok: berite.elixir.sql-string-built
    Repo.query!("SET LOCAL lock_timeout = #{wait}")
  end

  def fixed do
    q = "SELECT 1"
    # ok: berite.elixir.sql-string-built
    Ecto.Adapters.SQL.query!(Repo, q, [])
  end
end

# request data is sql-injection's finding; a value from elsewhere in the same action is still this rule's
defmodule ShopWeb.OwnerController do
  use ShopWeb, :controller
  alias Shop.Repo

  def show(conn, params) do
    owner = Shop.Settings.default_owner()
    # ok: berite.elixir.sql-string-built
    Repo.query!("SELECT * FROM products WHERE owner = '" <> params["owner"] <> "'")
    # ruleid: berite.elixir.sql-string-built
    Repo.query!("SELECT * FROM products WHERE owner = '" <> owner <> "'")
    json(conn, %{})
  end
end
