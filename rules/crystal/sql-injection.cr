require "kemal"
require "db"
require "pg"

get "/users" do |env|
  name = env.params.query["name"]
  order = env.params.query["order"]?
  # ruleid: berite.crystal.sql-injection
  DB_CONN.query_one("SELECT name FROM users WHERE name = '#{name}'") do |rs|
  end
  # ruleid: berite.crystal.sql-injection
  DB_CONN.exec("DELETE FROM users WHERE name = '" + name + "'")
  sql = "SELECT name FROM users ORDER BY #{order}"
  # ruleid: berite.crystal.sql-injection
  DB_CONN.query(sql) do |rs|
  end
  # ok: berite.crystal.sql-injection
  DB_CONN.query_all("SELECT name FROM users WHERE name = $1", name) do |rs|
  end
  # ok: berite.crystal.sql-injection
  DB_CONN.query_one?("SELECT id FROM users WHERE name = $1", args: [name]) do |rs|
  end
  id = env.params.url["id"].to_i64
  # ok: berite.crystal.sql-injection
  DB_CONN.exec("DELETE FROM users WHERE id = #{id}")
end

def count(table)
  # ok: berite.crystal.sql-injection
  DB_CONN.scalar("SELECT count(*) FROM #{table}")
end
