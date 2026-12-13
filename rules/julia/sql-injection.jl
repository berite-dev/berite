using HTTP, SQLite, LibPQ, DBInterface

function users(req::HTTP.Request)
    q = HTTP.queryparams(HTTP.URI(req.target))
    name = q["name"]
    # ruleid: berite.julia.sql-injection
    DBInterface.execute(db, "SELECT * FROM users WHERE name = '$name'")
    sql = "DELETE FROM users WHERE name = '" * name * "'"
    # ruleid: berite.julia.sql-injection
    LibPQ.execute(conn, sql)
    # ruleid: berite.julia.sql-injection
    execute(conn, string("SELECT * FROM users ORDER BY ", q["order"]))
    # ok: berite.julia.sql-injection
    DBInterface.execute(db, "SELECT * FROM users WHERE name = ?", [name])
    # ok: berite.julia.sql-injection
    LibPQ.execute(conn, "SELECT * FROM users WHERE name = \$1", [name])
    id = parse(Int, q["id"])
    # ok: berite.julia.sql-injection
    DBInterface.execute(db, "DELETE FROM users WHERE id = $id")
    return HTTP.Response(200)
end

function count_rows(db, table)
    # ok: berite.julia.sql-injection
    DBInterface.execute(db, "SELECT count(*) FROM $table")
end

# Genie's query(:id, default) reads the query string; it doesn't run SQL
function item()
    # ok: berite.julia.sql-injection
    id = query(:id, "")
    # ok: berite.julia.sql-injection
    LibPQ.execute(conn, "SELECT * FROM items WHERE id = \$1", [id])
    # ruleid: berite.julia.sql-injection
    LibPQ.execute(conn, "SELECT * FROM items WHERE id = '$id'")
end
