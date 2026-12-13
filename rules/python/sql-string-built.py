import sqlite3

from sqlalchemy import text

db = sqlite3.connect("app.db")


def find(cur, name, table):
    # ruleid: berite.python.sql-string-built
    cur.execute("SELECT * FROM users WHERE name = '" + name + "'")
    # ruleid: berite.python.sql-string-built
    cur.execute(f"DELETE FROM users WHERE name = '{name}'")
    # ok: berite.python.sql-string-built
    cur.execute(f"DELETE FROM {table} WHERE id = 1")
    # ruleid: berite.python.sql-string-built
    query = "UPDATE users SET name = '%s'" % name
    cur.execute(query)
    # ok: berite.python.sql-string-built
    cur.execute("SELECT * FROM users WHERE name = ?", (name,))
    # ok: berite.python.sql-string-built
    cur.execute("SELECT * FROM users WHERE id IN (%s)" % ", ".join(["?"] * 3), [1, 2, 3])
    # ok: berite.python.sql-string-built
    cur.execute("SELECT count(*) FROM users")
    # ok: berite.python.sql-string-built
    print("select " + name)


def find2(session, order, term):
    # ruleid: berite.python.sql-string-built
    session.execute(text("SELECT * FROM item WHERE name LIKE '{}'".format(term)))
    # ok: berite.python.sql-string-built
    session.execute(text("SELECT * FROM item ORDER BY {}".format(order)))
    # ok: berite.python.sql-string-built
    session.execute(text("SELECT * FROM item WHERE id = :id"), {"id": order})


# request data is sql-injection's finding; a value from elsewhere in the same view is still this rule's
@app.route("/orders")
def orders():
    cur = db.cursor()
    owner = load_default_owner()
    # ok: berite.python.sql-string-built
    cur.execute("SELECT * FROM orders WHERE name = '" + request.args["name"] + "'")
    # ruleid: berite.python.sql-string-built
    cur.execute("SELECT * FROM orders WHERE owner = '" + owner + "'")
