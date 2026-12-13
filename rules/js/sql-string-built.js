// Test cases for berite.js.sql-string-built (opengrep --test). AGPL-3.0, see LICENSE.
async function byName(db, name) {
  // ruleid: berite.js.sql-string-built
  return db.query("SELECT * FROM users WHERE name = '" + name + "'")
}

async function remove(conn, id) {
  const q = `DELETE FROM orders WHERE id = ${id}`
  // ruleid: berite.js.sql-string-built
  await conn.execute(q)
}

function update(sqlite, col, v) {
  // ruleid: berite.js.sql-string-built
  sqlite.run('UPDATE items SET ' + col + ' = 1')
}

async function safe(db, name) {
  // ok: berite.js.sql-string-built
  await db.query('SELECT * FROM users WHERE name = $1', [name])
  // ok: berite.js.sql-string-built
  await db.query('SELECT * FROM users ' + 'WHERE active')
  // ok: berite.js.sql-string-built
  await http.get('/api/select/' + name + '/from')
  // ok: berite.js.sql-string-built
  await cache.get('user:' + name)
}

app.get('/search', (req, res) => {
  const criteria = req.query.q
  // ok: berite.js.sql-string-built
  db.query(`SELECT * FROM products WHERE name LIKE '%${criteria}%'`)
})

// request data is sql-injection's finding; a value from elsewhere in the same handler is still this rule's
export async function GET(request) {
  const q = request.nextUrl.searchParams.get('q')
  const owner = settings.defaultOwner
  // ok: berite.js.sql-string-built
  await client.query(`SELECT * FROM items WHERE title LIKE '%${q}%'`)
  // ruleid: berite.js.sql-string-built
  return client.query(`SELECT * FROM items WHERE owner = '${owner}'`)
}
