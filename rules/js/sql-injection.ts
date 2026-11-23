// Test cases for berite.js.sql-injection (opengrep --test). AGPL-3.0, see LICENSE.
const express = require('express')
const app = express()

app.get('/users', async (req, res) => {
  // ruleid: berite.js.sql-injection
  const rows = await pool.query("SELECT * FROM users WHERE name = '" + req.query.name + "'")
  // ruleid: berite.js.sql-injection
  await models.sequelize.query(`SELECT * FROM Users WHERE email = '${req.body.email || ''}'`)
  const id = req.params.id
  const sql = 'DELETE FROM users WHERE id = ' + id
  // ruleid: berite.js.sql-injection
  db.run(sql)
  // ruleid: berite.js.sql-injection
  await prisma.$queryRawUnsafe(`SELECT * FROM t WHERE x = ${req.query.x}`)
  // ruleid: berite.js.sql-injection
  knex('users').whereRaw('name = ' + req.body.name)
  // ruleid: berite.js.sql-injection
  repo.createQueryBuilder('u').where(`u.name = '${req.query.name}'`)
  // ok: berite.js.sql-injection
  await pool.query('SELECT * FROM users WHERE name = $1', [req.query.name])
  // ok: berite.js.sql-injection
  await db.query('SELECT * FROM users WHERE id = ' + parseInt(req.params.id, 10))
  // ok: berite.js.sql-injection
  repo.createQueryBuilder('u').where('u.name = :name', { name: req.query.name })
  // ok: berite.js.sql-injection
  cache.get(req.query.key)
  res.json(rows)
})

// Koa
router.get('/k', async (ctx) => {
  // ruleid: berite.js.sql-injection
  await conn.execute(`SELECT * FROM t WHERE a = '${ctx.request.body.a}'`)
  // ruleid: berite.js.sql-injection
  await conn.execute('SELECT * FROM t WHERE b = ' + ctx.query.b)
})

// Next.js route handler
export async function GET(request) {
  const q = request.nextUrl.searchParams.get('q')
  // ruleid: berite.js.sql-injection
  return client.query(`SELECT * FROM items WHERE title LIKE '%${q}%'`)
}

// --- framework shapes (Nest decorators, Next params/searchParams/formData, plain http req.url) ---
@Controller('users')
export class UsersController {
  constructor(private readonly dataSource: DataSource) {}
  @Get(':id')
  one(@Param('id') id: string) {
    // ruleid: berite.js.sql-injection
    return this.dataSource.query(`SELECT * FROM users WHERE id = ${id}`)
  }
  @Get()
  find(@Query('name') name: string) {
    // ok: berite.js.sql-injection
    return this.dataSource.query('SELECT * FROM users WHERE name = $1', [name])
  }
}

export async function DELETE(request: Request, { params }: { params: { id: string } }) {
  // ruleid: berite.js.sql-injection
  await db.query('DELETE FROM items WHERE id = ' + params.id)
}

http.createServer(async (req, res) => {
  const q = url.parse(req.url, true).query
  // ruleid: berite.js.sql-injection
  const rows = await pool.query('SELECT * FROM orders WHERE customer = ' + q.customer)
  const u = new URL(req.url, 'http://localhost')
  // ruleid: berite.js.sql-injection
  await pool.query(`SELECT * FROM t WHERE a = '${u.searchParams.get('a')}'`)
  res.end(JSON.stringify(rows))
})

// a TypeORM QueryRunner
app.get('/runner', async (req, res) => {
  const queryRunner = dataSource.createQueryRunner()
  // ruleid: berite.js.sql-injection
  await queryRunner.query('SELECT * FROM t WHERE a = ' + req.query.a)
})
