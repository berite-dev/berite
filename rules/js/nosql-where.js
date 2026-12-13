// Test cases for berite.js.nosql-where (opengrep --test). AGPL-3.0, see LICENSE.
function reviews(db, id) {
  // ruleid: berite.js.nosql-where
  return db.reviews.find({ $where: 'this.product == ' + id })
}

function byAge(coll, age) {
  // ruleid: berite.js.nosql-where
  return coll.find({ active: true, $where: `this.age > ${age}` })
}

function q(Model, expr) {
  // ruleid: berite.js.nosql-where
  return Model.find().$where(expr)
}

function fine(coll) {
  // ok: berite.js.nosql-where
  coll.find({ $where: 'this.a > this.b' })
  // ok: berite.js.nosql-where
  coll.find({ $where: function () { return this.a > this.b } })
}

function numeric(coll, id) {
  // ok: berite.js.nosql-where
  coll.find({ $where: 'this.product == ' + Number(id) })
  const productId = Number(id)
  // ok: berite.js.nosql-where
  return coll.find({ $where: 'this.product == ' + productId })
}

function mixed(coll, req, on) {
  const id = on ? Number(req.params.id) : req.params.id
  // ruleid: berite.js.nosql-where
  return coll.find({ $where: 'this.product == ' + id })
}

// request data is nosql-injection's finding; a value from elsewhere in the same handler is still this rule's
app.get('/reviews', (req, res) => {
  const productId = store.current
  // ok: berite.js.nosql-where
  db.reviews.find({ $where: 'this.product == ' + req.query.id })
  // ruleid: berite.js.nosql-where
  db.reviews.find({ $where: 'this.product == ' + productId })
})
