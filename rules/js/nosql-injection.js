// Test cases for berite.js.nosql-injection (opengrep --test). AGPL-3.0, see LICENSE.
app.post('/login', async (req, res) => {
  // ruleid: berite.js.nosql-injection
  const user = await User.findOne({ email: req.body.email, password: req.body.password })
  const filter = { owner: req.query.owner }
  // ruleid: berite.js.nosql-injection
  await db.collection('orders').find(filter).toArray()
  // ruleid: berite.js.nosql-injection
  await Orders.updateOne({ _id: req.body.id }, { $set: { done: true } })
  // ok: berite.js.nosql-injection
  await Orders.updateOne({ _id: req.params.id }, { $set: { done: true } })
  // ok: berite.js.nosql-injection
  await user.update({ username: req.body.username })
  // ok: berite.js.nosql-injection
  await Answer.findOne({ include: [{ model: User, where: { email: req.body.email } }] })
  // ok: berite.js.nosql-injection
  await User.findOne({ email: String(req.body.email) })
  // ok: berite.js.nosql-injection
  await Product.findOne({ where: { id: req.params.id } })
  // ok: berite.js.nosql-injection
  await Orders.findOne({ _id: new ObjectId(req.params.id) })
  // ok: berite.js.nosql-injection
  const item = cart.items.find((i) => i.id === req.params.id)
  res.json(user)
})

// --- D46-04 / BUG-50 shapes (Nest decorators, Next params/searchParams/formData, plain http req.url) ---
http.createServer(async (req, res) => {
  const q = url.parse(req.url, true).query
  // ruleid: berite.js.nosql-injection
  const u = await users.findOne({ $where: 'this.name == "' + q.name + '"' })
  res.end(JSON.stringify(u))
})
