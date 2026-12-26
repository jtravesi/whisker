app.post('/sign-in', (req, res) => {
  // ruleid: express-nosqli-operator
  users.findOne({ name: req.body.name, password: hash })
  const id = req.body.id
  // ruleid: express-nosqli-operator
  reviews.updateMany({ _id: id }, { $set: { message: req.body.message } })
  // ruleid: express-nosqli-operator
  reviews.deleteOne({ _id: req.query.id })
  // ok: express-nosqli-operator
  users.findOne({ name: String(req.body.name) })
  // ok: express-nosqli-operator
  users.findOne({ name: `${req.body.name}` })
  // ok: express-nosqli-operator
  users.findOne({ _id: new ObjectId(req.body.id) })
  // ok: express-nosqli-operator
  users.findOne({ _id: req.params.id })
  // ok: express-nosqli-operator
  UserModel.findOne({ where: { id: req.body.id } })
  // ok: express-nosqli-operator
  user.update({ username: req.body.username })
  // ok: express-nosqli-operator
  reviews.updateOne({ _id: review.id }, { $set: { message: req.body.message } })
})

app.post('/whole', async (req, res) => {
  // ruleid: express-nosqli-operator
  users.findOne(req.body)
  const filter = { name: req.body.name, password: req.body.password }
  // ruleid: express-nosqli-operator
  users.findOne(filter)
  const safe = { name: String(req.body.name) }
  // ok: express-nosqli-operator
  users.findOne(safe)
  const options = { where: { id: req.body.id } }
  // ok: express-nosqli-operator
  UserModel.findOne(options)
  // ok: express-nosqli-operator
  items.find((item) => item.id === req.body.id)
  const user = await UserModel.findOne({ where: { id: req.body.id } })
  // ok: express-nosqli-operator
  reviews.find({ author: user.email })
})
