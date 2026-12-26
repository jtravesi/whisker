app.get('/orders/:id', (req, res) => {
  // ruleid: express-nosqli-where
  db.orders.find({ $where: `this.id === '${req.params.id}'` })
  const id = req.query.id
  // ruleid: express-nosqli-where
  db.orders.find({ $where: 'this.product == ' + id, open: true })
  // ok: express-nosqli-where
  db.orders.find({ $where: 'this.product == ' + Number(req.query.id) })
  // ok: express-nosqli-where
  db.orders.find({ $where: 'this.total > 10' })
  // ok: express-nosqli-where
  db.orders.find({ id: req.params.id })
})

app.get('/totals', (req, res) => {
  // ok: express-nosqli-where
  db.orders.find({ $where: 'this.total > 10', product: String(req.query.product) })
})
