app.get('/users', (req, res) => {
  // ruleid: express-sqli
  db.query('SELECT * FROM users WHERE name = ' + req.query.name)
  const { id } = req.params
  const sql = `SELECT * FROM users WHERE id = ${id}`
  // ruleid: express-sqli
  pool.query(sql, (err, rows) => res.json(rows))
  // ruleid: express-sqli
  sequelize.query(buildQuery(req.body.name))
  // ruleid: express-sqli
  db.all("SELECT * FROM users WHERE name = '" + req.get('X-Name') + "'")
  // ruleid: express-sqli
  knex('users').whereRaw('name = ' + req.cookies.name)
})

app.get('/taken-apart', ({ query }, res) => {
  // ruleid: express-sqli
  db.query('SELECT * FROM users WHERE name = ' + query.name)
})

function buildQuery (name) {
  return "SELECT * FROM users WHERE name = '" + name + "'"
}

app.get('/safe', (req, res) => {
  // ok: express-sqli
  db.query('SELECT * FROM users WHERE name = ?', [req.query.name])
  // ok: express-sqli
  db.query({ text: 'SELECT * FROM users WHERE name = $1', values: [req.query.name] })
  // ok: express-sqli
  db.query('SELECT * FROM users WHERE id = ' + Number(req.params.id))
  const page = parseInt(req.query.page, 10)
  // ok: express-sqli
  db.query(`SELECT * FROM users LIMIT ${page * 10}`)
  // ok: express-sqli
  db.query('SELECT * FROM users WHERE name = ' + db.escape(req.query.name))
  // ok: express-sqli
  db.query('SELECT * FROM users ORDER BY ' + COLUMNS[req.query.sort])
  const sort = req.query.sort
  if (!['name', 'age'].includes(sort)) return res.sendStatus(400)
  // ok: express-sqli
  db.query('SELECT * FROM users ORDER BY ' + sort)
  // ok: express-sqli
  db.query('SELECT * FROM users WHERE name = ' + config.name)
  // ok: express-sqli
  app.get(req.query.name, handler)
})

app.get('/renamed', (request, response) => {
  const { query: filters } = request
  // ruleid: express-sqli
  db.query('SELECT * FROM users WHERE name = ' + filters.name)
  var { body } = request
  // ruleid: express-sqli
  db.query('SELECT * FROM users WHERE name = ' + body.name)
})

app.get('/renamed-in-place', ({ query: filters }, res) => {
  // ruleid: express-sqli
  db.query('SELECT * FROM users WHERE name = ' + filters.name)
})

app.get('/changed', (req, res) => {
  // ruleid: express-sqli
  db.query('SELECT * FROM users WHERE name = ' + String(req.query.name).trim().toLowerCase())
  // ruleid: express-sqli
  db.query(`SELECT * FROM users WHERE name = '${req.query.name.trim()}'`)
  // ruleid: express-sqli
  db.query('SELECT * FROM users WHERE id IN (' + req.body.ids.map((id) => id).join(',') + ')')
  // ruleid: express-sqli
  db.query(['SELECT * FROM users WHERE name = ', req.query.name].join(''))
})

app.get('/objects', (req, res) => {
  // ruleid: express-sqli
  pool.query({ text: `SELECT * FROM users WHERE name = '${req.query.name}'` })
  // ruleid: express-sqli
  connection.query({ sql: 'SELECT * FROM users WHERE name = ' + req.query.name, timeout: 1000 })
  const query = { text: 'SELECT * FROM users WHERE name = $1', values: [req.query.name] }
  // ok: express-sqli
  pool.query(query)
})

app.get('/lists', (req, res) => {
  const name = req.query.name
  const isAdmin = admins.includes(name)
  // ruleid: express-sqli
  db.query('SELECT * FROM users WHERE name = ' + name)
  if (blocked.includes(name)) return res.sendStatus(403)
  // ruleid: express-sqli
  db.query('SELECT * FROM users WHERE name = ' + name)
  const sort = req.query.sort
  if (COLUMNS.has(sort)) {
    // ok: express-sqli
    db.query('SELECT * FROM users ORDER BY ' + sort)
  }
  const order = req.query.order
  if (!order || !ORDERS.includes(order)) {
    throw new Error('Unknown order')
  }
  // ok: express-sqli
  db.query('SELECT * FROM users ORDER BY name ' + order)
})

app.get('/other-libraries', async (req, res) => {
  const user = await User.findByPk(req.params.id)
  // ok: express-sqli
  db.query('SELECT * FROM orders WHERE owner = ' + user.id)
  // ok: express-sqli
  client.get('user:' + req.params.id)
  // ok: express-sqli
  db.get('user:' + req.params.id)
  // ok: express-sqli
  db.get(req.params.id)
  // ok: express-sqli
  job.execute(req.body)
  // ok: express-sqli
  graphql.execute(req.body)
  // ruleid: express-sqli
  store.query('SELECT * FROM users WHERE name = ' + req.query.name)
  const sql = 'DELETE FROM users WHERE id = ' + req.params.id
  // ruleid: express-sqli
  db.run(sql)
})
