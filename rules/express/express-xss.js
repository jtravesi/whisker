app.get('/search', (req, res) => {
  // ruleid: express-xss
  res.send('<h1>Results of ' + req.query.q + '</h1>')
  const page = `<p>${req.params.name}</p>`
  // ruleid: express-xss
  res.status(404).send(page)
  // ruleid: express-xss
  res.write(req.body.text)
  // ok: express-xss
  res.send({ q: req.query.q })
  // ok: express-xss
  res.json(req.query.q)
  // ok: express-xss
  res.send('<h1>' + escapeHtml(req.query.q) + '</h1>')
  // ok: express-xss
  res.send(JSON.stringify(req.body))
  // ok: express-xss
  res.render('search', { q: req.query.q })
  // ok: express-xss
  socket.send(req.body.text)
})

app.get('/chains', async (req, res) => {
  res
    .status(404)
    .set('X-Reason', 'none')
    // ruleid: express-xss
    .send('<p>' + req.query.q)
  // ok: express-xss
  res.type('text/plain').send(req.query.q)
  // ok: express-xss
  res.send(req.query)
  // ok: express-xss
  res.status(201).send(req.body)
  const user = await User.findByPk(req.params.id)
  // ok: express-xss
  res.send(user)
  // ok: express-xss
  res.send(user.name)
})
