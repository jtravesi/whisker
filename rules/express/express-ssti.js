app.get('/card', (req, res) => {
  // ruleid: express-ssti
  pug.compile('p Hello ' + req.query.name)
  const template = `<p>Hello ${req.body.name}</p>`
  // ruleid: express-ssti
  ejs.render(template, { user })
  // ruleid: express-ssti
  Handlebars.compile(req.body.template)
  // ok: express-ssti
  ejs.render('<p>Hello <%= name %></p>', { name: req.query.name })
  // ok: express-ssti
  res.render('card', { name: req.query.name })
  // ok: express-ssti
  pug.compile(fs.readFileSync('card.pug', 'utf8'))
})

app.get('/by-name', (req, res) => {
  // ruleid: express-ssti
  nunjucks.renderString('Hello ' + req.query.name)
  // ok: express-ssti
  nunjucks.render('cards/' + req.params.kind + '.html')
  // ok: express-ssti
  env.render(req.query.page)
})
