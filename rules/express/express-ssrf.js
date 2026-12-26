app.post('/preview', async (req, res) => {
  // ruleid: express-ssrf
  await fetch(req.body.url)
  const url = `https://${req.query.host}/status`
  // ruleid: express-ssrf
  await axios.get(url)
  // ruleid: express-ssrf
  await axios({ method: 'get', url: req.body.url })
  // ruleid: express-ssrf
  http.request(req.query.url, done)
  // ok: express-ssrf
  await fetch('https://api.example.com/items/' + req.params.id)
  // ok: express-ssrf
  await fetch(`https://api.example.com/items/${req.params.id}`)
  // ok: express-ssrf
  await axios.post('https://api.example.com/items', { name: req.body.name })
  // ok: express-ssrf
  await fetch(SERVICES[req.query.service])
  // ok: express-ssrf
  request.get('X-Forwarded-For')
})

app.post('/options', async (req, res) => {
  // ok: express-ssrf
  await axios({ method: 'post', url: 'https://api.example.com/items', data: req.body })
  const options = { url: 'https://api.example.com/items', json: req.body }
  // ok: express-ssrf
  await request(options)
  // ruleid: express-ssrf
  await axios.request({ baseURL: req.body.site, url: '/items' })
  // ruleid: express-ssrf
  http.get({ hostname: req.query.host, path: '/' }, done)
  // ruleid: express-ssrf
  await fetch('http://' + encodeURIComponent(req.query.host) + '/status')
  // ruleid: express-ssrf
  await fetch(`https://${encodeURIComponent(req.query.host)}/status`)
  // ok: express-ssrf
  await fetch(`${config.api}/items/${encodeURIComponent(req.query.id)}`)
  // ok: express-ssrf
  await fetch(config.api + '/items/' + encodeURIComponent(req.query.id))
  if (blockedHosts.includes(req.query.host)) return res.sendStatus(403)
  // ruleid: express-ssrf
  await fetch('http://' + req.query.host)
  const site = await Site.findByPk(req.params.id)
  // ok: express-ssrf
  await fetch(site.url)
})
