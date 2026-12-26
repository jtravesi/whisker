const fs = require('fs')
const path = require('path')
const { readFile } = require('fs/promises')

app.get('/files/:name', (req, res) => {
  // ruleid: express-path-traversal
  fs.readFileSync('files/' + req.params.name)
  const file = path.join(__dirname, 'files', req.query.name)
  // ruleid: express-path-traversal
  res.sendFile(file)
  // ruleid: express-path-traversal
  readFile(`files/${req.body.name}`)
  // ruleid: express-path-traversal
  fs.promises.writeFile('uploads/' + req.file.originalname, data)
  // ok: express-path-traversal
  fs.readFileSync('files/' + path.basename(req.params.name))
  // ok: express-path-traversal
  res.sendFile(req.params.name, { root: 'files' })
  // ok: express-path-traversal
  fs.writeFileSync('last.txt', req.body.text)
  // ok: express-path-traversal
  fs.writeFileSync(req.file.path, req.file.buffer)
  const kind = ['png', 'jpg'].includes(req.body.kind) ? req.body.kind : 'png'
  // ok: express-path-traversal
  fs.readFileSync(`files/image.${kind}`)
})

app.get('/keys/:file', ({ params }, res) => {
  const file = params.file
  if (!file.includes('/')) {
    // ok: express-path-traversal
    res.sendFile(path.resolve('keys/', file))
  }
})

app.post('/uploads', (req, res) => {
  // ruleid: express-path-traversal
  fs.renameSync(req.file.path, 'uploads/' + req.file.originalname)
  // ruleid: express-path-traversal
  fs.promises.copyFile(req.file.path, path.join('uploads', req.body.name))
  // ok: express-path-traversal
  fs.renameSync(req.file.path, 'uploads/' + path.basename(req.file.originalname))
})

app.get('/inside', (req, res) => {
  const file = path.normalize(path.join(base, req.query.file))
  if (!file.startsWith(base)) return res.sendStatus(403)
  // ok: express-path-traversal
  res.sendFile(file)
})

app.get('/not-resolved', (req, res) => {
  const file = base + '/' + req.query.file
  if (!file.startsWith(base)) return res.sendStatus(403)
  // ruleid: express-path-traversal
  res.sendFile(file)
})

app.get('/slashes', (req, res) => {
  const file = req.query.file
  const inFolder = file.includes('/')
  // ruleid: express-path-traversal
  res.sendFile(path.join(base, file))
  if (file.includes('/')) return res.sendStatus(403)
  // ok: express-path-traversal
  res.sendFile(path.join(base, file))
})
