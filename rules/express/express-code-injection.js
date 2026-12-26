const vm = require('vm')

app.post('/orders', (req, res) => {
  // ruleid: express-code-injection
  eval(req.body.lines)
  // ruleid: express-code-injection
  new Function('order', 'return ' + req.body.filter)
  // ruleid: express-code-injection
  vm.runInNewContext(req.body.code)
  // ruleid: express-code-injection
  setTimeout('notify(' + req.query.id + ')', 100)
  const lines = req.body.lines
  const sandbox = { safeEval, lines }
  // ruleid: express-code-injection
  vm.runInContext('safeEval(lines)', sandbox, { timeout: 2000 })
  // ok: express-code-injection
  vm.runInContext('total(lines)', sandbox)
  // ok: express-code-injection
  JSON.parse(req.body.lines)
  // ok: express-code-injection
  eval('total(' + Number(req.body.id) + ')')
  // ok: express-code-injection
  setTimeout(() => notify(req.query.id), 100)
  // ok: express-code-injection
  setTimeout(done, req.query.wait)
})
