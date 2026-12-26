const { exec, execFile } = require('child_process')
const cp = require('node:child_process')

app.get('/ping', (req, res) => {
  // ruleid: express-cmdi
  exec('ping -c 1 ' + req.query.host, done)
  const command = `convert ${req.body.name} out.png`
  // ruleid: express-cmdi
  cp.execSync(command)
  // ruleid: express-cmdi
  cp.spawn(req.query.program, ['--help'])
  // ok: express-cmdi
  execFile('ping', ['-c', '1', req.query.host], done)
  // ok: express-cmdi
  exec('ping -c ' + Number(req.query.times) + ' localhost', done)
  // ok: express-cmdi
  exec('uptime', done)
  // ok: express-cmdi
  pattern.exec(req.query.host)
})

const util = require('util')
const run = util.promisify(exec)
const find = util.promisify(db.exec)

app.get('/shells', (req, res) => {
  // ruleid: express-cmdi
  cp.spawn('sh', ['-c', 'ping -c 1 ' + req.query.host])
  // ruleid: express-cmdi
  execFile('/bin/bash', ['-lc', `ping ${req.query.host}`], done)
  // ruleid: express-cmdi
  cp.spawn('ping', ['-c', '1', req.query.host], { shell: true })
  // ruleid: express-cmdi
  run('ping -c 1 ' + req.query.host)
  // ok: express-cmdi
  cp.spawn('sh', ['-c', 'ping -c 1 "$1"', 'ping', req.query.host])
  // ok: express-cmdi
  cp.spawn('ping', ['-c', '1', req.query.host], { shell: false })
  // ok: express-cmdi
  find('SELECT 1 ' + req.query.host)
})
