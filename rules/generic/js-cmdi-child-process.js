const cp = require('child_process');
const { exec } = require('child_process');

function run(req) {
  // ruleid: js-cmdi-child-process
  cp.exec("ls " + req.query.dir);
  // ruleid: js-cmdi-child-process
  exec(`ping -c 1 ${req.body.host}`, () => {});
  // ruleid: js-cmdi-child-process
  require('child_process').execSync(userCommand);
  // ok: js-cmdi-child-process
  cp.exec("ls -la");
  // ok: js-cmdi-child-process
  cp.execFile("ping", ["-c", "1", req.body.host]);
  // ok: js-cmdi-child-process
  db.exec(sql);
}
