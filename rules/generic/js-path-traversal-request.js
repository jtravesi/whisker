const fs = require('fs');
const path = require('path');

app.get('/file', (req, res) => {
  // ruleid: js-path-traversal-request
  fs.readFile('/srv/files/' + req.query.name, (err, data) => res.send(data));
  // ruleid: js-path-traversal-request
  res.sendFile(path.join(__dirname, req.params.file));
  // ruleid: js-path-traversal-request
  fs.createReadStream(req.body.path).pipe(res);
  // ok: js-path-traversal-request
  fs.readFile('/srv/files/index.html', (err, data) => res.send(data));
  // ok: js-path-traversal-request
  res.sendFile(path.join(__dirname, 'public', 'index.html'));
});
