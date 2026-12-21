app.post('/login', (req, res) => {
  // ruleid: js-cookie-missing-httponly
  res.cookie('session', token);
  // ruleid: js-cookie-missing-httponly
  res.cookie('session', token, { secure: true });
  // ok: js-cookie-missing-httponly
  res.cookie('session', token, { httpOnly: true, secure: true });
});
