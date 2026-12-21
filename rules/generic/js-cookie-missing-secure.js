app.post('/login', (req, res) => {
  // ruleid: js-cookie-missing-secure
  res.cookie('session', token);
  // ruleid: js-cookie-missing-secure
  res.cookie('session', token, { httpOnly: true });
  // ok: js-cookie-missing-secure
  res.cookie('session', token, { httpOnly: true, secure: true, sameSite: 'lax' });
});
