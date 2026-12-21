app.get('/login', (req, res) => {
  // ruleid: js-open-redirect-request
  res.redirect(req.query.next);
  // ruleid: js-open-redirect-request
  res.redirect(302, req.query.returnTo);
  // ok: js-open-redirect-request
  res.redirect('/dashboard');
  // ok: js-open-redirect-request
  res.redirect(301, '/home');
});
