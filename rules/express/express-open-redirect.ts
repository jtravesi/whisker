app.get('/redirect', (req: Request, res: Response) => {
  // ruleid: express-open-redirect
  res.redirect(req.query.to as string)
  // ruleid: express-open-redirect
  res.redirect(302, 'https://' + req.query.host)
  const back = req.get('Referer')
  // ruleid: express-open-redirect
  res.location(back)
  // ok: express-open-redirect
  res.redirect('/orders/' + req.params.id)
  // ok: express-open-redirect
  res.redirect(`/orders/${req.params.id}`)
  // ok: express-open-redirect
  res.redirect('https://example.com/search?q=' + req.query.q)
  // ok: express-open-redirect
  res.redirect(PAGES[req.query.page as string])
  // ok: express-open-redirect
  res.redirect('/home')
})

export function performRedirect () {
  return ({ query }: Request, res: Response, next: NextFunction) => {
    const to: string = query.to as string
    // ruleid: express-open-redirect
    res.redirect(to)
  }
}

app.get('/encoded', async (req: Request, res: Response) => {
  // ruleid: express-open-redirect
  res.redirect('https://' + encodeURIComponent(req.query.host as string))
  // ok: express-open-redirect
  res.redirect(`${config.site}/search?q=${encodeURIComponent(req.query.q as string)}`)
  const user = await User.findByPk(req.params.id)
  // ok: express-open-redirect
  res.redirect(user.homepage)
})
