// No other file uses this one, so Opengrep leaves it out when it goes from
// file to file. The run within each file has to find it.
module.exports = (req, res) => {
  res.redirect(req.query.to)
}
