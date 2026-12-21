function handler(req, res, db, knex) {
  // ruleid: js-sqli-string-building
  db.query("SELECT * FROM users WHERE id = " + req.params.id);
  // ruleid: js-sqli-string-building
  db.query(`SELECT * FROM users WHERE name = '${req.query.name}'`, cb);
  // ruleid: js-sqli-string-building
  knex.raw("DELETE FROM t WHERE id = " + id);
  // ok: js-sqli-string-building
  db.query("SELECT * FROM users WHERE id = ?", [req.params.id]);
  // ok: js-sqli-string-building
  db.query(`SELECT * FROM users`);
  // ok: js-sqli-string-building
  logger.info("user " + req.params.id);
}
