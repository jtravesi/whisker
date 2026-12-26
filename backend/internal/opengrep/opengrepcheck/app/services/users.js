const db = require('../lib/db')

// The value comes from server.js. A generic rule sees this line too.
async function findUser (name) {
  return db.query('SELECT * FROM users WHERE name = ' + name)
}

// Nothing of the request gets here.
async function removeOld (days) {
  return db.query('DELETE FROM users WHERE age > ' + days)
}

module.exports = { findUser, removeOld }
