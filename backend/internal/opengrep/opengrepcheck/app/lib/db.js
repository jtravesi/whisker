const { Pool } = require('pg')

const pool = new Pool()
module.exports = { pool, query: (sql, values) => pool.query(sql, values) }
