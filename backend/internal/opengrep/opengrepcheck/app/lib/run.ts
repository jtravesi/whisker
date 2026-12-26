import { pool } from './db'

export async function run (sql: string) {
  return await pool.query(sql)
}
