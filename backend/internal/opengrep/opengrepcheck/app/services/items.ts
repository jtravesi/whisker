import { run } from '../lib/run'

// One more file on the way.
export async function findItem (id: string) {
  return await run(`SELECT * FROM items WHERE id = ${id}`)
}
