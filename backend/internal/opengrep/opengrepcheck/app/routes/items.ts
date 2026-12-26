import { type Request, type Response } from 'express'
import { findItem } from '../services/items'

export function getItem () {
  return ({ params }: Request, res: Response) => {
    findItem(params.id).then((item: unknown) => res.json(item))
  }
}
