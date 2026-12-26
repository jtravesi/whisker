const express = require('express')
const { findUser } = require('./services/users')
const { getItem } = require('./routes/items')

const app = express()

app.get('/users', async (req, res) => {
  res.json(await findUser(req.query.name))
})
app.get('/items/:id', getItem())
app.get('/safe', async (req, res) => {
  res.json(await findUser('admin'))
})
