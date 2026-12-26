package routes

import (
	"errors"
	"fmt"
	"maps"
	"slices"
	"strings"
	"testing"
	"time"
)

func in(files map[string]string) Found { return within(files, maxWork) }

func within(files map[string]string, work int) Found {
	return find(slices.Collect(maps.Keys(files)), func(p string) ([]byte, error) {
		s, ok := files[p]
		if !ok {
			return nil, errors.New("not found")
		}
		return []byte(s), nil
	}, budget{work: work, until: time.Now().Add(time.Minute)}, budget{work: work, until: time.Now().Add(time.Minute), tokens: maxTokens})
}

// show writes a route as in "GET /a/:id a.js:1 (reason) > handler.js:3-4 id@path".
func show(r Route) string {
	s := fmt.Sprintf("%s %s %s:%d", r.Method, r.Path, r.File, r.Line)
	if r.Reason != "" {
		s += " (" + r.Reason + ")"
	}
	for _, c := range r.Code {
		s += fmt.Sprintf(" > %s:%d-%d", c.File, c.From, c.To)
	}
	for _, p := range r.Params {
		s += " " + p.Name + "@" + p.In
	}
	return s
}

const (
	express = "const express = require('express'); const app = express(); "
	handler = "(req, res) => { res.send('') }"
)

func TestFind(t *testing.T) {
	for _, tc := range []struct {
		name  string
		files map[string]string
		want  []string
	}{
		{"methods", map[string]string{"a.js": express + `
app.get('/a', ` + handler + `)
app.post("/a", function (req, res) { res.send('') })
app.all('/b', async (req, res) => {
  res.send('')
}).delete('/c', ` + handler + `)
app.get('title')
app.set('x', 1)
app.listen(3000)`}, []string{
			"GET /a a.js:2 > a.js:2-2",
			"POST /a a.js:3 > a.js:3-3",
			"ALL /b a.js:4 > a.js:4-6",
			"DELETE /c a.js:6 > a.js:6-6",
		}},
		{"other things with a get", map[string]string{"a.js": express + `
const cache = new Map()
cache.get('/a', () => 1)
axios.get('/b', () => 1)
function f(store) { store.get('/c', () => 1) }
app.locals.get('/d', () => 1)`}, nil},
		{"route", map[string]string{"a.js": express + `
app.route('/a/:id')
  .all(check)
  .get(` + handler + `)
  .put(auth(), ` + handler + `)`}, []string{
			"ALL /a/:id a.js:3 (code) id@path",
			"GET /a/:id a.js:4 > a.js:4-4 id@path",
			"PUT /a/:id a.js:5 > a.js:5-5 id@path",
		}},
		{"several paths", map[string]string{"a.js": express + `
const paths = ['/a', '/b']
app.get(paths, ` + handler + `)
app.get(['/c', '/' + name], ` + handler + `)`}, []string{
			"GET /a a.js:3 > a.js:3-3",
			"GET /b a.js:3 > a.js:3-3",
			"GET /c a.js:4 > a.js:4-4",
			"GET '/' + name a.js:4 (path) > a.js:4-4",
		}},
		{"paths that are made", map[string]string{
			"config.ts": "export const base = '/api'\nexport const urls = { users: base + '/users', v: process.env.V }",
			"a.ts": "import express from 'express'\nimport { base, urls } from './config'\nconst app = express()\n" +
				"app.get(`${base}/a`, " + handler + ")\napp.get(urls.users, " + handler + ")\napp.get(`${base}/${urls.v}/a`, " + handler + ")\n" +
				"app.get(/^\\/x/, " + handler + ")\napp.get(isDev ? '/a' : '/b', " + handler + ")\n",
		}, []string{
			"GET /api/a a.ts:4 > a.ts:4-4",
			"GET /api/users a.ts:5 > a.ts:5-5",
			"GET `${base}/${urls.v}/a` a.ts:6 (path) > a.ts:6-6",
			"GET /^\\/x/ a.ts:7 (path) > a.ts:7-7",
			"GET isDev ? '/a' : '/b' a.ts:8 (path) > a.ts:8-8",
		}},
		{"routers of CommonJS", map[string]string{
			"app.js": express + `
app.use('/api', cors(), require('./routes'))
app.get('/last', ` + handler + `)`,
			"routes/index.js":       "const { Router } = require('express')\nconst r = Router()\nr.use('/users/', require('./users'))\nr.get('/', " + handler + ")\nmodule.exports = r",
			"routes/users.js":       "const c = require('../controllers/users')\nconst router = require('express').Router()\nrouter.get('/:id', c.get)\nrouter.post('/', c.create)\nexports.x = 1\nmodule.exports = router",
			"controllers/users.js":  "exports.get = (req, res) => {\n  res.json(req.params.id)\n}\nexports.create = async function (req, res) {\n  const { name, 'full-name': f } = req.body\n}",
			"node/unused/router.js": "const router = require('express').Router()\nrouter.get('/x', " + handler + ")",
		}, []string{
			"GET /api/users/:id routes/users.js:3 > controllers/users.js:1-3 id@path",
			"POST /api/users routes/users.js:4 > controllers/users.js:4-6 name@body full-name@body",
			"GET /api routes/index.js:4 > routes/index.js:4-4",
			"GET /last app.js:3 > app.js:3-3",
			"GET /x node/unused/router.js:2 (router) > node/unused/router.js:2-2",
		}},
		{"routers of modules", map[string]string{
			"src/app.ts":        "import express from 'express'\nimport users, { admin as adm } from '@/users.js'\nimport * as all from './all'\nexport const app = express()\napp.use('/u', users)\napp.use(adm)\napp.use('/o', all.orders)\n",
			"src/users.ts":      "import { Router } from 'express'\nconst router: Router = Router({ mergeParams: true })\nrouter.get('/a', " + handler + ")\nexport default router\nexport const admin = Router()\nadmin.get('/b', " + handler + ")\n",
			"src/all/index.ts":  "export * from './orders'\n",
			"src/all/orders.ts": "import { Router } from 'express'\nexport const orders = Router().get('/c', " + handler + ")\n",
		}, []string{
			"GET /u/a src/users.ts:3 > src/users.ts:3-3",
			"GET /b src/users.ts:6 > src/users.ts:6-6",
			"GET /o/c src/all/orders.ts:2 > src/all/orders.ts:2-2",
		}},
		{"a router in two places", map[string]string{"a.js": express + `
const r = express.Router()
r.get('/x', ` + handler + `)
app.use('/v1', r)
app.use(['/v2', '/v3'], r)`}, []string{
			"GET /v1/x a.js:3 > a.js:3-3",
			"GET /v2/x a.js:3 > a.js:3-3",
			"GET /v3/x a.js:3 > a.js:3-3",
		}},
		{"functions that get the application", map[string]string{
			"app.js":   express + "\nrequire('./a')(app)\nconst b = require('./b')\nb.register(app, 1)\nb.setup({ app })\n",
			"a.js":     "module.exports = function (server) {\n  server.get('/a', " + handler + ")\n  require('./c')(server)\n}",
			"b.js":     "exports.register = (x) => { x.get('/b', " + handler + ") }\nexports.setup = ({ app }) => { app.get('/not-followed', " + handler + ") }",
			"c.js":     "module.exports = (app) => {\n  app.get('/c', " + handler + ")\n}",
			"front.js": "export function load (api) { api.get('/users', options) }",
		}, []string{
			"GET /a a.js:2 > a.js:2-2",
			"GET /c c.js:2 > c.js:2-2",
			"GET /b b.js:1 > b.js:1-1",
			"GET /not-followed b.js:2 (router) > b.js:2-2",
		}},
		{"an application for tests with the same routes", map[string]string{"a.js": express + `
function configure (app) { app.get('/a', ` + handler + `) }
configure(app)
const other = express()
configure(other)`}, []string{"GET /a a.js:2 > a.js:2-2"}},
		{"classes", map[string]string{
			"app.ts": "import express, { Application } from 'express'\nimport { Users } from './users'\n" +
				"class App {\n  public app: Application\n  private users = new Users()\n  constructor () {\n    this.app = express()\n    this.routes()\n  }\n" +
				"  private routes (): void {\n    this.app.get('/a', this.home)\n    this.app.get('/b', this.users.list.bind(this.users))\n    this.app.use('/u', this.users.router)\n  }\n  home (req, res) {\n    res.send(req.query.q)\n  }\n}\n",
			"users.ts": "import { Router } from 'express'\nexport class Users {\n  router = Router()\n  constructor () {\n    this.router.get('/c', this.list)\n  }\n  list = async (req: Request, res: Response): Promise<void> => {\n    res.json(req.cookies.token)\n  }\n}\n",
		}, []string{
			"GET /a app.ts:11 > app.ts:15-17 q@query",
			"GET /b app.ts:12 > users.ts:7-9 token@cookie",
			"GET /u/c users.ts:5 > users.ts:7-9 token@cookie",
		}},
		{"wrapped handlers", map[string]string{
			"app.js": "import wrap from 'express-async-handler'\nimport express from 'express'\nimport { search, mine } from './h.js'\nconst app = express()\n" +
				"app.get('/a', wrap(search))\napp.get('/b', mine(search))\napp.get('/c', [auth, search])\napp.get('/d', passport.authenticate('x'), search)\napp.get('/e', search, passport.authenticate('x'))\napp.get('/f', factory())\nfunction factory () {\n  return search\n}\n",
			"h.js": "export const search = (req, res) => res.json(req.query.q)\nexport const mine = fn => (req, res, next) => fn(req, res).catch(next)\n",
		}, []string{
			"GET /a app.js:5 > h.js:1-1 q@query",
			"GET /b app.js:6 > h.js:1-1 q@query",
			"GET /c app.js:7 > h.js:1-1 q@query",
			"GET /d app.js:8 > h.js:1-1 q@query",
			"GET /e app.js:9 (code) > h.js:1-1 q@query",
			"GET /f app.js:10 > h.js:1-1 q@query",
		}},
		{"use", map[string]string{"a.js": express + `
const admin = require('@acme/admin-routes')
app.use(express.json())
app.use((req, res, next) => next())
app.use('/log', (req, res, next) => { console.log(req.url); next() })
app.use('/static', express.static('public'))
app.use('/files/:name', (req, res, next) => { if (!req.params.name) return next(new Error()); res.sendFile(req.params.name) })
app.use('/admin', admin)
app.use('/err', (err, req, res, next) => { res.send('') })`}, []string{
			"USE /files/:name a.js:7 > a.js:7-7 name@path",
			"USE /admin (router from @acme/admin-routes) a.js:8 (code)",
		}},
		{"routers in a circle", map[string]string{"a.js": express + `
const a = express.Router(), b = express.Router()
a.use('/b', b)
b.use('/a', a)
b.get('/x', ` + handler + `)
app.use('/c', a)
const c = express.Router()
c.use('/c', c)
c.get('/y', ` + handler + `)`}, []string{
			"GET /c/b/x a.js:5 > a.js:5-5",
			"GET /y a.js:9 (router) > a.js:9-9",
		}},
		{"modules in a circle", map[string]string{
			"a.js": "export * from './b'\nexport { x as y } from './b'\nimport { y } from './a'\nimport express from 'express'\nexpress().get('/a', y)",
			"b.js": "export * from './a'\nexport { y as x } from './a'",
		}, []string{"GET /a a.js:5 (code)"}},
		{"through a file that only passes it on", map[string]string{
			"app.js":          express + "require('./routes')(app)",
			"routes/index.js": "module.exports = (x) => { require('./users')(x); require('./admin').setup(x) }",
			"routes/users.js": "module.exports = (r) => { r.get('/users', h) }",
			"routes/admin.js": "exports.setup = function (r) { r.get('/admin', " + handler + ") }",
		}, []string{
			"GET /users routes/users.js:1 (code)",
			"GET /admin routes/admin.js:1 > routes/admin.js:1-1",
		}},
		{"types", map[string]string{"a.ts": "import express, { Router } from 'express'\nconst app = express()\n" +
			"app.post('/a', async (req: Request<{}, {}, Body>, res: Response<Map<string, X>>) => { use(req.body.a) })\n" +
			"app.post<{ id: string }, Map<string, X>>('/b', (req, res) => { use(req.body.b) })\n" +
			"const c: Record<string, RequestHandler> = { list: (req, res) => { use(req.body.c) } }\napp.get('/c', c.list)\n" +
			"function wrap<T, U> (fn: H<T, U>): H<T, U> { return async (req, res) => { await fn(req, res) } }\napp.get('/d', wrap<A, B>(c.list))\n" +
			"const e = <T,>(req: T, res) => {}\napp.get('/e', e)\nif (a < b && c > (d)) { app.get('/f', e) }\n",
		}, []string{
			"POST /a a.ts:3 > a.ts:3-3 a@body",
			"POST /b a.ts:4 > a.ts:4-4 b@body",
			"GET /c a.ts:6 > a.ts:5-5 c@body",
			"GET /d a.ts:8 > a.ts:5-5 c@body",
			"GET /e a.ts:10 > a.ts:9-9",
			"GET /f a.ts:11 > a.ts:9-9",
		}},
		{"a byte order mark", map[string]string{"a.js": "\ufeff" + express + "app.get('/a', " + handler + ")"}, []string{"GET /a a.js:1 > a.js:1-1"}},
		{"a middleware before the router", map[string]string{"a.js": `
const express = require('express')
const setup = (app, auth) => {
  const r = express.Router()
  r.get('/x', ` + handler + `)
  app.use(auth, r)
  app.use(this.auth, r)
  app.use(auth.required('a'), r)
  app.use(config.apiPrefix, r)
  app.use(V2, r)
  app.use('/' + auth, r)
}
setup(express())`}, []string{
			"GET /x a.js:5 > a.js:5-5",
			"GET config.apiPrefix/x a.js:5 (path) > a.js:5-5",
			"GET V2/x a.js:5 (path) > a.js:5-5",
			"GET '/' + auth/x a.js:5 (path) > a.js:5-5",
		}},
		{"paths that can be others", map[string]string{"a.js": express + `
const a = process.env.A || '/api'
app.get(a + '/a', ` + handler + `)
let b = '/v1'
if (a) { b = '/v2' }
app.get(b, ` + handler + `)
let c = '/c'
c += a
app.get(c, ` + handler + `)
let d
d = '/d'
app.get(d, ` + handler + `)
let r = express.Router()
if (a) r = other()
r.get('/e', ` + handler + `)
app.use(r)
const h = custom || ` + handler + `
app.get('/f', h)`}, []string{
			"GET a + '/a' a.js:3 (path) > a.js:3-3",
			"GET b a.js:6 (path) > a.js:6-6",
			"GET c a.js:9 (path) > a.js:9-9",
			"GET /d a.js:12 > a.js:12-12",
			"GET /e a.js:15 > a.js:15-15",
			"GET /f a.js:18 > a.js:17-17",
		}},
		{"a factory that gets a function", map[string]string{"a.js": express + `
const find = async (q) => db(q)
const list = (find) => async (req, res) => {
  res.json(await find(req.query.q))
}
app.get('/a', list(find))
const all = (fn) => (...args) => fn(...args)
app.get('/b', all(find))`}, []string{
			"GET /a a.js:6 > a.js:3-5 q@query",
			"GET /b a.js:8 > a.js:2-2",
		}},
		{"a class that gets the application", map[string]string{"a.ts": `
class Users {
  constructor (private readonly app: Express) {
    this.app.get('/a', ` + handler + `)
  }
}
class Items {
  constructor (app) { this.app = app; this.app.get('/b', ` + handler + `) }
}
const app = require('express')()
new Users(app)
const items = new Items(app)`}, []string{
			"GET /a a.ts:4 > a.ts:4-4",
			"GET /b a.ts:8 > a.ts:8-8",
		}},
		{"var is of all the function", map[string]string{"a.js": express + `
try { var r = express.Router() } catch (e) {}
r.get('/a', ` + handler + `)
app.use(r)
function f () { if (x) { var r = 1 } r.get('/b', h) }`}, []string{"GET /a a.js:3 > a.js:3-3"}},
		{"the names inside a function", map[string]string{"a.js": express + `
const h = ` + handler + `
function f (h) { app.get('/a', h) }
{ const app = other(); app.get('/b', h) }
app.get('/c', h)`}, []string{
			"GET /a a.js:3 (code)",
			"GET /c a.js:5 > a.js:2-2",
		}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			f := in(tc.files)
			var got []string
			resolved := 0
			for _, r := range f.Routes {
				got = append(got, show(r))
				if r.Reason == "" {
					resolved++
				}
			}
			if !slices.Equal(got, tc.want) {
				t.Errorf("got\n  %s\nwant\n  %s", strings.Join(got, "\n  "), strings.Join(tc.want, "\n  "))
			}
			if f.Total != len(got) || f.Resolved != resolved || f.Partial {
				t.Errorf("total %d, resolved %d, partial %v", f.Total, f.Resolved, f.Partial)
			}
		})
	}
}

func TestParams(t *testing.T) {
	for name, tc := range map[string]struct{ code, want string }{
		"straight":       {`(req, res) => { use(req.query.a, req.body['b'], req.headers.c, req.cookies?.d, req.get('E'), req.header("f"), req.params.g) }`, "a@query b@body c@header d@cookie E@header f@header g@path"},
		"a pattern":      {`(req, res) => { const { a, b: { c }, ...rest } = req.body }`, "a@body b@body"},
		"of the request": {`(req, res) => { const { query, body: { a } } = req; use(query.b) }`, "a@body b@query"},
		"argument":       {`({ query: { a }, body }, res) => { use(body.b) }`, "a@query b@body"},
		"alias":          {`(req, res) => { const b = req.body; const q: Query = req.query; use(b.a, q.c) }`, "a@body c@query"},
		"with a type":    {`(req: Request, res: Response): void => { use((req.body as Order).a, req.query.b!) }`, "a@body b@query"},
		"calculated":     {`(req, res) => { use(req.query[name], req.body, Object.keys(req.query)) }`, ""},
		"functions":      {`(req, res) => { use(req.body.toString(), req.url, req.session.user) }`, ""},
		"for errors":     {`(err, req, res, next) => { use(req.query.a) }`, "a@query"},
		"other names":    {`(ctx, res) => { use(req.query.a, ctx.query.b, x.ctx.query.c) }`, "b@query"},
		"assigned":       {`(req, res) => { let a, g; ({ a } = req.body); const id = req.params.id, { b } = req.query; const { c } = req.query as Q; const { d } = (req.body as X); g = req.body; use(g.e) }`, "a@body id@path b@query c@query d@body e@body"},
		"another one":    {`(req, res) => { const q = req.query; list.map((q) => q.a); list.map(req => req.query.b); use(q.c) }`, "c@query"},
		"of other files": {`(req, res) => { const f = require('./query'); use(f.query.a) }`, ""},
		"none":           {`() => { use(req.query.a) }`, ""},
	} {
		t.Run(name, func(t *testing.T) {
			f := in(map[string]string{"a.ts": express + "\napp.get('/x', " + tc.code + ")"})
			if len(f.Routes) != 1 {
				t.Fatalf("%d routes", len(f.Routes))
			}
			_, got, _ := strings.Cut(show(f.Routes[0]), "a.ts:2-2")
			if strings.TrimSpace(got) != tc.want {
				t.Errorf("got %q, want %q", got, tc.want)
			}
		})
	}
}

// The text of a path can be a secret (SEC-42), so all its places are known.
func TestTexts(t *testing.T) {
	f := in(map[string]string{
		"a.js": "const app = require('express')()\nconst { key } = require('./b')\napp.use('/' + key,\n  r)\nconst r = require('express').Router()\nr.get(\n  '/x', " + handler + ")",
		"b.js": "exports.key =\n  'k'",
	})
	want := []Place{{"a.js", 3, 3}, {"b.js", 2, 2}, {"a.js", 7, 7}}
	if len(f.Routes) != 1 || f.Routes[0].Path != "/k/x" || !slices.Equal(f.Routes[0].Texts, want) {
		t.Errorf("got %+v", f.Routes)
	}
}

func TestLimits(t *testing.T) {
	line := "app.get('/x' , " + handler + ")\n"
	f := in(map[string]string{"a.js": express + strings.Repeat(line, MaxRoutes+5)})
	if len(f.Routes) != MaxRoutes || f.Total != MaxRoutes+5 || f.Resolved != f.Total || f.Partial {
		t.Errorf("%d routes, total %d, resolved %d, partial %v", len(f.Routes), f.Total, f.Resolved, f.Partial)
	}
	f = in(map[string]string{"a.js": express + "app.get('/" + strings.Repeat("é", MaxPath) + "', " + handler + ")"})
	if r := f.Routes[0]; r.Reason != ReasonPath || len(r.Path) > MaxPath || !strings.HasSuffix(r.Path, "é…") {
		t.Errorf("a long path: %d bytes, %q", len(r.Path), r.Reason)
	}
	// With too much code, the largest files are left out.
	files := map[string]string{"dist/a.js": "express;" + strings.Repeat("a;", 5000), "src/a.js": express + line}
	f = find(slices.Collect(maps.Keys(files)), func(p string) ([]byte, error) { return []byte(files[p]), nil },
		budget{work: maxWork, until: time.Now().Add(time.Minute)}, budget{work: maxWork, until: time.Now().Add(time.Minute), tokens: 4000})
	if len(f.Routes) != 1 || !f.Partial {
		t.Errorf("too much code: %+v", f)
	}
	f = Find([]string{"a.js"}, func(string) ([]byte, error) { return []byte(express + line), nil }, time.Now().Add(-time.Second), 1<<30)
	if f.Total > 1 {
		t.Errorf("%+v", f)
	}
}

// The code is of whoever uploads it, and nothing in it may take long. All the
// work has to be counted: with little of it, it ends at once.
func TestSlowCode(t *testing.T) {
	const size = 64 << 10
	fill := func(s string) string { return strings.Repeat(s, size/len(s)) }
	var mounts strings.Builder
	for i := range 40 {
		fmt.Fprintf(&mounts, "const r%d = express.Router(); r%d.use('/a', r%d); r%d.use('/b', r%d); r%d.get('/', h)\n", i, i, i+1, i, i+1, i)
	}
	for name, code := range map[string]string{
		"arrows":     "app.get('/', " + fill("a=>"),
		"calls":      "app" + fill(".get('/',h)"),
		"brackets":   "app.get" + fill("(") + fill("[") + fill("}"),
		"blocks":     fill("{a=") + "app.get('/', a)",
		"one name":   fill("const a=app;") + fill("a.get('/',a);"),
		"assigned":   fill("let a;") + fill("a=a;") + "app.get('/', a)",
		"an object":  "const o={" + fill("a:1,") + "};" + fill("o.b.get('/',o.c);"),
		"functions":  "function f(app){" + fill("app;") + "}" + fill("f(app);"),
		"patterns":   "const " + fill("{a:") + "= app",
		"additions":  "app.get(" + fill("a+") + "1,h)",
		"templates":  "app.get(" + fill("`${") + ",h)",
		"classes":    fill("class A{a=1};") + fill("new A().b.get('/',h);"),
		"mounts":     mounts.String() + "app.use(r0)",
		"imports":    fill("import {a} from './a';") + "app.get('/', a)",
		"handlers":   "app.get('/'," + fill("h,") + "h)",
		"parameters": "app.get('/',(req)=>{" + fill("req.query.a;const{b}=req.body;") + "})",
		"paths":      "const p=[" + fill("'/a',") + "];" + strings.Repeat("app.get(p,h);", 2000),
	} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			start := time.Now()
			f := within(map[string]string{"a.js": express + "const h=()=>1;\n" + code}, maxWork/50)
			if d := time.Since(start); d > 10*time.Second {
				t.Errorf("took %s", d)
			}
			t.Logf("%s, %d routes, partial %v", time.Since(start), f.Total, f.Partial)
		})
	}
}

func FuzzFind(f *testing.F) {
	f.Add(express+"app.get(`/${a}`, async ({ query: { a } }, res) => {})", "module.exports = (app) => { app.use('/x', require('./a')) }")
	f.Add("import e, { Router as R } from 'express'; class A { r = R(); c() { this.r.route('/a').get(this.b.bind(this)) } b = x => x }", "export * from './a'; export default class {}")
	f.Fuzz(func(t *testing.T, a, b string) {
		files := map[string]string{"a.js": a, "b/index.ts": b}
		found := in(files)
		if found.Total < len(found.Routes) || found.Resolved > found.Total {
			t.Fatalf("total %d, resolved %d", found.Total, found.Resolved)
		}
		for _, r := range found.Routes {
			for _, p := range slices.Concat([]Place{{r.File, r.Line, r.Line}}, r.Code, r.Texts) {
				if last := int64(strings.Count(files[p.File], "\n") + 1); p.From < 1 || p.To < p.From || p.To > last {
					t.Fatalf("%+v, of %d lines", p, last)
				}
			}
			if len(r.Path) > MaxPath {
				t.Fatalf("a path of %d bytes", len(r.Path))
			}
		}
	})
}
