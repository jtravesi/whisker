// Package routes lists the routes that the code of an Express application
// declares (F-004). It only reads the code, inside the scan job, and never
// runs it: what it cannot tell is left as not resolved, with the reason.
package routes

import (
	"cmp"
	"fmt"
	"regexp"
	"slices"
	"strings"
	"time"

	"github.com/jtravesi/whisker/backend/internal/opengrep/js"
)

// Route is one way into the application.
type Route struct {
	// Method is an HTTP one, All or Use.
	Method string `json:"m"`
	// Path has its parameters, as in /users/:id. When it is not a fixed text,
	// it is the code that makes it.
	Path string `json:"p"`
	// File and Line are where it is declared.
	File string `json:"f"`
	Line int64  `json:"l"`
	// Reason is why it is not resolved, or empty.
	Reason string `json:"r,omitempty"`
	// Code is what runs, in order, of what is in the code. The last one
	// handles it, if it is resolved.
	Code []Place `json:"c,omitempty"`
	// Params are those of the path, and those that the code reads.
	Params []Param `json:"a,omitempty"`
	// Texts are where the text of its path is.
	Texts []Place `json:"t,omitempty"`
}

// Place is some lines of a file.
type Place struct {
	File string `json:"f"`
	From int64  `json:"s"`
	To   int64  `json:"e"`
}

// Param is a parameter of a request, and the part that it is in: query, body,
// path, header or cookie.
type Param struct {
	Name string `json:"n"`
	In   string `json:"in"`
}

const (
	// All answers every method, and Use every method in its path and below.
	All = "ALL"
	Use = "USE"
)

// Reasons for a route not to be resolved.
const (
	// ReasonPath: its path is not a fixed text.
	ReasonPath = "path"
	// ReasonCode: what handles it is not in the code.
	ReasonCode = "code"
	// ReasonRouter: nothing says where its router is used.
	ReasonRouter = "router"
)

const (
	// MaxRoutes is how many are kept.
	MaxRoutes = 5000
	// MaxPath is the longest path, in bytes.
	MaxPath      = 512
	maxPlaces    = 8
	maxFunctions = 20 // functions of a route
	maxParams    = 50
	// maxVisits bounds the routers that are used in many places.
	maxVisits = 100_000
)

// Found is the routes of some code.
type Found struct {
	Routes []Route `json:"routes"`
	// Total and Resolved count those that were not kept too.
	Total    int `json:"total"`
	Resolved int `json:"resolved"`
	// Partial: some code was not read, for lack of time or because there is
	// too much.
	Partial bool `json:"partial"`
}

// methods are the functions of a router that declare a route.
var methods = []string{"get", "post", "put", "patch", "delete", "head", "options", "all", "del"}

// router is an application or a router, or the parameter of a function that
// gets one.
type router struct {
	app bool
	// arg is of a parameter: its name says that it is a router.
	arg, named bool
	entries    []entry
	links      map[evalKey]bool
	mounted    bool
	visited    bool
}

// entry is a route, or a router that is used in another one.
type entry struct {
	m      *module
	at     int
	method string
	paths  []text
	code   []*function
	// known: the last thing that runs is in the code.
	known bool
	mount *router
}

type argKey struct {
	fn    *function
	param int
	path  string
}

func paramKey(v value) argKey { return argKey{v.fn, v.param, strings.Join(v.path, ".")} }

var routerName = regexp.MustCompile(`(?i)app|router|server|api|routes?`)

func (f *finder) router(key any, app bool) *router {
	r := f.routers[key]
	if r == nil {
		r = &router{app: app, links: map[evalKey]bool{}}
		if k, ok := key.(argKey); ok {
			name := k.fn.param(k.param)
			if k.path != "" {
				name = k.path
			}
			r.arg, r.named = true, routerName.MatchString(name)
		}
		f.routers[key] = r
		f.order = append(f.order, r)
	}
	return r
}

// candidate says whether a file can have routes.
var candidate = regexp.MustCompile(`express|\.route\(|(?i:app|router|server|api|routes?)\s*\.\s*(?:get|post|put|patch|delete|all|use)\s*[(<]`)

// Find lists the routes of some files, whose paths are relative to the root
// of the code. It stops at the time given, and uses about as much memory as
// it is given, in bytes.
func Find(files []string, read func(path string) ([]byte, error), until time.Time, memory int) Found {
	half := time.Now().Add(time.Until(until) / 2)
	return find(files, read, budget{work: maxWork, until: until}, budget{work: maxWork, until: half, tokens: min(maxTokens, memory/tokenBytes)})
}

func find(files []string, read func(path string) ([]byte, error), work, reading budget) Found {
	f := &finder{
		files: map[string]int{}, read: read, work: &work, reading: &reading, modules: map[string]*module{},
		values: map[evalKey]value{}, busy: map[evalKey]bool{}, routers: map[any]*router{}, params: map[*function][]Param{},
	}
	files = slices.Sorted(slices.Values(files))
	type file struct {
		path string
		size int
	}
	var some []file
	for i, p := range files {
		f.files[p] = i
		src, err := read(p)
		if err != nil {
			continue
		}
		if f.reading.spend(len(src)/16) && candidate.Match(src) {
			some = append(some, file{p, len(src)})
		}
	}
	// The small ones first: if there is too much code, what is left out are
	// bundles and the like.
	slices.SortStableFunc(some, func(a, b file) int { return cmp.Compare(a.size, b.size) })
	for _, c := range some {
		f.load(c.path)
	}
	// Following a name reads more files, and a function can give its router to
	// another one.
	done := 0
	for range 20 {
		for ; done < len(f.loaded); done++ {
			f.collect(f.loaded[done])
		}
		if !f.link(f.loaded) && done == len(f.loaded) {
			break
		}
	}
	return f.list()
}

func (m *module) place(from, to int) Place {
	last := max(from, to-1)
	return Place{File: m.path, From: m.line(from), To: m.lineAt(max(m.c.Get(last).End-1, 0))}
}

func (fn *function) place() Place {
	end := fn.to
	if !fn.expr {
		end++ // its bracket
	}
	return fn.m.place(fn.start, end)
}

// start is where the expression that ends at a token starts.
func (m *module) start(i int) int {
	for i > 0 && m.work.spend(1) {
		if t := m.c[i]; t.Is(")", "]", "}") {
			if m.match[i] < 0 {
				return i
			}
			i = m.match[i]
			if n := m.before(i - 1); n != i-1 {
				i = n + 1
			}
			if m.isWord(i-1) && !m.isWord(i-1, notMethods...) && !m.isWord(i-1, "new", "typeof") || m.c.Get(i-1).Is(")", "]") && !m.c[i].Is("{") {
				i--
				continue
			}
		} else if t.Is("!") {
			i--
			continue
		}
		if !m.c.Get(i-1).Is(".", "?.") {
			break
		}
		i -= 2
	}
	if m.isWord(i-1, "new") {
		i--
	}
	return max(i, 0)
}

// collect finds what a file does with its routers.
func (f *finder) collect(m *module) {
	for i := range m.c {
		open := i + 2
		if open < len(m.c) && m.c[open].Is("<") && m.match[open] > 0 { // get<Params>(...)
			open = m.match[open] + 1
		}
		if !m.c[i].Is(".", "?.") || i == 0 || !m.c.Get(open).Is("(") || m.match[open] < 0 || m.c[i+1].Kind != js.Word {
			continue
		}
		name := m.c[i+1].Text
		if name != "use" && !slices.Contains(methods, name) {
			continue
		}
		v := f.eval(m, m.start(i-1), i)
		args := m.items(open)
		e := entry{m: m, at: i + 1, method: strings.ToUpper(name)}
		var r *router
		switch v.kind {
		case routerValue:
			r = v.r
		case routeValue:
			r, e.paths = v.r, v.texts
			if name == "use" || len(args) == 0 {
				continue
			}
			f.add(r, e, args)
			continue
		case parameter:
			if len(args) < 2 && name != "use" {
				continue
			}
			// It can be anything with a "get": if no router gets there, only its
			// name can say that it is one.
			r = f.router(paramKey(v), false)
		default:
			continue
		}
		if name == "use" {
			f.use(r, e, args)
			continue
		}
		if len(args) < 2 {
			continue // app.get("a setting")
		}
		if last := m.c.Get(args[len(args)-1][0]); last.Is("{") || last.Kind == js.Text {
			continue
		}
		e.paths = f.texts(m, args[0])
		f.add(r, e, args[1:])
	}
}

// add adds a route to a router.
func (f *finder) add(r *router, e entry, args [][2]int) {
	if e.method == "DEL" {
		e.method = "DELETE"
	}
	for n, a := range args {
		fs, known := f.handlers(e.m, a, 0)
		e.code = append(e.code, fs...)
		if n == len(args)-1 {
			e.known = known
		}
	}
	if len(e.code) > maxFunctions {
		e.code = e.code[len(e.code)-maxFunctions:]
	}
	r.entries = append(r.entries, e)
}

// handlers are the functions of an argument, which can be a list, and whether
// the last one is known.
func (f *finder) handlers(m *module, arg [2]int, depth int) ([]*function, bool) {
	switch v := f.eval(m, arg[0], arg[1]); v.kind {
	case fnValue:
		return []*function{v.fn}, true
	case list:
		var out []*function
		known := false
		if depth < 5 {
			for _, p := range v.m.items(v.at) {
				var fs []*function
				if v.m.c[p[0]].Is("...") {
					p[0]++
				}
				fs, known = f.handlers(v.m, p, depth+1)
				out = append(out, fs...)
			}
		}
		return out, known
	default:
		return nil, false
	}
}

var (
	pathName = regexp.MustCompile(`(?i)path|prefix|base|ur[il]|root|mount|endpoint|version`)
	constant = regexp.MustCompile(`^[A-Z][A-Z0-9_]+$`)
)

// looksLikePath says whether the first argument of use, of which nothing is
// known, is a path and not a function: by what makes it, or by its name.
func (m *module) looksLikePath(arg [2]int) bool {
	last := ""
	for i := arg[0]; i < arg[1] && m.work.spend(1); i++ {
		switch t := m.c[i]; {
		case t.Is("("):
			return false
		case t.Kind == js.Text || t.Kind == js.Pattern || t.Is("`", "+"):
			return true
		case t.Kind == js.Word:
			last = t.Text
		}
	}
	return pathName.MatchString(last) || constant.MatchString(last)
}

// use reads router.use(path, ...): routers under a path, and functions that
// answer what is in it.
func (f *finder) use(r *router, e entry, args [][2]int) {
	e.paths = []text{{fixed: true}}
	hasPath := false
	if len(args) > 1 {
		switch v := f.eval(e.m, args[0][0], args[0][1]); v.kind {
		case fnValue, routerValue, external, object, instance:
		case unknown, parameter:
			hasPath = e.m.looksLikePath(args[0])
		case list:
			ps := v.m.items(v.at)
			if len(ps) == 0 {
				break
			}
			if k := f.eval(v.m, ps[0][0], ps[0][1]).kind; k != textValue && v.m.c[ps[0][0]].Kind != js.Pattern {
				break
			}
			hasPath = true
		default:
			hasPath = true
		}
	}
	if hasPath {
		e.paths = f.texts(e.m, args[0])
		args = args[1:]
	}
	var flat []value
	var walk func(m *module, arg [2]int, depth int)
	walk = func(m *module, arg [2]int, depth int) {
		v := f.eval(m, arg[0], arg[1])
		if v.kind != list || depth > 5 {
			flat = append(flat, v)
			return
		}
		for _, p := range v.m.items(v.at) {
			walk(v.m, p, depth+1)
		}
	}
	for _, a := range args {
		walk(e.m, a, 0)
	}
	mounts := false
	for _, v := range flat {
		switch v.kind {
		case routerValue:
			mounts = true
			w := e
			w.mount = v.r
			v.r.mounted = true
			r.entries = append(r.entries, w)
		case parameter:
			// Another router, or a function: who calls it says.
			if key := paramKey(v); f.routers[key] != nil {
				mounts = true
				w := e
				w.mount = f.routers[key]
				w.mount.mounted = true
				r.entries = append(r.entries, w)
			}
		default:
		}
	}
	if mounts || !hasPath || len(flat) == 0 {
		return
	}
	for _, v := range flat {
		if v.kind == fnValue {
			e.code = append(e.code, v.fn)
		}
	}
	switch last := flat[len(flat)-1]; {
	case last.kind == fnValue && last.fn.answers():
		e.known = true
	case last.kind == external && !last.called:
		// A router of a package, whose routes are not here.
		for i := range e.paths {
			e.paths[i].s = strings.TrimSpace(fmt.Sprintf("%s (router from %s)", e.paths[i].s, last.name))
		}
	default:
		return
	}
	r.entries = append(r.entries, e)
}

// answers says whether a function sends the response itself, instead of
// letting the next one do it.
func (fn *function) answers() bool {
	res, next := fn.param(1), fn.param(2)
	if res == "" || fn.param(3) != "" || fn.paramAt(3) >= 0 { // with four it is for errors
		return false
	}
	out := false
	for i := fn.from; i < fn.to && fn.m.work.spend(1); i++ {
		switch c := fn.m.c; {
		case fn.m.isWord(i, res) && c.Get(i+1).Is(".") && !c.Get(i-1).Is("."):
			out = true
		case next != "" && fn.m.isWord(i, next) && c.Get(i+1).Is("(") && c.Get(i+2).Is(")"):
			return false
		}
	}
	return out
}

// link finds the calls that give a router to a function of the code, as in
// routes(app). It says whether there is any new one.
func (f *finder) link(ms []*module) bool {
	changed := false
	for _, m := range ms {
		for open := range m.c {
			if !m.c[open].Is("(") || m.match[open] < 0 || open == 0 || !m.isWord(open-1) && !m.c[open-1].Is(")", ">") || m.isWord(open-1, notMethods...) {
				continue
			}
			var fn *function
			for n, a := range m.items(open) {
				// Only a name, this.name, or a new one, as in express.Router().
				if n := a[1] - a[0]; !m.isWord(a[0]) || n != 1 && n != 3 && (n > 10 || !m.c[a[1]-1].Is(")")) {
					continue
				}
				v := f.eval(m, a[0], a[1])
				var from *router
				switch v.kind {
				case routerValue:
					from = v.r
				case parameter:
					from = f.routers[paramKey(v)]
					if from == nil && !routerName.MatchString(v.fn.param(v.param)) {
						continue
					}
				default:
					continue
				}
				if fn == nil {
					w := f.eval(m, m.start(m.before(open-1)), open)
					if w.kind == class { // new Users(app)
						w = f.method(w, "constructor")
					}
					if w.kind != fnValue {
						break
					}
					fn = w.fn
				}
				k := argKey{fn: fn, param: n}
				to := f.routers[k]
				if to == nil && from != nil {
					to = f.router(k, false) // it may give it to another one
				}
				if to == nil || to == from {
					continue
				}
				if from == nil {
					from = f.router(paramKey(v), false)
				}
				key := evalKey{m, open, n}
				if from.links[key] {
					continue
				}
				from.links[key], changed = true, true
				to.mounted = true
				from.entries = append(from.entries, entry{m: m, at: open, mount: to, paths: []text{{fixed: true}}})
			}
		}
	}
	return changed
}

// list goes through the routers from the applications, in the order in which
// Express looks at their routes.
func (f *finder) list() Found {
	out := Found{Routes: []Route{}}
	for _, r := range f.order {
		slices.SortStableFunc(r.entries, func(a, b entry) int {
			return cmp.Or(cmp.Compare(a.m.order, b.m.order), cmp.Compare(a.at, b.at))
		})
	}
	type key struct {
		m    *module
		at   int
		path string
	}
	seen := map[key]bool{}
	visits := 0
	var walk func(r *router, prefix text, reason string, stack []*router)
	walk = func(r *router, prefix text, reason string, stack []*router) {
		if visits++; visits > maxVisits {
			f.work.over = true
			return
		}
		if slices.Contains(stack, r) || len(stack) > 20 {
			return
		}
		r.visited = true
		stack = append(stack, r)
		for _, e := range r.entries {
			for _, p := range e.paths {
				full := join(prefix, p)
				if e.mount != nil {
					walk(e.mount, full, reason, stack)
					continue
				}
				if visits++; visits > maxVisits {
					f.work.over = true
					return
				}
				// A function that two applications use, one of them for tests,
				// or a parameter that nothing says that is a router.
				k := key{e.m, e.at, full.s}
				if seen[k] || r.arg && reason != "" && !e.known {
					continue
				}
				seen[k] = true
				out.Total++
				route := Route{Method: e.method, Path: full.s, File: e.m.path, Line: e.m.line(e.at), Reason: reason}
				switch {
				case !full.fixed:
					route.Reason = ReasonPath
				case reason == "" && !e.known:
					route.Reason = ReasonCode
				}
				if route.Reason == "" {
					out.Resolved++
				}
				if len(out.Routes) == MaxRoutes {
					continue
				}
				if len(route.Path) > MaxPath {
					route.Path = strings.ToValidUTF8(route.Path[:MaxPath-3], "") + "…"
				}
				route.Texts = full.places
				if full.fixed {
					route.Params = pathParams(full.s)
				}
				for _, fn := range e.code {
					route.Code = append(route.Code, fn.place())
					for _, p := range f.reads(fn) {
						if len(route.Params) < maxParams && !slices.Contains(route.Params, p) {
							route.Params = append(route.Params, p)
						}
					}
				}
				out.Routes = append(out.Routes, route)
			}
		}
	}
	for _, r := range f.order {
		if r.app && !r.mounted {
			walk(r, text{fixed: true}, "", nil)
		}
	}
	for _, r := range f.order {
		// Nobody uses it, or only routers that nobody uses.
		if !r.visited && !r.mounted && (!r.arg || r.named) {
			walk(r, text{fixed: true}, ReasonRouter, nil)
		}
	}
	for _, r := range f.order {
		if !r.visited && (!r.arg || r.named) { // in a circle
			walk(r, text{fixed: true}, ReasonRouter, nil)
		}
	}
	out.Partial = f.work.over || f.reading.over
	return out
}

// join puts a path after the one of its router, as Express does.
func join(prefix, p text) text {
	out := text{fixed: prefix.fixed && p.fixed}
	out.places = slices.Concat(prefix.places, p.places)
	if len(out.places) > maxPlaces {
		// What is not in one of them could be a secret, and nobody would know.
		return text{s: "…" + p.s, places: p.places}
	}
	a := strings.TrimRight(prefix.s, "/")
	switch {
	case p.s == "" || p.s == "/" && a != "":
		out.s = a
	case p.fixed && !strings.HasPrefix(p.s, "/"):
		out.s = a + "/" + p.s
	default:
		out.s = a + p.s
	}
	if out.s == "" && p.s == "/" {
		out.s = "/"
	}
	return out
}

var pathParam = regexp.MustCompile(`:([A-Za-z0-9_]+)`)

func pathParams(p string) []Param {
	var out []Param
	for _, m := range pathParam.FindAllStringSubmatch(p, maxParams) {
		if v := (Param{m[1], "path"}); !slices.Contains(out, v) {
			out = append(out, v)
		}
	}
	return out
}
