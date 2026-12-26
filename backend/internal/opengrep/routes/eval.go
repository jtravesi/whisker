package routes

import (
	"path"
	"slices"
	"strings"

	"github.com/jtravesi/whisker/backend/internal/opengrep/js"
)

// value is what an expression is, as far as the code says it.
type value struct {
	kind valueKind
	m    *module
	at   int // of an object, a list, a text or a class
	fn   *function
	r    *router
	// name is what it is of a package, as in "express.Router".
	name string
	// called: it is what a function of a package returns.
	called bool
	param  int
	path   []string
	// texts are the paths of router.route(path).
	texts []text
}

type valueKind int

const (
	unknown valueKind = iota
	external
	fnValue
	object
	list
	textValue
	class
	instance
	namespace
	routerValue
	routeValue  // router.route(path)
	routerPart  // router.get, before its call
	parameter   // of a function, which who calls it decides
	boundMethod // function.bind
)

type evalKey struct {
	m        *module
	at, stop int
}

// finder looks for the routes of some code.
type finder struct {
	files map[string]int // and their order
	read  func(string) ([]byte, error)
	// work is for all, and reading only for reading files: what was read is
	// still used when there is too much code.
	work, reading *budget
	modules       map[string]*module
	// loaded are those that were read, and tokens how many they have.
	loaded  []*module
	tokens  int
	values  map[evalKey]value
	busy    map[evalKey]bool
	depth   int
	routers map[any]*router
	order   []*router
	params  map[*function][]Param
}

// maxDepth is how far an expression is followed.
const maxDepth = 60

// load reads a file of the code, once.
func (f *finder) load(p string) *module {
	if m, ok := f.modules[p]; ok {
		return m
	}
	f.modules[p] = nil
	order, ok := f.files[p]
	if !ok {
		return nil
	}
	if f.reading.over || f.work.over {
		return nil
	}
	src, err := f.read(p)
	if err != nil {
		return nil // Opengrep could not read it either, and it says so
	}
	// Most tokens have more than 2 bytes, and counting them takes memory too.
	if len(src) > 4*f.reading.tokens || !f.reading.spend(len(src)) {
		f.reading.over = true
		return nil
	}
	c := js.Tokenize(src)
	if f.tokens += len(c); f.tokens > f.reading.tokens {
		f.reading.over = true
		return nil
	}
	m := parse(p, order, src, slices.Clip(c), f.reading)
	if f.reading.over {
		return nil // it is half read
	}
	m.work = f.work
	f.modules[p] = m
	f.loaded = append(f.loaded, m)
	return m
}

var extensions = []string{"", ".ts", ".tsx", ".js", ".jsx", ".mts", ".cts", ".mjs", ".cjs"}

// resolve finds the file of a module that another one imports, or "" if it is
// not in the code.
func (f *finder) resolve(from, spec string) string {
	try := func(p string) string {
		bases := []string{p, path.Join(p, "index")}
		// TypeScript imports a.ts as a.js.
		if e := path.Ext(p); slices.Contains([]string{".js", ".jsx", ".mjs", ".cjs"}, e) {
			bases = append(bases, strings.TrimSuffix(p, e))
		}
		for _, b := range bases {
			for _, e := range extensions {
				if _, ok := f.files[b+e]; ok {
					return b + e
				}
			}
		}
		return ""
	}
	if strings.HasPrefix(spec, ".") {
		return try(path.Join(path.Dir(from), spec))
	}
	// The usual names for the folder of the code.
	for _, alias := range []string{"@/", "~/", "src/"} {
		rest, ok := strings.CutPrefix(spec, alias)
		if !ok {
			continue
		}
		for dir := path.Dir(from); ; dir = path.Dir(dir) {
			for _, base := range []string{path.Join(dir, "src"), dir} {
				if p := try(path.Join(base, rest)); p != "" {
					return p
				}
			}
			if dir == "." || dir == "/" {
				break
			}
		}
	}
	return ""
}

// imported is what a module gives with a name: "default", or "*" for all.
func (f *finder) imported(from *module, spec, name string) value {
	p := f.resolve(from.path, spec)
	if p == "" {
		v := value{kind: external, name: strings.TrimPrefix(spec, "node:")}
		if name != "default" && name != "*" {
			v.name += "." + name
		}
		return v
	}
	m := f.load(p)
	if m == nil {
		return value{}
	}
	return f.export(m, name)
}

func (f *finder) export(m *module, name string) value {
	// Modules can take a name from each other.
	if !f.work.spend(100) || f.depth > maxDepth {
		return value{}
	}
	f.depth++
	defer func() { f.depth-- }()
	e, ok := m.exports[name]
	switch {
	case ok && e.at >= 0:
		return f.eval(m, e.at, -1)
	case ok && e.module != "":
		return f.imported(m, e.module, e.other)
	case ok:
		return f.named(m, e.local, len(m.c)-1)
	case m.whole >= 0:
		v := f.eval(m, m.whole, -1)
		if name == "*" || name == "default" {
			return v
		}
		return f.member(v, name)
	case name == "*" || name == "default":
		return value{kind: namespace, m: m}
	}
	for _, spec := range m.stars {
		if p := f.resolve(m.path, spec); p != "" {
			if next := f.load(p); next != nil {
				if v := f.export(next, name); v.kind != unknown {
					return v
				}
			}
		}
	}
	return value{}
}

// named is what a name means at a token.
func (f *finder) named(m *module, name string, at int) value {
	d, ok := m.lookup(name, at)
	if !ok {
		return value{}
	}
	var v value
	switch d.kind {
	case declValue:
		v = f.eval(m, d.at, -1)
	case declFunction:
		return value{kind: fnValue, fn: d.fn}
	case declClass:
		return value{kind: class, m: m, at: d.at}
	case declImport:
		return f.imported(m, d.module, d.name)
	case declParam:
		return value{kind: parameter, fn: d.fn, param: d.param, path: d.path}
	case declUnknown:
		return value{}
	}
	for _, n := range d.path {
		v = f.member(v, n)
	}
	if d.changed && !v.lasting() {
		return value{}
	}
	return v
}

// lasting says whether a value is still worth something when there can be
// another one in its place. A path is not: it would be a guess.
func (v value) lasting() bool {
	return v.kind != textValue && v.kind != list && v.kind != object
}

// eval is what the expression at a token is, up to another one, or all of it.
func (f *finder) eval(m *module, i, stop int) value {
	k := evalKey{m, i, stop}
	if v, ok := f.values[k]; ok {
		return v
	}
	if !f.work.spend(10) || f.busy[k] || f.depth > maxDepth {
		return value{}
	}
	f.busy[k] = true
	f.depth++
	v := f.expression(m, i, stop)
	f.depth--
	delete(f.busy, k)
	f.values[k] = v
	return v
}

func (f *finder) expression(m *module, i, stop int) value {
	if stop < 0 {
		stop = len(m.c)
	}
	start, created := i, false
	for m.isWord(i, "await", "new") {
		created = created || m.isWord(i, "new")
		i++
	}
	var v value
	t := m.c.Get(i)
	switch {
	case m.funcs[i] != nil:
		v = value{kind: fnValue, fn: m.funcs[i]}
		return v
	case t.Is("<") && m.match[i] > 0: // <T>(a: T) => ...
		return f.eval(m, m.match[i]+1, stop)
	case t.Is("(") && m.match[i] > 0:
		v = f.eval(m, i+1, m.match[i])
		i = m.match[i] + 1
	case t.Is("[") && m.match[i] > 0:
		return value{kind: list, m: m, at: i}
	case t.Is("{") && m.match[i] > 0:
		return value{kind: object, m: m, at: i}
	case t.Kind == js.Text || t.Is("`"):
		return value{kind: textValue, m: m, at: i}
	case t.Kind != js.Word:
		return value{}
	case t.Text == "class":
		return value{kind: class, m: m, at: i}
	case (t.Text == "require" || t.Text == "import") && m.c.Get(i+1).Is("(") && m.c.Get(i+2).Kind == js.Text && m.match[i+1] == i+3:
		v = f.imported(m, m.c[i+2].Text, "*")
		i += 4
	case t.Text == "this" && m.c.Get(i+1).Is(".") && m.isWord(i+2):
		if v = f.named(m, "this."+m.c[i+2].Text, i); v.kind == unknown {
			// One of its methods.
			if from, _ := m.class(i); from >= 0 {
				v = f.member(value{kind: instance, m: m, at: m.classes[from]}, m.c[i+2].Text)
			}
		}
		i += 3
	default:
		// a = b = value
		end := i + 1
		for m.c.Get(end).Is(".") && m.isWord(end+1) && f.work.spend(1) {
			end += 2
		}
		if m.c.Get(end).Is("=") && end < stop {
			return f.eval(m, end+1, stop)
		}
		v = f.named(m, t.Text, i)
		i++
	}
	for i < stop && f.work.spend(5) {
		switch t := m.c.Get(i); {
		case t.Is("!"):
			i++
		case t.Is(".", "?.") && m.isWord(i+1):
			v = f.member(v, m.c[i+1].Text)
			i += 2
		case t.Is("(") && m.match[i] > 0 && !t.First:
			v = f.call(v, m, i, created)
			created = false
			i = m.match[i] + 1
		case t.Is("[") && m.c.Get(i+1).Kind == js.Text && m.match[i] == i+2:
			v = f.member(v, m.c[i+1].Text)
			i += 3
		case t.Is("<") && m.match[i] > 0:
			i = m.match[i] + 1
		case t.Is("||", "??") && v.kind == unknown:
			if v = f.eval(m, i+1, stop); !v.lasting() {
				return value{}
			}
			return v
		case t.Is("+"):
			return value{kind: textValue, m: m, at: start}
		case t.Is("?", "=>"):
			return value{} // something else that is made with it
		default:
			return v
		}
	}
	return v
}

// member is what value.name is.
func (f *finder) member(v value, name string) value {
	switch v.kind {
	case external:
		if name != "default" {
			v.name += "." + name
		}
		return v
	case namespace:
		if name == "default" {
			if _, ok := v.m.exports[name]; !ok {
				return v
			}
		}
		return f.export(v.m, name)
	case object:
		return f.property(v, name)
	case instance, class:
		return f.method(v, name)
	case routerValue, routeValue:
		return value{kind: routerPart, r: v.r, name: name, texts: v.texts}
	case parameter:
		if slices.Contains(methods, name) || name == "use" || name == "route" {
			return value{kind: routerPart, r: f.router(paramKey(v), false), name: name}
		}
		v.path = append(slices.Clone(v.path), name)
		return v
	case fnValue:
		if name == "bind" {
			return value{kind: boundMethod, fn: v.fn}
		}
	default:
	}
	return value{}
}

func (f *finder) property(v value, name string) value {
	m := v.m
	for _, p := range m.items(v.at) {
		i := p[0]
		if m.c[i].Is("...") {
			if w := f.member(f.eval(m, i+1, p[1]), name); w.kind != unknown && w.kind != external {
				return w
			}
			continue
		}
		if m.isWord(i, "async", "get") && m.isWord(i+1) {
			i++
		}
		if k := m.c[i].Kind; k != js.Word && k != js.Text || m.c[i].Text != name {
			continue
		}
		switch next := m.c.Get(i + 1); {
		case next.Is(":"):
			return f.eval(m, i+2, p[1])
		case next.Is("("):
			if fn := m.funcs[i]; fn != nil {
				return value{kind: fnValue, fn: fn}
			}
		case i+1 == p[1]:
			return f.named(m, name, i)
		}
	}
	return value{}
}

// method is a method or a field of a class.
func (f *finder) method(v value, name string) value {
	m := v.m
	for open, at := range m.classes {
		if !f.work.spend(1) {
			break
		}
		if at != v.at {
			continue
		}
		f.work.spend(len(m.decls["this."+name]))
		for _, d := range m.decls["this."+name] {
			if d.from == open {
				return f.eval(m, d.at, -1)
			}
		}
		for i := open + 1; i < m.match[open] && f.work.spend(1); i++ {
			if m.isWord(i, name) && m.funcs[i] != nil && m.in[i] == open {
				return value{kind: fnValue, fn: m.funcs[i]}
			}
			if m.match[i] > i {
				i = m.match[i]
			}
		}
	}
	return value{}
}

// routerPackages return a router like the one of Express.
var routerPackages = []string{"express.Router", "express-promise-router"}

// call is what value(...) is, with its arguments at open.
func (f *finder) call(v value, m *module, open int, created bool) value {
	switch v.kind {
	case external:
		if v.name == "express" && !v.called {
			return value{kind: routerValue, r: f.router(evalKey{m, open, 0}, true)}
		}
		if slices.Contains(routerPackages, v.name) && !v.called {
			return value{kind: routerValue, r: f.router(evalKey{m, open, 0}, false)}
		}
		// A package that wraps a function of the code.
		if w, _ := f.wrapped(m, open, nil); w.kind == fnValue {
			return w
		}
		v.called = true
		return v
	case class:
		if created {
			v.kind = instance
			return v
		}
	case boundMethod:
		return value{kind: fnValue, fn: v.fn}
	case routerPart:
		if v.name == "route" {
			if args := m.items(open); len(args) == 1 && v.texts == nil {
				return value{kind: routeValue, r: v.r, texts: f.texts(m, args[0])}
			}
			return value{}
		}
		if v.texts != nil {
			return value{kind: routeValue, r: v.r, texts: v.texts}
		}
		return value{kind: routerValue, r: v.r} // app.get(...).post(...)
	case fnValue:
		out := f.returned(v.fn)
		if out.kind == parameter && out.fn == v.fn && len(out.path) == 0 {
			if args := m.items(open); out.param < len(args) {
				return f.eval(m, args[out.param][0], args[out.param][1])
			}
		}
		if out.kind == unknown || out.kind == fnValue || out.kind == external {
			if w, n := f.wrapped(m, open, v.fn); n >= 0 && (out.kind != fnValue || out.fn.passes(v.fn.param(n))) {
				return w
			}
		}
		return out
	default:
	}
	return value{}
}

// wrapped returns the function of the code that is an argument of a call, if
// what is called uses it, and which one.
func (f *finder) wrapped(m *module, open int, by *function) (value, int) {
	args := m.items(open)
	for n := len(args) - 1; n >= 0; n-- {
		v := f.eval(m, args[n][0], args[n][1])
		if v.kind != fnValue || by != nil && !by.uses(n) {
			continue
		}
		return v, n
	}
	return value{}, -1
}

// passes says whether a function gives its request to another one.
func (fn *function) passes(to string) bool {
	request := fn.param(0)
	for i := fn.from; to != "" && i < fn.to && fn.m.work.spend(1); i++ {
		c := fn.m.c
		if !fn.m.isWord(i, to) || c.Get(i-1).Is(".", "?.") {
			continue
		}
		if c.Get(i+1).Is(".") && fn.m.isWord(i+2, "apply", "call") ||
			c.Get(i+1).Is("(") && (c.Get(i+2).Is("...") || request != "" && fn.m.isWord(i+2, request) && c.Get(i+3).Is(",", ")")) {
			return true
		}
	}
	return false
}

// uses says whether the function does something with one of its parameters.
func (fn *function) uses(param int) bool {
	name := fn.param(param)
	for i := fn.from; name != "" && i < fn.to && fn.m.work.spend(1); i++ {
		if fn.m.isWord(i, name) && !fn.m.c.Get(i-1).Is(".", "?.") {
			return true
		}
	}
	return false
}

// param is the name of one of its parameters, or "" if it has none.
func (fn *function) param(n int) string {
	at := fn.paramAt(n)
	if at < 0 || !fn.m.isWord(at) {
		return ""
	}
	return fn.m.c[at].Text
}

func (fn *function) paramAt(n int) int {
	if fn.open == fn.end {
		if n == 0 {
			return fn.open
		}
		return -1
	}
	if ps := fn.m.items(fn.open); n < len(ps) {
		return ps[n][0]
	}
	return -1
}

// returned is what a function returns: the first thing that is known.
func (f *finder) returned(fn *function) value {
	if fn.expr {
		return f.eval(fn.m, fn.from, fn.to)
	}
	for i := fn.from; i < fn.to && f.work.spend(1); i++ {
		if g := fn.m.funcs[i]; g != nil && g != fn && g.to > i {
			i = max(i, g.to-1) // what it returns is its own
			continue
		}
		if fn.m.isWord(i, "return") && !fn.m.c.Get(i-1).Is(".") {
			if v := f.eval(fn.m, i+1, -1); v.kind != unknown {
				return v
			}
		}
	}
	return value{}
}

// text is a path, or the code of one that is not a fixed text.
type text struct {
	s      string
	fixed  bool
	places []Place
}

// texts are the paths of an argument, which can be a list.
func (f *finder) texts(m *module, arg [2]int) []text {
	from := arg[0]
	if v := f.eval(m, from, arg[1]); v.kind == list {
		var out []text
		for _, p := range v.m.items(v.at) {
			out = append(out, f.text(v.m, p[0], p[1], 0))
		}
		return out
	}
	return []text{f.text(m, from, arg[1], 0)}
}

// text reads 'a' + `b${c}`, where c can be a variable with a fixed text.
func (f *finder) text(m *module, from, to, depth int) text {
	raw := text{places: []Place{m.place(from, to)}}
	if from >= to {
		return raw
	}
	// Of a long one, enough to see that it is.
	first, last := m.c[from].Start, m.c[to-1].End
	raw.s = strings.Join(strings.Fields(string(m.src[first:min(last, first+2*MaxPath)])), " ")
	if depth > 10 || !f.work.spend(10) {
		return raw
	}
	out := text{fixed: true, places: raw.places}
	add := func(t text) bool {
		out.s += t.s
		out.places = append(out.places, t.places...)
		return t.fixed && len(out.s) <= MaxPath && len(out.places) <= maxPlaces
	}
	value := func(i, end int) bool {
		v := f.eval(m, i, end)
		return v.kind == textValue && (v.m != m || v.at != i) && add(f.text(v.m, v.at, v.m.after(v.at), depth+1))
	}
	for i := from; i < to; {
		end := i
		for end < to && !m.c[end].Is("+") && f.work.spend(1) {
			if m.match[end] > end {
				end = m.match[end]
			}
			end++
		}
		switch t := m.c[i]; {
		case t.Kind == js.Text && end == i+1:
			out.s += unescape(t.Text)
		case t.Is("`"):
			at := t.End
			for i++; ; i++ {
				if i >= to || m.c[i].Kind != js.Mark {
					return raw
				}
				out.s += unescape(string(m.src[at:m.c[i].Start]))
				if m.c[i].Is("`") {
					break
				}
				close := m.match[i]
				if !m.c[i].Is("${") || close < 0 || !value(i+1, close) {
					return raw
				}
				i, at = close, m.c[close].End
			}
			if i+1 != end {
				return raw
			}
		case !value(i, end):
			return raw
		}
		i = end + 1
	}
	if len(out.s) > MaxPath {
		return raw
	}
	return out
}

func unescape(s string) string {
	if !strings.Contains(s, `\`) {
		return s
	}
	var b strings.Builder
	for i := 0; i < len(s); i++ {
		if s[i] == '\\' && i+1 < len(s) {
			i++
		}
		b.WriteByte(s[i])
	}
	return b.String()
}
