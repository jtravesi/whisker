package routes

import (
	"bytes"
	"path"
	"slices"
	"sort"

	"github.com/jtravesi/whisker/backend/internal/opengrep/js"
)

// module is a file of the code, with what its names mean.
type module struct {
	path string
	// order is its place in the list of files.
	order int
	src   []byte
	work  *budget
	c     js.Code
	// match is the other end of each bracket, and in, the bracket that each
	// token is directly in. They are -1 where there is none.
	match, in []int
	lines     []int // where each line starts
	decls     map[string][]decl
	// funcs are by the token where they start, and by the one before it when
	// it is "async".
	funcs map[int]*function
	// bodies are the brackets of their code.
	bodies  map[int]bool
	classes map[int]int // from the bracket of the body to the word "class"
	// exports are by name. whole is what module.exports gets, or -1.
	exports map[string]export
	stars   []string
	whole   int
}

// function is one that is written in the code.
type function struct {
	m     *module
	start int
	// params are between open and end, or it is the only token at open.
	open, end int
	// The body, without its brackets. Of expr it is only a value.
	from, to int
	expr     bool
}

// decl is what gives a meaning to a name, in the code from one token to
// another.
type decl struct {
	from, to int
	// tok is where the name is, or -1.
	tok  int
	kind declKind
	// changed: it gets another value later.
	changed bool
	at      int // of its value, or -1
	fn      *function
	param   int
	// path goes from the value to the name, in a pattern.
	path []string
	// module and name are what an import takes.
	module, name string
}

type declKind int

const (
	declUnknown declKind = iota
	declValue
	declFunction
	declClass
	declParam
	declImport
)

// export is a value at a token, a name of the module, or one of another.
type export struct {
	at            int
	local         string
	module, other string
}

func parse(file string, order int, src []byte, c js.Code, work *budget) *module {
	m := &module{
		path: file, order: order, src: src, work: work, c: c, decls: map[string][]decl{},
		funcs: map[int]*function{}, bodies: map[int]bool{}, classes: map[int]int{}, exports: map[string]export{}, whole: -1,
	}
	m.lines = []int{0}
	for at := 0; ; {
		n := bytes.IndexByte(src[at:], '\n')
		if n < 0 {
			break
		}
		at += n + 1
		m.lines = append(m.lines, at)
	}
	m.brackets()
	m.findClasses()
	m.findFunctions()
	m.findNames()
	return m
}

// line is the number of the line of a token.
func (m *module) line(i int) int64 { return m.lineAt(m.c.Get(i).Start) }

func (m *module) lineAt(offset int) int64 {
	return int64(sort.SearchInts(m.lines, offset+1))
}

func (m *module) brackets() {
	m.match, m.in = make([]int, len(m.c)), make([]int, len(m.c))
	var open []int
	for i, t := range m.c {
		m.match[i], m.in[i] = -1, -1
		if t.Is(")", "]", "}") {
			for k := len(open) - 1; k >= 0 && m.work.spend(1); k-- {
				o := m.c[open[k]].Text
				if t.Text == ")" && o == "(" || t.Text == "]" && o == "[" || t.Text == "}" && (o == "{" || o == "${") {
					m.match[i], m.match[open[k]] = open[k], i
					open = open[:k]
					break
				}
			}
		}
		if len(open) > 0 {
			m.in[i] = open[len(open)-1]
		}
		if t.Is("(", "[", "{", "${") {
			open = append(open, i)
		}
	}
	if !typed[path.Ext(m.path)] {
		return
	}
	for i := range m.c {
		if end := m.generic(i); end > 0 {
			m.match[i] = end
			if m.match[end] < 0 { // of >>, the outer one
				m.match[end] = i
			}
		}
	}
}

// typed are the files with types.
var typed = map[string]bool{".ts": true, ".tsx": true, ".mts": true, ".cts": true}

// maxGeneric is how long some type arguments can be, in tokens.
const maxGeneric = 300

// generic returns where the type arguments that open at a token end, or -1 if
// it is not that. As in TypeScript, what follows them says which one it is.
func (m *module) generic(open int) int {
	if !m.c[open].Is("<") {
		return -1
	}
	depth := 0
	for i := open; i < len(m.c) && i < open+maxGeneric && m.work.spend(1); i++ {
		switch t := m.c[i]; {
		case t.Is("<"):
			depth++
		case t.Is(">", ">>", ">>>"):
			if depth -= len(t.Text); depth > 0 {
				continue
			}
			next := m.c.Get(i + 1)
			if next.First || i+1 >= len(m.c) || next.Is("(", ")", ",", "=", "{", "}", ";", "|", "&", "[", "]", "=>", ">", ">>", ":", "`") {
				return i
			}
			return -1
		case m.match[i] > i:
			i = m.match[i]
		case t.Kind == js.Word || t.Kind == js.Text || t.Is(",", ".", "|", "&", "?", ":", "=>", "="):
		default:
			return -1
		}
	}
	return -1
}

// before is the token before some type arguments that end at a token, or the
// same one if there are none.
func (m *module) before(i int) int {
	if m.c.Get(i).Is(">", ">>", ">>>") && m.match[i] >= 0 {
		return m.match[i] - 1
	}
	return i
}

// scope is the block that a token is in, as the tokens from one to another.
func (m *module) scope(i int) (from, to int) {
	for i = m.in[i]; i >= 0 && m.work.spend(1); i = m.in[i] {
		if m.c[i].Is("{") && m.match[i] >= 0 {
			return i, m.match[i]
		}
	}
	return -1, len(m.c)
}

// after returns the token after a value that starts at i: what separates it
// from the next one, or what starts the next statement.
func (m *module) after(i int) int {
	for first := i; i < len(m.c) && m.work.spend(1); i++ {
		t := m.c[i]
		if i > first && t.First && t.Kind != js.Text && !js.Continues(t) && !js.Continues(m.c[i-1]) {
			return i
		}
		if t.Is(",", ";", ")", "]", "}") {
			return i
		}
		if m.match[i] > i {
			i = m.match[i]
		}
	}
	return len(m.c)
}

// items are the values between the bracket at open and its end, separated by
// commas, each from one token to another.
func (m *module) items(open int) [][2]int {
	end := m.match[open]
	var out [][2]int
	from := open + 1
	for i := from; i < end && m.work.spend(1); i++ {
		if m.match[i] > i {
			i = m.match[i]
			continue
		}
		if m.c[i].Is(",") {
			out = append(out, [2]int{from, i})
			from = i + 1
		}
	}
	if from < end {
		out = append(out, [2]int{from, end})
	}
	return out
}

func (m *module) isWord(i int, words ...string) bool {
	t := m.c.Get(i)
	return t.Kind == js.Word && (len(words) == 0 || slices.Contains(words, t.Text))
}

func (m *module) findClasses() {
	for i := range m.c {
		if !m.isWord(i, "class") || m.c.Get(i-1).Is(".", "?.") || m.c.Get(i+1).Is(":", "=", ",") {
			continue
		}
		for j := i + 1; j < len(m.c) && j < i+60 && !m.c[j].Is(";", ")", "}"); j++ {
			if m.c[j].Is("{") {
				if m.match[j] > 0 {
					m.classes[j] = i
				}
				break
			}
		}
	}
}

// notMethods are followed by brackets and a block, and are no methods.
var notMethods = []string{"if", "for", "while", "switch", "catch", "with", "return", "await"}

func (m *module) findFunctions() {
	add := func(start, open, end, body int) {
		f := &function{m: m, start: start, open: open, end: end}
		if b := m.c.Get(body); b.Is("{") && m.match[body] > 0 {
			f.from, f.to = body+1, m.match[body]
			m.bodies[body] = true
		} else {
			f.from, f.to, f.expr = body, m.after(body), true
		}
		if m.isWord(start-1, "async") {
			m.funcs[start-1] = f
		}
		m.funcs[start] = f
	}
	for i, t := range m.c {
		if m.work.over {
			return
		}
		if t.Kind == js.Word && m.c.Get(i+1).Is("=>") {
			add(i, i, i, i+2)
			continue
		}
		end := m.match[i]
		if !t.Is("(") || end < 0 {
			continue
		}
		body := m.body(end)
		if body < 0 {
			continue
		}
		start := i
		name := m.before(i - 1)
		switch {
		case m.c.Get(body - 1).Is("=>"):
		case m.isWord(name, "function"):
			start = name
		case m.isWord(name) && (m.isWord(name-1, "function") || m.c.Get(name-1).Is("*") && m.isWord(name-2, "function")):
			for start = name - 1; !m.isWord(start, "function"); {
				start--
			}
		case m.isWord(name) && !m.isWord(name, notMethods...) && m.in[i] >= 0 && m.c[m.in[i]].Is("{") && !m.c.Get(name-1).Is(".", "?.", "="):
			start = name
		default:
			continue
		}
		add(start, i, end, body)
	}
}

// body returns where the body of a function starts, given the end of its
// parameters, which may have the type of the result after them.
func (m *module) body(end int) int {
	i := end + 1
	switch t := m.c.Get(i); {
	case t.Is("=>"):
		return i + 1
	case t.Is("{"):
		return i
	case !t.Is(":"):
		return -1
	}
	for i++; i < len(m.c) && i < end+60; i++ {
		t := m.c[i]
		switch {
		case t.Is("=>"):
			return i + 1
		case t.Is("{") && !m.c[i-1].Is(":", "|", "&", "<", ","):
			return i
		case t.Is(";", ")", "]", "}", "=", "?"):
			return -1
		}
		if m.match[i] > i {
			i = m.match[i]
		}
	}
	return -1
}

func (m *module) declare(name string, d decl) { m.decls[name] = append(m.decls[name], d) }

// lookup returns what a name means at a token.
func (m *module) lookup(name string, at int) (decl, bool) {
	best, found := decl{}, false
	m.work.spend(len(m.decls[name]))
	for _, d := range m.decls[name] {
		if d.from < at && at < d.to && (!found || d.from >= best.from) {
			best, found = d, true
		}
	}
	return best, found
}

// leaf is a variable of a pattern, and the way to it.
type leaf struct {
	name string
	tok  int
	path []string
}

// pattern returns the variables of { a, b: c, d: { e } }.
func (m *module) pattern(open int, path []string, depth int) []leaf {
	var out []leaf
	if depth > 10 || !m.c[open].Is("{") {
		return nil
	}
	for _, p := range m.items(open) {
		i := p[0]
		if k := m.c.Get(i).Kind; k != js.Word && k != js.Text {
			continue // the rest of them, or a calculated one
		}
		way := append(slices.Clone(path), m.c[i].Text)
		if m.c.Get(i + 1).Is(":") {
			i += 2
			if m.c.Get(i).Is("{") && m.match[i] > 0 {
				out = append(out, m.pattern(i, way, depth+1)...)
				continue
			}
		}
		if m.isWord(i) && i < p[1] {
			out = append(out, leaf{m.c[i].Text, i, way})
		}
	}
	return out
}

func (m *module) findNames() {
	seen := map[*function]bool{}
	for _, f := range m.funcs {
		if seen[f] {
			continue
		}
		seen[f] = true
		if f.open == f.end {
			m.declare(m.c[f.open].Text, decl{from: f.open - 1, to: f.to, tok: f.open, kind: declParam, fn: f})
			continue
		}
		for n, p := range m.items(f.open) {
			i := p[0]
			field := false
			for m.isWord(i, "public", "private", "protected", "readonly") && m.isWord(i+1) {
				i++
				field = m.isWord(f.start, "constructor")
			}
			d := decl{from: f.open, to: f.to, tok: i, kind: declParam, fn: f, param: n}
			if field {
				this := d
				this.from, this.to = m.class(f.open)
				m.declare("this."+m.c[i].Text, this)
			}
			if m.isWord(i) {
				m.declare(m.c[i].Text, d)
			} else if m.c[i].Is("{") && m.match[i] > 0 {
				for _, l := range m.pattern(i, nil, 0) {
					d.path, d.tok = l.path, l.tok
					m.declare(l.name, d)
				}
			}
		}
	}
	var assigned []int
	for i := range m.c {
		if m.work.over {
			return
		}
		if m.c[i].Kind != js.Word || m.c.Get(i-1).Is(".", "?.") {
			continue
		}
		exported := m.isWord(i-1, "export") || m.isWord(i-2, "export") && m.isWord(i-1, "async", "default", "abstract")
		from, to := m.scope(i)
		switch m.c[i].Text {
		case "const", "let", "var":
			for m.c[i].Text == "var" && from >= 0 && !m.bodies[from] {
				from, to = m.scope(from) // it is of all the function
			}
			for _, name := range m.variables(i+1, from, to) {
				if exported {
					m.exports[name] = export{at: -1, local: name}
				}
			}
		case "function", "class":
			n := i + 1
			if m.c.Get(n).Is("*") {
				n++
			}
			d := decl{from: from, to: to, tok: n, kind: declClass, at: i}
			if m.c[i].Text == "function" {
				if d.kind, d.fn = declFunction, m.funcs[i]; d.fn == nil {
					continue
				}
			}
			if !m.isWord(n) || m.isWord(n, "extends") {
				continue
			}
			m.declare(m.c[n].Text, d)
			if exported && !m.isWord(i-1, "default") && !m.isWord(i-2, "default") {
				m.exports[m.c[n].Text] = export{at: -1, local: m.c[n].Text}
			}
		case "import":
			m.imports(i)
		case "export":
			m.exported(i)
		case "module", "exports":
			m.common(i)
		case "this":
			if m.c.Get(i+1).Is(".") && m.isWord(i+2) && m.c.Get(i+3).Is("=") {
				from, to := m.class(i)
				m.declare("this."+m.c[i+2].Text, decl{from: from, to: to, tok: i + 2, kind: declValue, at: i + 4})
			}
		default:
			if in := m.in[i]; in >= 0 && m.c[in].Is("{") {
				if _, ok := m.classes[in]; ok { // a field
					if at := m.field(i); at > 0 {
						m.declare("this."+m.c[i].Text, decl{from: in, to: m.match[in], tok: i, kind: declValue, at: at})
					}
					continue
				}
			}
			if m.c.Get(i + 1).Assigns() {
				assigned = append(assigned, i)
			}
		}
	}
	for _, i := range assigned {
		m.assign(i)
	}
}

// class is the body of the class that a token is in, or all of the file.
func (m *module) class(i int) (from, to int) {
	for i = m.in[i]; i >= 0 && m.work.spend(1); i = m.in[i] {
		if _, ok := m.classes[i]; ok {
			return i, m.match[i]
		}
	}
	return -1, len(m.c)
}

// field is where the value of a field of a class starts, or -1.
func (m *module) field(i int) int {
	if m.c.Get(i + 1).Is("=") {
		return i + 2
	}
	if !m.c.Get(i + 1).Is(":") {
		return -1
	}
	for j := i + 2; j < len(m.c) && j < i+40 && !m.c[j].Is(";", "}", "("); j++ {
		if m.c[j].Is("=") {
			return j + 1
		}
		if m.match[j] > j {
			j = m.match[j]
		}
	}
	return -1
}

// assign gives its value to a variable that was declared without one. Of one
// that had it, it says that it changes.
func (m *module) assign(i int) {
	ds := m.decls[m.c[i].Text]
	if !m.work.spend(len(ds)) {
		return
	}
	best := -1
	for k, d := range ds {
		if d.tok == i {
			return // where it is declared
		}
		if d.from < i && i < d.to && (best < 0 || d.from >= ds[best].from) {
			best = k
		}
	}
	if best < 0 {
		return
	}
	if d := &ds[best]; d.kind == declUnknown && m.c[i+1].Is("=") {
		d.kind, d.at = declValue, i+2
	} else {
		d.changed = true
	}
}

// variables declares those of a const, let or var, and returns their names.
func (m *module) variables(i, from, to int) []string {
	var names []string
	for i < len(m.c) {
		// The end of a declaration without a value is not that of its type.
		end, equals := m.after(i), -1
		for j := i; j < end; j++ {
			if m.c[j].Is("=") {
				equals = j
				break
			}
			if m.match[j] > j {
				j = m.match[j]
			}
		}
		d := decl{from: from, to: to, tok: i, at: -1}
		if equals > 0 {
			d.kind, d.at = declValue, equals+1
		}
		if m.isWord(i) {
			names = append(names, m.c[i].Text)
			m.declare(m.c[i].Text, d)
		} else if m.c[i].Is("{") && m.match[i] > 0 {
			for _, l := range m.pattern(i, nil, 0) {
				d.path, d.tok = l.path, l.tok
				names = append(names, l.name)
				m.declare(l.name, d)
			}
		}
		if !m.c.Get(end).Is(",") {
			break
		}
		i = end + 1
	}
	return names
}

// source is the module of "from 'module'" at a token, or "".
func (m *module) source(i int) string {
	if m.isWord(i, "from") && m.c.Get(i+1).Kind == js.Text {
		return m.c[i+1].Text
	}
	return ""
}

// names are those between brackets, as in { a, b as c }, by the last one.
func (m *module) names(open int) map[string]string {
	out := map[string]string{}
	for _, p := range m.items(open) {
		i := p[0]
		if m.isWord(i, "type") && m.isWord(i+1) && !m.isWord(i+1, "as") {
			i++
		}
		if !m.isWord(i) {
			continue
		}
		name := m.c[i].Text
		if m.isWord(i+1, "as") && m.isWord(i+2) {
			name = m.c[i+2].Text
		}
		out[name] = m.c[i].Text
	}
	return out
}

func (m *module) imports(i int) {
	d := decl{from: -1, to: len(m.c), tok: -1, kind: declImport}
	found := map[string]string{}
	for i++; i < len(m.c); i++ {
		switch t := m.c[i]; {
		case m.source(i) != "":
			d.module = m.source(i)
			for local, name := range found {
				d.name = name
				m.declare(local, d)
			}
			return
		case t.Is("{") && m.match[i] > 0:
			for local, name := range m.names(i) {
				found[local] = name
			}
			i = m.match[i]
		case t.Is("*") && m.isWord(i+1, "as") && m.isWord(i+2):
			found[m.c[i+2].Text] = "*"
			i += 2
		case t.Is("=") && m.isWord(i+1, "require"): // import a = require('a')
			for local := range found {
				m.declare(local, decl{from: -1, to: len(m.c), tok: -1, kind: declValue, at: i + 1})
			}
			return
		case t.Kind == js.Word:
			found[t.Text] = "default"
		case !t.Is(","):
			return
		}
	}
}

func (m *module) exported(i int) {
	switch t := m.c.Get(i + 1); {
	case m.isWord(i+1, "default"):
		m.exports["default"] = export{at: i + 2}
	case t.Is("="):
		m.whole = i + 2
	case t.Is("*"):
		if from := m.source(i + 2); from != "" {
			m.stars = append(m.stars, from)
		} else if from := m.source(i + 4); from != "" && m.isWord(i+3) {
			m.exports[m.c[i+3].Text] = export{at: -1, module: from, other: "*"}
		}
	case t.Is("{") && m.match[i+1] > 0:
		from := m.source(m.match[i+1] + 1)
		for name, local := range m.names(i + 1) {
			if from != "" {
				m.exports[name] = export{at: -1, module: from, other: local}
			} else {
				m.exports[name] = export{at: -1, local: local}
			}
		}
	}
}

// common reads module.exports = x, module.exports.a = x and exports.a = x.
func (m *module) common(i int) {
	if m.c[i].Text == "module" {
		if !m.c.Get(i+1).Is(".") || !m.isWord(i+2, "exports") {
			return
		}
		if i += 2; m.c.Get(i + 1).Is("=") {
			m.whole = i + 2
			return
		}
	}
	if m.c.Get(i+1).Is(".") && m.isWord(i+2) && m.c.Get(i+3).Is("=") {
		m.exports[m.c[i+2].Text] = export{at: i + 4}
	}
}
