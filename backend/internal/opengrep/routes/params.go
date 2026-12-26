package routes

import (
	"slices"

	"github.com/jtravesi/whisker/backend/internal/opengrep/js"
)

// reads are the parameters that a function takes from its request: the ones
// that it names.
func (f *finder) reads(fn *function) []Param {
	if ps, ok := f.params[fn]; ok {
		return ps
	}
	r := reader{m: fn.m, req: -1, whole: map[int]string{}}
	at := fn.paramAt(0)
	if fn.paramAt(3) >= 0 {
		at = fn.paramAt(1) // (error, req, res, next)
	}
	switch {
	case at < 0:
	case fn.m.isWord(at):
		r.req = at
	case fn.m.c[at].Is("{") && fn.m.match[at] > 0:
		r.leaves(fn.m.pattern(at, nil, 0))
	}
	// Twice: a variable can be used in a function that is before it.
	for range 2 {
		for i := fn.from; i < fn.to && len(r.found) < maxParams && f.work.spend(1); i++ {
			r.token(i)
		}
	}
	f.params[fn] = r.found
	return r.found
}

type reader struct {
	m *module
	// req is where the request gets its name, or -1.
	req int
	// whole are the variables that have a whole part of the request, by where
	// they are declared.
	whole map[int]string
	found []Param
}

func (r *reader) add(name, in string) {
	if p := (Param{name, in}); name != "" && len(name) <= 256 && !slices.Contains(r.found, p) {
		r.found = append(r.found, p)
	}
}

// leaves are the variables of a pattern of the request.
func (r *reader) leaves(ls []leaf) {
	for _, l := range ls {
		switch in := js.Parts[l.path[0]]; {
		case in == "":
		case len(l.path) == 1:
			r.whole[l.tok] = in
		default:
			r.add(l.path[1], in)
		}
	}
}

func (r *reader) token(i int) {
	m := r.m
	if m.c[i].Kind != js.Word || m.c.Get(i-1).Is(".", "?.") {
		return
	}
	d, ok := m.lookup(m.c[i].Text, i)
	if !ok || d.tok == i || d.tok < 0 {
		return
	}
	equals := i - 1
	for m.c.Get(equals).Is("(") { // (req.body as User)
		equals--
	}
	in, end := r.whole[d.tok], i+1
	if d.tok == r.req {
		if m.c.Get(equals).Is("=") && !m.c.Get(i+1).Is(".", "?.", "[") {
			if open := r.pattern(equals); open >= 0 {
				r.leaves(m.pattern(open, nil, 0))
			}
			return
		}
		if !m.c.Get(i+1).Is(".", "?.") {
			return
		}
		if m.isWord(i+2, "get", "header", "param") && m.c.Get(i+3).Is("(") && m.c.Get(i+4).Kind == js.Text && m.c.Get(i+5).Is(")", ",") {
			in = "header"
			if m.c[i+2].Text == "param" {
				in = "path"
			}
			r.add(m.c[i+4].Text, in)
			return
		}
		in, end = js.Parts[m.c.Get(i+2).Text], i+3
	}
	if in == "" {
		return
	}
	switch name, a := m.c.Access(end); a {
	case js.Named:
		r.add(name, in)
	case js.Whole:
		if !m.c.Get(equals).Is("=") {
			return
		}
		if open := r.pattern(equals); open >= 0 {
			for _, l := range m.pattern(open, nil, 0) {
				r.add(l.path[0], in)
			}
			return
		}
		// const b = req.body, maybe with its type, or b = req.body
		for j := equals - 1; j >= 0 && j > equals-20 && !m.c[j].Is(";", ",", "(", ")", "}"); j-- {
			if m.isWord(j) && (m.c[j+1].Is(":") || j == equals-1 && !m.c.Get(j-1).Is(":", ".", "|", "&")) {
				if d, ok := m.lookup(m.c[j].Text, i); ok && d.tok >= 0 {
					r.whole[d.tok] = in
				}
				return
			}
		}
	case js.Unknown:
	}
}

// pattern is where the pattern before a "=" opens, or -1.
func (r *reader) pattern(equals int) int {
	m := r.m
	for j := equals - 1; j > 0 && j > equals-60; j-- {
		if m.c[j].Is("}") && m.match[j] >= 0 {
			if j = m.match[j]; m.isWord(j-1, "const", "let", "var") || m.c.Get(j-1).Is(",", "(") {
				return j
			}
			continue
		}
		if m.c[j].Is(";", ",", "(", ")") || m.isWord(j, "const", "let", "var") {
			return -1
		}
	}
	return -1
}
