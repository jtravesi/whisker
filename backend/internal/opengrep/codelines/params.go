package codelines

import (
	"maps"
	"slices"
	"unicode"
	"unicode/utf8"

	"github.com/jtravesi/whisker/backend/internal/opengrep/js"
)

// Param is a parameter of the request that gets to a flaw.
type Param struct {
	Name string `json:"n"`
	// In is where it goes in the request: one of the values of js.Parts.
	In string `json:"in"`
}

const (
	// MaxParams is how many a result keeps.
	MaxParams = 10
	// MaxParamName is the longest name, in bytes.
	MaxParamName = 256
)

// ValidParam says whether a parameter can be kept.
func ValidParam(p Param) bool {
	in := false
	for _, v := range js.Parts {
		in = in || v == p.In
	}
	return in && p.Name != "" && len(p.Name) <= MaxParamName && utf8.ValidString(p.Name) &&
		!slices.ContainsFunc([]rune(p.Name), unicode.IsControl)
}

// finder looks for the parameters of one result.
type finder struct {
	c     js.Code
	place string // where the value enters
	// sink is the code that does harm, if it is in the same function.
	sinkFrom, sinkTo int
	found            []Param
	// alias and siblings are the variables with the whole part of the
	// request, and those that were taken from it at once with their names.
	// They have it since the token of that number.
	alias    string
	siblings map[string]string
	since    int
}

func (f *finder) add(in string, names ...string) {
	for _, n := range names {
		p := Param{Name: n, In: in}
		if ValidParam(p) && !slices.Contains(f.found, p) && len(f.found) < MaxParams {
			f.found = append(f.found, p)
		}
	}
}

// params returns the parameters that a trace starts with, and the others that
// are in the same dangerous call. Without the name of the first one there is
// none: a wrong one would be worse. c is the file where the value enters.
func params(c js.Code, trace []traceStep) []Param {
	if len(trace) == 0 || len(c) == 0 {
		return nil
	}
	source := trace[0]
	rest := trace[1:]
	for i, s := range rest {
		if s.Location.Path != source.Location.Path || s.Kind == kindParameter || s.Kind == kindReturn {
			rest = rest[:i] // another function: names mean something else there
			break
		}
	}
	f := &finder{c: c}
	if len(rest) > 0 && rest[len(rest)-1].Kind == kindSink {
		s := rest[len(rest)-1].Location
		f.sinkFrom, f.sinkTo = c.At(s.Start.Offset), c.At(s.End.Offset)
	}
	if !f.source(source, rest) || len(f.found) == 0 {
		return nil
	}
	f.others()
	return f.found
}

// source finds the name of the value that enters. It says whether it is sure.
func (f *finder) source(source traceStep, rest []traceStep) bool {
	c := f.c
	from, to := c.At(source.Location.Start.Offset), c.At(source.Location.End.Offset)
	first := c.Get(from)
	switch {
	case first.Is("{"): // ({ query: { name } }, res) => ...
		if f.place = js.Parts[c.Get(from-2).Text]; f.place == "" || !c.Get(from-1).Is(":") {
			return false
		}
		return f.pattern(from, rest)
	case first.Kind != js.Word:
		return false
	case to-from == 1: // a part of the request that is taken from it
		part := first.Text
		if c.Get(from - 1).Is(":") { // { query: filters }, in the arguments
			part = c.Get(from - 2).Text
		}
		if f.place = js.Parts[part]; f.place == "" {
			return false
		}
		name := from
		if c.Get(to).Is(":") && c.Get(from-1).Is("{", ",") { // const { query: filters } = req
			if name = to + 1; c.Get(name).Is("{") {
				return f.pattern(name, rest)
			}
		}
		return f.follow(name, rest)
	case !c.Get(from+1).Is(".", "?."):
		return false
	}
	part := c.Get(from + 2).Text
	if (part == "get" || part == "header") && c.Get(from+3).Is("(") {
		if c.Get(from+4).Kind != js.Text || !c.Get(from+5).Is(")", ",") {
			return false
		}
		f.place = "header"
		f.add(f.place, c[from+4].Text)
		return true
	}
	if f.place = js.Parts[part]; f.place == "" {
		return false
	}
	switch name, a := c.Access(to); a {
	case js.Named:
		f.add(f.place, name)
		return true
	case js.Unknown:
		return false
	case js.Whole:
	}
	// All of it goes to a variable, or to several.
	if len(rest) == 0 {
		return false
	}
	next := c.At(rest[0].Location.Start.Offset)
	open, equals := c.Declared(next)
	if equals != from-1 || next >= from {
		return false
	}
	if open >= 0 {
		return c[open].Is("{") && f.pattern(open, rest)
	}
	return f.follow(next, rest)
}

// pattern takes the name of the first step, which is a variable of a pattern.
func (f *finder) pattern(open int, rest []traceStep) bool {
	if len(rest) == 0 {
		return false
	}
	k := f.c.Key(open, f.c.At(rest[0].Location.Start.Offset))
	if k == "" {
		return false
	}
	f.add(f.place, k)
	f.siblings = f.c.Locals(open)
	if f.since = f.c.Pair(open) + 1; f.c.Get(f.since).Is("=") {
		f.since++
	}
	return true
}

// follow looks for the name in what is done with the variable at i, which has
// a whole part of the request.
func (f *finder) follow(i int, rest []traceStep) bool {
	c := f.c
	for {
		f.alias, f.since = c.Get(i).Text, i+2
		for len(rest) > 0 && c.At(rest[0].Location.Start.Offset) == i {
			rest = rest[1:]
		}
		if len(rest) == 0 || c.Get(i).Kind != js.Word {
			return false
		}
		step := rest[0]
		from, to := c.At(step.Location.Start.Offset), c.At(step.Location.End.Offset)
		switch step.Kind {
		case kindSink:
		case kindThrough:
			// const { name } = alias
			to = c.Statement(from)
			if open, equals := c.Declared(from); equals > 0 {
				if open >= 0 {
					if !c[open].Is("{") || !c.Matches(equals+1, []string{f.alias}) || c.Changed(f.since, equals, f.alias) {
						return false
					}
					name, a := c.Access(equals + 2)
					switch a {
					case js.Named:
						f.add(f.place, name)
						return true
					case js.Whole:
						return f.pattern(open, rest)
					case js.Unknown:
					}
					return false
				}
				from = equals + 1
				to = c.Statement(from)
			}
			if from < to && c.Matches(from, []string{f.alias}) {
				if _, a := c.Access(from + 1); a == js.Whole && !c.Changed(f.since, from, f.alias) && (from+1 == to || c[from+1].Is("||", "??") || c[from+1].Text == "as") {
					i = c.At(step.Location.Start.Offset) // one more name for it
					continue
				}
			}
		default: // a call: its arguments
			for to < len(c) && !c[to].Is("(") {
				to++
			}
			from = to
			to = c.Pair(from)
		}
		if to-from > js.MaxRange || c.Changed(f.since, to, f.alias) {
			return false
		}
		names, other := c.Part(from, to).Uses(f.alias)
		names = slices.DeleteFunc(names, func(n string) bool { return c.Checked(from, f.alias, n) })
		if len(names) == 0 || other > 0 {
			return false
		}
		f.add(f.place, names...)
		return true
	}
}

// others adds the parameters that are in the dangerous call too.
func (f *finder) others() {
	if f.sinkTo <= f.sinkFrom {
		return
	}
	c := f.c
	sink := c.Part(f.sinkFrom, f.sinkTo)
	for _, request := range []string{"req", "request"} {
		for _, from := range []string{"query", "body", "params", "headers", "cookies", "signedCookies"} {
			names, _ := sink.Uses(request, from)
			for _, n := range names {
				if !c.Checked(f.sinkFrom, request, from, n) {
					f.add(js.Parts[from], n)
				}
			}
		}
	}
	if f.alias != "" && !c.Changed(f.since, f.sinkTo, f.alias) {
		names, _ := sink.Uses(f.alias)
		for _, n := range names {
			if !c.Checked(f.sinkFrom, f.alias, n) {
				f.add(f.place, n)
			}
		}
	}
	for _, local := range slices.Sorted(maps.Keys(f.siblings)) {
		names, other := sink.Uses(local)
		if len(names)+other > 0 && !c.Changed(f.since, f.sinkTo, local) && !c.Checked(f.sinkFrom, local) {
			f.add(f.place, f.siblings[local])
		}
	}
}
