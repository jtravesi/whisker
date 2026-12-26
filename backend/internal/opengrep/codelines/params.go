package codelines

import (
	"maps"
	"slices"
	"sort"
	"unicode"
	"unicode/utf8"
)

// Param is a parameter of the request that gets to a flaw.
type Param struct {
	Name string `json:"n"`
	// In is where it goes in the request: one of the values of places.
	In string `json:"in"`
}

const (
	// MaxParams is how many a result keeps.
	MaxParams = 10
	// MaxParamName is the longest name, in bytes.
	MaxParamName = 256
)

// places are the parts of an Express request whose values have a name. An
// uploaded file, or the whole URL, does not.
var places = map[string]string{
	"query": "query", "body": "body", "params": "path", "headers": "header", "cookies": "cookie", "signedCookies": "cookie",
}

// ValidParam says whether a parameter can be kept.
func ValidParam(p Param) bool {
	in := false
	for _, v := range places {
		in = in || v == p.In
	}
	return in && p.Name != "" && len(p.Name) <= MaxParamName && utf8.ValidString(p.Name) &&
		!slices.ContainsFunc([]rune(p.Name), unicode.IsControl)
}

// cleaners are functions whose result cannot carry an attack: a parameter in
// one of them does not count, nor in a call that goes on with one of them, as
// in createHash("sha256").update(value).digest("hex").
var cleaners = []string{"Number", "parseInt", "parseFloat", "Boolean", "digest", "escape", "escapeId", "basename"}

// maxSpan is how far the end of a bracket or a statement is looked for, and
// maxRange how much code is read for names, in tokens: the code is of whoever
// uploads it, and this has to end soon.
const (
	maxSpan  = 20000
	maxRange = 2000
)

// code is the tokens of a file.
type code []token

// at returns the index of the first token that starts at or after a place.
func (c code) at(offset int) int {
	return sort.Search(len(c), func(i int) bool { return c[i].start >= offset })
}

// get returns a token, or an empty one outside the file.
func (c code) get(i int) token {
	if i < 0 || i >= len(c) {
		return token{}
	}
	return c[i]
}

// pair returns the index of the token that closes the bracket at i, or -1.
func (c code) pair(i int) int {
	depth := 0
	for last := min(len(c), i+maxSpan); i < last; i++ {
		switch {
		case c[i].is("(", "[", "{", "${"):
			depth++
		case c[i].is(")", "]", "}"):
			if depth--; depth == 0 {
				return i
			}
		}
	}
	return -1
}

// opening returns the index of the bracket that i is directly in, or -1.
func (c code) opening(i int) int {
	depth := 0
	for last := max(0, i-maxSpan); i > last; {
		i--
		switch {
		case c[i].is(")", "]", "}"):
			depth++
		case c[i].is("(", "[", "{", "${"):
			if depth == 0 {
				return i
			}
			depth--
		}
	}
	return -1
}

// statement returns the index after the last token of the statement of i.
func (c code) statement(i int) int {
	depth := 0
	last := min(len(c), i+maxSpan)
	for first := i; i < last; i++ {
		t := c[i]
		if depth == 0 && i > first && t.line && t.kind != text && !continues(t) && !continues(c[i-1]) {
			return i
		}
		switch {
		case t.is("(", "[", "{", "${"):
			depth++
		case t.is(")", "]", "}"):
			if depth--; depth < 0 {
				return i
			}
		case depth == 0 && t.is(";", ","):
			return i
		}
	}
	return last
}

// continues: an expression with this mark at the end of a line, or at the
// start of the next one, goes on.
func continues(t token) bool {
	return t.kind == mark && !t.is(")", "]", "}", "{", "[", "`", ";", "++", "--")
}

// assigns: what is before this mark gets a value.
func (t token) assigns() bool {
	return t.kind == mark && t.text[len(t.text)-1] == '=' && !t.is("==", "===", "!=", "!==", "<=", ">=")
}

type access int

const (
	whole   access = iota // nothing of it is chosen
	named                 // one part, with a fixed name
	unknown               // something else is done with it
)

// access reads what follows a value: ".name", "?.name" or ["name"].
func (c code) access(i int) (string, access) {
	if c.get(i).is("!") {
		i++ // "this is never null", in TypeScript
	}
	// With a type, in brackets: (req.body as Order).name
	if t := c.get(i); t.kind == word && t.text == "as" {
		end := i
		for end < len(c) && end < i+30 && !c[end].is(")", ";", "=", "(") {
			end++
		}
		if c.get(end).is(")") && c.get(end+1).is(".", "?.", "[") {
			i = end + 1
		}
	}
	name := ""
	switch t := c.get(i); {
	case t.is(".", "?.") && c.get(i+1).kind == word:
		name, i = c[i+1].text, i+2
	case t.is("?.") && c.get(i+1).is("["), t.is("["):
		if t.is("?.") {
			i++
		}
		if c.get(i+1).kind != text || !c.get(i+2).is("]") {
			return "", unknown
		}
		name, i = c[i+1].text, i+3
	default:
		return "", whole
	}
	if c.get(i).is("(") || c.get(i).is("?.") && c.get(i+1).is("(") {
		return "", unknown // a function of the whole value
	}
	return name, named
}

// part is some code where names are looked for.
type part struct {
	c        code
	from, to int
	// clean are its tokens in a call that makes them safe, from the first one.
	clean []bool
	// own are the names that a function in it gives to its arguments: there,
	// they are not the variables outside.
	own map[string]bool
}

func (c code) part(from, to int) part {
	p := part{c: c, from: from, to: min(to, len(c), from+maxRange), own: map[string]bool{}}
	p.clean = make([]bool, max(p.to-from, 0))
	for i := from; i < p.to; i++ {
		t := c[i]
		if t.kind == word && c.get(i+1).is("=>") {
			p.own[t.text] = true
		}
		if !t.is("(") {
			continue
		}
		end := c.pair(i)
		f := c.get(i - 1)
		safe := end < 0 || // too long to know
			f.kind == word && slices.Contains(cleaners, f.text) || c.chain(end+1)
		switch {
		case end >= 0 && c.function(i, end):
			for j := i + 1; j < min(end, p.to); j++ {
				if c[j].kind == word {
					p.own[c[j].text] = true
				}
			}
			continue
		case !safe:
			continue
		}
		if end < 0 {
			end = p.to
		}
		for j := i; j < min(end, p.to); j++ {
			p.clean[j-from] = true
		}
	}
	return p
}

// function says whether some brackets have the arguments of a function that is
// written there.
func (c code) function(open, end int) bool {
	next := c.get(end + 1)
	if next.is("=>") || c.get(open-1).text == "function" || c.get(open-2).text == "function" {
		return true
	}
	if !next.is(":") {
		return false
	}
	// With the type of its result, and not the ":" of a condition.
	for i := end + 2; i < min(end+30, len(c)) && !c[i].is(";", ","); i++ {
		if c[i].is("=>") {
			return true
		}
	}
	return false
}

// chain says whether one of the cleaners is called on what ends before i.
func (c code) chain(i int) bool {
	for c.get(i).is(".", "?.") && c.get(i+1).kind == word {
		if c.get(i + 2).is("(") {
			if slices.Contains(cleaners, c[i+1].text) {
				return true
			}
			if i = c.pair(i + 2); i < 0 {
				return true
			}
			i++
			continue
		}
		i += 2
	}
	return false
}

// uses finds a value in the code: the names of the parts that are taken from
// it, and how many times it is used in another way. value is a name, or
// several with dots between them.
func (p part) uses(value ...string) (names []string, other int) {
	c := p.c
	if p.own[value[0]] {
		return nil, 0
	}
	for i := p.from; i < p.to; i++ {
		if p.clean[i-p.from] || c.get(i-1).is(".", "?.") || !c.matches(i, value) {
			continue
		}
		end := i + 2*len(value) - 1
		if c.get(end).is(":") && c.get(i-1).is("{", ",") {
			continue // the name of a property
		}
		if name, a := c.access(end); a == named {
			names = append(names, name)
		} else {
			other++
		}
		i = end - 1
	}
	return names, other
}

// changed says whether a variable gets another value between two places.
func (c code) changed(from, to int, name string) bool {
	for i := from; i < min(to, len(c)); i++ {
		if c[i].kind == word && c[i].text == name && !c.get(i-1).is(".", "?.") && c.get(i+1).assigns() {
			return true
		}
	}
	return false
}

// checked says whether a value is looked for in a list before a place, as in
// if (!allowed.includes(value)). The rules say when that makes it safe; here
// it is enough to not be sure.
func (c code) checked(before int, value ...string) bool {
	for i := max(0, before-maxSpan); i < before; i++ {
		if c.matches(i, value) && c.get(i-1).is("(") && c.get(i-2).kind == word && c.get(i-3).is(".", "?.") && c.get(i+2*len(value)-1).is(")", ",") {
			return true
		}
	}
	return false
}

func (c code) matches(i int, value []string) bool {
	for n, v := range value {
		if n > 0 && !c.get(i+2*n-1).is(".", "?.") {
			return false
		}
		if t := c.get(i + 2*n); t.kind != word || t.text != v {
			return false
		}
	}
	return true
}

// key returns the property that gives its value to the variable at i, in the
// pattern that opens at open, as in { page: number = 1 }.
func (c code) key(open, i int) string {
	end := c.pair(open)
	if end < 0 || i <= open || i >= end {
		return ""
	}
	for e := open + 1; e < end; {
		next := e
		for next < end && !c[next].is(",") {
			if c[next].is("(", "[", "{", "${") {
				p := c.pair(next)
				if p < 0 {
					return ""
				}
				next = p
			}
			next++
		}
		if i >= e && i < next {
			if c[e].kind == word || c[e].kind == text {
				return c[e].text
			}
			return "" // the rest of them, or one that is calculated
		}
		e = next + 1
	}
	return ""
}

// locals are the variables of a pattern, each with its property.
func (c code) locals(open int) map[string]string {
	out := map[string]string{}
	end := c.pair(open)
	if end-open > maxRange {
		return nil
	}
	for i := open + 1; i < end; i++ {
		if c[i].kind == word && (c[i-1].is("{", ",", ":") || i == open+1) && c.get(i+1).is(",", "}", "=") {
			if k := c.key(open, i); k != "" {
				out[c[i].text] = k
			}
		}
	}
	return out
}

// declared returns the "=" that gives its value to the variable at i and, if
// it is taken from a pattern, where all of the pattern opens. They are -1
// when there is none.
func (c code) declared(i int) (open, equals int) {
	for at := i; ; {
		at = c.opening(at)
		end := -1
		if at >= 0 && c[at].is("{", "[") {
			end = c.pair(at)
		}
		if end < 0 {
			break
		}
		next := c.get(end + 1)
		if next.is("=") {
			return at, end + 1
		}
		if next.is(":") { // const { a }: { a: string } = ...
			if equals = c.nextEquals(end + 2); equals > 0 {
				return at, equals
			}
		}
		if !next.is(",", "}", "]") {
			break
		}
	}
	return -1, c.nextEquals(i + 1)
}

func (c code) nextEquals(i int) int {
	for last := min(len(c), i+maxRange); i < last; i++ {
		switch {
		case c[i].is("{", "(", "[", "${"):
			if i = c.pair(i); i < 0 {
				return -1
			}
		case c[i].is(";", "}", ")", "]"):
			return -1
		case c[i].assigns():
			return i
		}
	}
	return -1
}

// finder looks for the parameters of one result.
type finder struct {
	c     code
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
func params(c code, trace []traceStep) []Param {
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
		f.sinkFrom, f.sinkTo = c.at(s.Start.Offset), c.at(s.End.Offset)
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
	from, to := c.at(source.Location.Start.Offset), c.at(source.Location.End.Offset)
	first := c.get(from)
	switch {
	case first.is("{"): // ({ query: { name } }, res) => ...
		if f.place = places[c.get(from-2).text]; f.place == "" || !c.get(from-1).is(":") {
			return false
		}
		return f.pattern(from, rest)
	case first.kind != word:
		return false
	case to-from == 1: // a part of the request that is taken from it
		part := first.text
		if c.get(from - 1).is(":") { // { query: filters }, in the arguments
			part = c.get(from - 2).text
		}
		if f.place = places[part]; f.place == "" {
			return false
		}
		name := from
		if c.get(to).is(":") && c.get(from-1).is("{", ",") { // const { query: filters } = req
			if name = to + 1; c.get(name).is("{") {
				return f.pattern(name, rest)
			}
		}
		return f.follow(name, rest)
	case !c.get(from+1).is(".", "?."):
		return false
	}
	part := c.get(from + 2).text
	if (part == "get" || part == "header") && c.get(from+3).is("(") {
		if c.get(from+4).kind != text || !c.get(from+5).is(")", ",") {
			return false
		}
		f.place = "header"
		f.add(f.place, c[from+4].text)
		return true
	}
	if f.place = places[part]; f.place == "" {
		return false
	}
	switch name, a := c.access(to); a {
	case named:
		f.add(f.place, name)
		return true
	case unknown:
		return false
	case whole:
	}
	// All of it goes to a variable, or to several.
	if len(rest) == 0 {
		return false
	}
	next := c.at(rest[0].Location.Start.Offset)
	open, equals := c.declared(next)
	if equals != from-1 || next >= from {
		return false
	}
	if open >= 0 {
		return c[open].is("{") && f.pattern(open, rest)
	}
	return f.follow(next, rest)
}

// pattern takes the name of the first step, which is a variable of a pattern.
func (f *finder) pattern(open int, rest []traceStep) bool {
	if len(rest) == 0 {
		return false
	}
	k := f.c.key(open, f.c.at(rest[0].Location.Start.Offset))
	if k == "" {
		return false
	}
	f.add(f.place, k)
	f.siblings = f.c.locals(open)
	if f.since = f.c.pair(open) + 1; f.c.get(f.since).is("=") {
		f.since++
	}
	return true
}

// follow looks for the name in what is done with the variable at i, which has
// a whole part of the request.
func (f *finder) follow(i int, rest []traceStep) bool {
	c := f.c
	for {
		f.alias, f.since = c.get(i).text, i+2
		for len(rest) > 0 && c.at(rest[0].Location.Start.Offset) == i {
			rest = rest[1:]
		}
		if len(rest) == 0 || c.get(i).kind != word {
			return false
		}
		step := rest[0]
		from, to := c.at(step.Location.Start.Offset), c.at(step.Location.End.Offset)
		switch step.Kind {
		case kindSink:
		case kindThrough:
			// const { name } = alias
			to = c.statement(from)
			if open, equals := c.declared(from); equals > 0 {
				if open >= 0 {
					if !c[open].is("{") || !c.matches(equals+1, []string{f.alias}) || c.changed(f.since, equals, f.alias) {
						return false
					}
					name, a := c.access(equals + 2)
					switch a {
					case named:
						f.add(f.place, name)
						return true
					case whole:
						return f.pattern(open, rest)
					case unknown:
					}
					return false
				}
				from = equals + 1
				to = c.statement(from)
			}
			if from < to && c.matches(from, []string{f.alias}) {
				if _, a := c.access(from + 1); a == whole && !c.changed(f.since, from, f.alias) && (from+1 == to || c[from+1].is("||", "??") || c[from+1].text == "as") {
					i = c.at(step.Location.Start.Offset) // one more name for it
					continue
				}
			}
		default: // a call: its arguments
			for to < len(c) && !c[to].is("(") {
				to++
			}
			from = to
			to = c.pair(from)
		}
		if to-from > maxRange || c.changed(f.since, to, f.alias) {
			return false
		}
		names, other := c.part(from, to).uses(f.alias)
		names = slices.DeleteFunc(names, func(n string) bool { return c.checked(from, f.alias, n) })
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
	sink := c.part(f.sinkFrom, f.sinkTo)
	for _, request := range []string{"req", "request"} {
		for _, from := range []string{"query", "body", "params", "headers", "cookies", "signedCookies"} {
			names, _ := sink.uses(request, from)
			for _, n := range names {
				if !c.checked(f.sinkFrom, request, from, n) {
					f.add(places[from], n)
				}
			}
		}
	}
	if f.alias != "" && !c.changed(f.since, f.sinkTo, f.alias) {
		names, _ := sink.uses(f.alias)
		for _, n := range names {
			if !c.checked(f.sinkFrom, f.alias, n) {
				f.add(f.place, n)
			}
		}
	}
	for _, local := range slices.Sorted(maps.Keys(f.siblings)) {
		names, other := sink.uses(local)
		if len(names)+other > 0 && !c.changed(f.since, f.sinkTo, local) && !c.checked(f.sinkFrom, local) {
			f.add(f.place, f.siblings[local])
		}
	}
}
