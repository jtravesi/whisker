package js

import (
	"slices"
	"sort"
)

// cleaners are functions whose result cannot carry an attack: a parameter in
// one of them does not count, nor in a call that goes on with one of them, as
// in createHash("sha256").update(value).digest("hex").
var cleaners = []string{"Number", "parseInt", "parseFloat", "Boolean", "digest", "escape", "escapeId", "basename"}

// maxSpan is how far the end of a bracket or a statement is looked for, and
// MaxRange how much code is read for names, in tokens: the code is of whoever
// uploads it, and this has to end soon.
const (
	maxSpan  = 20000
	MaxRange = 2000
)

// Code is the tokens of a file.
type Code []Token

// At returns the index of the first token that starts at or after a place.
func (c Code) At(offset int) int {
	return sort.Search(len(c), func(i int) bool { return c[i].Start >= offset })
}

// Get returns a token, or an empty one outside the file.
func (c Code) Get(i int) Token {
	if i < 0 || i >= len(c) {
		return Token{}
	}
	return c[i]
}

// Pair returns the index of the token that closes the bracket at i, or -1.
func (c Code) Pair(i int) int {
	depth := 0
	for last := min(len(c), i+maxSpan); i < last; i++ {
		switch {
		case c[i].Is("(", "[", "{", "${"):
			depth++
		case c[i].Is(")", "]", "}"):
			if depth--; depth == 0 {
				return i
			}
		}
	}
	return -1
}

// Opening returns the index of the bracket that i is directly in, or -1.
func (c Code) Opening(i int) int {
	depth := 0
	for last := max(0, i-maxSpan); i > last; {
		i--
		switch {
		case c[i].Is(")", "]", "}"):
			depth++
		case c[i].Is("(", "[", "{", "${"):
			if depth == 0 {
				return i
			}
			depth--
		}
	}
	return -1
}

// Statement returns the index after the last token of the statement of i.
func (c Code) Statement(i int) int {
	depth := 0
	last := min(len(c), i+maxSpan)
	for first := i; i < last; i++ {
		t := c[i]
		if depth == 0 && i > first && t.First && t.Kind != Text && !Continues(t) && !Continues(c[i-1]) {
			return i
		}
		switch {
		case t.Is("(", "[", "{", "${"):
			depth++
		case t.Is(")", "]", "}"):
			if depth--; depth < 0 {
				return i
			}
		case depth == 0 && t.Is(";", ","):
			return i
		}
	}
	return last
}

// Continues: an expression with this mark at the end of a line, or at the
// start of the next one, goes on.
func Continues(t Token) bool {
	return t.Kind == Mark && !t.Is(")", "]", "}", "{", "[", "`", ";", "++", "--")
}

// assigns: what is before this mark gets a value.
func (t Token) Assigns() bool {
	return t.Kind == Mark && t.Text[len(t.Text)-1] == '=' && !t.Is("==", "===", "!=", "!==", "<=", ">=")
}

// Parts are those of an Express request whose values have a name, and the
// place of a parameter that each one is. An uploaded file, or the whole URL,
// does not have any.
var Parts = map[string]string{
	"query": "query", "body": "body", "params": "path", "headers": "header", "cookies": "cookie", "signedCookies": "cookie",
}

// Access is what is done with a value.
type Access int

const (
	Whole   Access = iota // nothing of it is chosen
	Named                 // one part, with a fixed name
	Unknown               // something else is done with it
)

// Access reads what follows a value: ".name", "?.name" or ["name"].
func (c Code) Access(i int) (string, Access) {
	if c.Get(i).Is("!") {
		i++ // "this is never null", in TypeScript
	}
	// With a type, in brackets: (req.body as Order).name
	if t := c.Get(i); t.Kind == Word && t.Text == "as" {
		end := i
		for end < len(c) && end < i+30 && !c[end].Is(")", ";", "=", "(") {
			end++
		}
		if c.Get(end).Is(")") && c.Get(end+1).Is(".", "?.", "[") {
			i = end + 1
		}
	}
	name := ""
	switch t := c.Get(i); {
	case t.Is(".", "?.") && c.Get(i+1).Kind == Word:
		name, i = c[i+1].Text, i+2
	case t.Is("?.") && c.Get(i+1).Is("["), t.Is("["):
		if t.Is("?.") {
			i++
		}
		if c.Get(i+1).Kind != Text || !c.Get(i+2).Is("]") {
			return "", Unknown
		}
		name, i = c[i+1].Text, i+3
	default:
		return "", Whole
	}
	if c.Get(i).Is("(") || c.Get(i).Is("?.") && c.Get(i+1).Is("(") {
		return "", Unknown // a function of the whole value
	}
	return name, Named
}

// Part is some code where names are looked for.
type Part struct {
	c        Code
	from, to int
	// clean are its tokens in a call that makes them safe, from the first one.
	clean []bool
	// own are the names that a function in it gives to its arguments: there,
	// they are not the variables outside.
	own map[string]bool
}

func (c Code) Part(from, to int) Part {
	p := Part{c: c, from: from, to: min(to, len(c), from+MaxRange), own: map[string]bool{}}
	p.clean = make([]bool, max(p.to-from, 0))
	for i := from; i < p.to; i++ {
		t := c[i]
		if t.Kind == Word && c.Get(i+1).Is("=>") {
			p.own[t.Text] = true
		}
		if !t.Is("(") {
			continue
		}
		end := c.Pair(i)
		f := c.Get(i - 1)
		safe := end < 0 || // too long to know
			f.Kind == Word && slices.Contains(cleaners, f.Text) || c.chain(end+1)
		switch {
		case end >= 0 && c.function(i, end):
			for j := i + 1; j < min(end, p.to); j++ {
				if c[j].Kind == Word {
					p.own[c[j].Text] = true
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
func (c Code) function(open, end int) bool {
	next := c.Get(end + 1)
	if next.Is("=>") || c.Get(open-1).Text == "function" || c.Get(open-2).Text == "function" {
		return true
	}
	if !next.Is(":") {
		return false
	}
	// With the type of its result, and not the ":" of a condition.
	for i := end + 2; i < min(end+30, len(c)) && !c[i].Is(";", ","); i++ {
		if c[i].Is("=>") {
			return true
		}
	}
	return false
}

// chain says whether one of the cleaners is called on what ends before i.
func (c Code) chain(i int) bool {
	for c.Get(i).Is(".", "?.") && c.Get(i+1).Kind == Word {
		if c.Get(i + 2).Is("(") {
			if slices.Contains(cleaners, c[i+1].Text) {
				return true
			}
			if i = c.Pair(i + 2); i < 0 {
				return true
			}
			i++
			continue
		}
		i += 2
	}
	return false
}

// Uses finds a value in the code: the names of the parts that are taken from
// it, and how many times it is used in another way. value is a name, or
// several with dots between them.
func (p Part) Uses(value ...string) (names []string, other int) {
	c := p.c
	if p.own[value[0]] {
		return nil, 0
	}
	for i := p.from; i < p.to; i++ {
		if p.clean[i-p.from] || c.Get(i-1).Is(".", "?.") || !c.Matches(i, value) {
			continue
		}
		end := i + 2*len(value) - 1
		if c.Get(end).Is(":") && c.Get(i-1).Is("{", ",") {
			continue // the name of a property
		}
		if name, a := c.Access(end); a == Named {
			names = append(names, name)
		} else {
			other++
		}
		i = end - 1
	}
	return names, other
}

// Changed says whether a variable gets another value between two places.
func (c Code) Changed(from, to int, name string) bool {
	for i := from; i < min(to, len(c)); i++ {
		if c[i].Kind == Word && c[i].Text == name && !c.Get(i-1).Is(".", "?.") && c.Get(i+1).Assigns() {
			return true
		}
	}
	return false
}

// Checked says whether a value is looked for in a list before a place, as in
// if (!allowed.includes(value)). The rules say when that makes it safe; here
// it is enough to not be sure.
func (c Code) Checked(before int, value ...string) bool {
	for i := max(0, before-maxSpan); i < before; i++ {
		if c.Matches(i, value) && c.Get(i-1).Is("(") && c.Get(i-2).Kind == Word && c.Get(i-3).Is(".", "?.") && c.Get(i+2*len(value)-1).Is(")", ",") {
			return true
		}
	}
	return false
}

func (c Code) Matches(i int, value []string) bool {
	for n, v := range value {
		if n > 0 && !c.Get(i+2*n-1).Is(".", "?.") {
			return false
		}
		if t := c.Get(i + 2*n); t.Kind != Word || t.Text != v {
			return false
		}
	}
	return true
}

// Key returns the property that gives its value to the variable at i, in the
// pattern that opens at open, as in { page: number = 1 }.
func (c Code) Key(open, i int) string {
	end := c.Pair(open)
	if end < 0 || i <= open || i >= end {
		return ""
	}
	for e := open + 1; e < end; {
		next := e
		for next < end && !c[next].Is(",") {
			if c[next].Is("(", "[", "{", "${") {
				p := c.Pair(next)
				if p < 0 {
					return ""
				}
				next = p
			}
			next++
		}
		if i >= e && i < next {
			if c[e].Kind == Word || c[e].Kind == Text {
				return c[e].Text
			}
			return "" // the rest of them, or one that is calculated
		}
		e = next + 1
	}
	return ""
}

// Locals are the variables of a pattern, each with its property.
func (c Code) Locals(open int) map[string]string {
	out := map[string]string{}
	end := c.Pair(open)
	if end-open > MaxRange {
		return nil
	}
	for i := open + 1; i < end; i++ {
		if c[i].Kind == Word && (c[i-1].Is("{", ",", ":") || i == open+1) && c.Get(i+1).Is(",", "}", "=") {
			if k := c.Key(open, i); k != "" {
				out[c[i].Text] = k
			}
		}
	}
	return out
}

// Declared returns the "=" that gives its value to the variable at i and, if
// it is taken from a pattern, where all of the pattern opens. They are -1
// when there is none.
func (c Code) Declared(i int) (open, equals int) {
	for at := i; ; {
		at = c.Opening(at)
		end := -1
		if at >= 0 && c[at].Is("{", "[") {
			end = c.Pair(at)
		}
		if end < 0 {
			break
		}
		next := c.Get(end + 1)
		if next.Is("=") {
			return at, end + 1
		}
		if next.Is(":") { // const { a }: { a: string } = ...
			if equals = c.nextEquals(end + 2); equals > 0 {
				return at, equals
			}
		}
		if !next.Is(",", "}", "]") {
			break
		}
	}
	return -1, c.nextEquals(i + 1)
}

func (c Code) nextEquals(i int) int {
	for last := min(len(c), i+MaxRange); i < last; i++ {
		switch {
		case c[i].Is("{", "(", "[", "${"):
			if i = c.Pair(i); i < 0 {
				return -1
			}
		case c[i].Is(";", "}", ")", "]"):
			return -1
		case c[i].Assigns():
			return i
		}
	}
	return -1
}
