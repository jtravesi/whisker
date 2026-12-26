package codelines

import (
	"cmp"
	"regexp"
	"slices"
	"strings"
	"testing"
	"time"
)

// marked is code with the steps of a trace: <1 source|req.body> is the first
// one. It returns the code without the marks, and the trace.
func marked(t *testing.T, path, s string) (string, []traceStep) {
	t.Helper()
	open := regexp.MustCompile(`^<(\d) (\w+)\|`)
	type step struct {
		n string
		traceStep
	}
	var out strings.Builder
	var stack []int
	var steps []step
	for i := 0; i < len(s); {
		if m := open.FindStringSubmatch(s[i:]); m != nil {
			x := step{n: m[1]}
			x.Kind, x.Location.Path, x.Location.Start.Offset = m[2], path, out.Len()
			x.Location.Start.Line = int64(strings.Count(out.String(), "\n") + 1)
			stack = append(stack, len(steps))
			steps = append(steps, x)
			i += len(m[0])
			continue
		}
		if s[i] == '>' && len(stack) > 0 && !strings.HasPrefix(s[max(i-1, 0):], "=>") {
			x := &steps[stack[len(stack)-1]]
			x.Location.End.Offset = out.Len()
			x.Content = out.String()[x.Location.Start.Offset:]
			stack = stack[:len(stack)-1]
			i++
			continue
		}
		out.WriteByte(s[i])
		i++
	}
	slices.SortStableFunc(steps, func(a, b step) int { return cmp.Compare(a.n, b.n) })
	trace := make([]traceStep, len(steps))
	for i, x := range steps {
		trace[i] = x.traceStep
	}
	return out.String(), trace
}

func TestParams(t *testing.T) {
	for name, c := range map[string]struct {
		code string
		want string // name@place, with spaces between them
	}{
		"direct":                {"run(<2 sink|'a' + <1 source|req.query>.q>)", "q@query"},
		"quoted":                {"run(<2 sink|<1 source|req.query>['q']>)", "q@query"},
		"optional":              {"run(<2 sink|<1 source|req.query>?.q>)", "q@query"},
		"optional and quoted":   {"run(<2 sink|<1 source|req.query>?.[\"q\"]>)", "q@query"},
		"never null":            {"run(<2 sink|<1 source|req.query>!.q>)", "q@query"},
		"with a type":           {"run(<2 sink|(<1 source|req.body> as Order<Item[]>).id>)", "id@body"},
		"in a template":         {"run(<2 sink|`a ${<1 source|req.params>.id} b`>)", "id@path"},
		"cleaned after":         {"run(<2 sink|<1 source|req.query>.q.trim()>)", "q@query"},
		"a part of it":          {"run(<2 sink|<1 source|req.body>.user.name>)", "user@body"},
		"header":                {"run(<2 sink|<1 source|req.headers>['x-id']>)", "x-id@header"},
		"header by get":         {"run(<2 sink|<1 source|req.get('X-Id')>>)", "X-Id@header"},
		"header by a variable":  {"run(<2 sink|<1 source|req.get(name)>>)", ""},
		"cookie":                {"run(<2 sink|<1 source|req.signedCookies>.token>)", "token@cookie"},
		"an uploaded file":      {"run(<2 sink|<1 source|req.file>.originalname>)", ""},
		"the whole URL":         {"run(<2 sink|<1 source|req.url>>)", ""},
		"all of it":             {"run(<2 sink|<1 source|req.body>>)", ""},
		"a name by a variable":  {"run(<2 sink|<1 source|req.query>[name]>)", ""},
		"a function of all":     {"run(<2 sink|<1 source|req.body>.toString()>)", ""},
		"a variable":            {"const <2 through|q> = <1 source|req.query>.q\nrun(<3 sink|q>)", "q@query"},
		"taken from it":         {"const { <2 through|q> } = <1 source|req.query>\nrun(<3 sink|q>)", "q@query"},
		"with another name":     {"const { a, q: <2 through|text> } = <1 source|req.query>;\nrun(<3 sink|text>)", "q@query"},
		"with a value":          {"let { a = {}, 'x-q': <2 through|q> = '' } = <1 source|req.query>\nrun(<3 sink|q>)", "x-q@query"},
		"the rest of them":      {"const { a, ...<2 through|rest> } = <1 source|req.query>\nrun(<3 sink|rest.q>)", ""},
		"calculated":            {"const { [key]: <2 through|q> } = <1 source|req.query>\nrun(<3 sink|q>)", ""},
		"typed pattern":         {"const { <2 through|q> }: { q: string } = <1 source|req.query>\nrun(<3 sink|q>)", "q@query"},
		"another variable":      {"const <2 through|b> = <1 source|req.body>\nrun(<3 sink|b.name>)", "name@body"},
		"through two":           {"const <2 through|b> = <1 source|req.body> || {}\nconst <3 through|c> = b\nconst <4 through|n> = c.name\nrun(<5 sink|n>)", "name@body"},
		"two of a variable":     {"const <2 through|b> = <1 source|req.body>\nconst <3 through|n> = b.first +\n  b.last\nrun(<4 sink|n>)", "first@body last@body"},
		"pattern of a variable": {"const <2 through|b> = <1 source|req.body>\nconst { x: <3 through|n> } = b\nrun(<4 sink|n>)", "x@body"},
		"pattern of a part":     {"const <2 through|b> = <1 source|req.body>\nconst { <3 through|n> } = b.user\nrun(<4 sink|n>)", "user@body"},
		"not only a part":       {"const <2 through|b> = <1 source|req.body>\nconst <3 through|n> = f(b, b.name)\nrun(<4 sink|n>)", ""},
		"added to another":      {"const <2 through|b> = <1 source|req.body>\n<3 through|n> += b.name\nrun(<4 sink|n>)", "name@body"},
		"another line":          {"const <2 through|b> = <1 source|req.body>\nconst <3 through|n> = f()\nb.name\nrun(<4 sink|n>)", ""},
		"arguments":             {"({ <1 source|query> }, res) => { const <2 through|to> = query.to\nres.redirect(<3 sink|to>) }", "to@query"},
		"typed arguments":       {"({ <1 source|query> }: Request, res: Response) => {\n  const <2 through|to>: string = query.to as string\n  res.redirect(<3 sink|to>)\n}", "to@query"},
		"renamed argument":      {"({ query: <1 source|q> }, res) => { run(<2 sink|q.to>) }", "to@query"},
		"nested argument":       {"({ body: <1 source|{ id: <2 through|key> }> }, res) => { run(<3 sink|key>) }", "id@body"},
		"a part of the request": {"const { <1 source|params>: <2 through|p> } = req\nrun(<3 sink|p.id>)", "id@path"},
		"nested part":           {"const { <1 source|params>: { <2 through|id> } } = req\nrun(<3 sink|id>)", "id@path"},
		"kept name":             {"const { <1 source|params> } = req\nrun(<2 sink|params.id>)", "id@path"},
		"a file argument":       {"({ <1 source|file> }, res) => { run(<2 sink|file.name>) }", ""},
		"into a call":           {"const <2 through|b> = <1 source|req.body>\n<3 sink_in_call|find>(1, b.name)", "name@body"},
		"all into a call":       {"const <2 through|b> = <1 source|req.body>\n<3 sink_in_call|find>(b)", ""},
		"through a call":        {"const <3 through|n> = <2 through_call|clean>(<1 source|req.query>.q, 4)\nrun(<4 sink|n>)", "q@query"},
		"several in the call":   {"run(<2 sink|`${<1 source|req.body>.email || ''} ${hash(req.body.password)} ${req.query.x}`>)", "email@body x@query password@body"},
		"several, one cleaned":  {"run(<2 sink|<1 source|req.body>.a + Number(req.body.b) + db.escape(req.body.c)>)", "a@body"},
		"several of one":        {"const <2 through|b> = <1 source|req.body>\nconst { <3 through|x> } = b\nrun(<4 sink|x + b.y>)", "x@body y@body"},
		"taken at once":         {"const { email, password: <2 through|p>, other } = <1 source|req.body>\nrun(<3 sink|p + email>)", "password@body email@body"},
		"not in strings":        {"run(<2 sink|<1 source|req.body>.a + 'req.body.b' /* req.body.c */ + `req.body.d`>)", "a@body"},
		"not of others":         {"run(<2 sink|<1 source|req.body>.a + my.req.body.b>)", "a@body"},
		"a property":            {"const <2 through|b> = <1 source|req.body>\nrun(<3 sink|{ b: b.name }>)", "name@body"},
		"in a function called":  {"const <3 through|v> = <1 source|req.body>\n<4 parameter|v>.name", ""},
		"after a block":         {"if (!x) { return }\nconst <2 through|b> = <1 source|req.body>\nrun(<3 sink|b.name>)", "name@body"},
		"in a block":            {"if (x) {\n  const <2 through|b> = <1 source|req.body>\n  run(<3 sink|b.name>)\n}", "name@body"},
		"pattern in a block":    {"if (x) {\n  const { <2 through|b> } = <1 source|req.body>\n  run(<3 sink|b>)\n}", "b@body"},
		"inside a part":         {"const { user: { name: <2 through|n> } } = <1 source|req.body>\nrun(<3 sink|n>)", "user@body"},
		"typed variable":        {"const <2 through|b>: Record<string, { a: string }> = <1 source|req.body>\nrun(<3 sink|b.name>)", "name@body"},
		"typed length":          {"const { <2 through|q> }: { q: string } = <1 source|req.query>\nrun(<3 sink|q.length>)", "q@query"},
		"of a list":             {"const [<2 through|a>] = <1 source|req.body>\nrun(<3 sink|a.b>)", ""},
		"with a default":        {"const <2 through|b> = <1 source|req.body>\nconst { <3 through|n> = 1 } = b\nrun(<4 sink|n>)", "n@body"},
		"hashed":                {"run(<2 sink|<1 source|req.body>.email + createHash('md5').update(req.body.password).digest('hex')>)", "email@body"},
		"one of a list":         {"if (!['asc'].includes(req.query.order)) return\nrun(<2 sink|<1 source|req.query>.sort + req.query.order>)", "sort@query"},
		"one of a list, taken":  {"const { sort: <2 through|sort>, order } = <1 source|req.query>\nif (!all.has(order)) return\nrun(<3 sink|sort + order>)", "sort@query"},
		"one of a list, part":   {"const <2 through|q> = <1 source|req.query>\nif (!all.has(q.order)) return\nrun(<3 sink|q.sort + q.order>)", "sort@query"},
		"another value":         {"let <2 through|b> = <1 source|req.body>\nb = b.user\nrun(<3 sink|b.name>)", ""},
		"another value, taken":  {"let <2 through|q> = <1 source|req.query>\nq = q.filter\nconst <3 through|n> = q.name\nrun(<4 sink|n>)", ""},
		"another value, copied": {"let <2 through|q> = <1 source|req.query>\nq = q.filter\nconst <3 through|c> = q\nrun(<4 sink|c.name>)", ""},
		"another value, others": {"let { a: <2 through|a>, b } = <1 source|req.query>\nb = 'x'\nrun(<3 sink|a + b>)", "a@query"},
		"an argument":           {"const { ids: <2 through|ids>, id } = <1 source|req.query>\nrun(<3 sink|ids.split(',').map(id => id.trim())>)", "ids@query"},
		"an argument, brackets": {"const { ids: <2 through|ids>, id } = <1 source|req.query>\nrun(<3 sink|ids.map(({ id }, n): string => id + n)>)", "ids@query"},
		"an argument, function": {"const <2 through|b> = <1 source|req.body>\nrun(<3 sink|list.map(function (b) { return b.name })>)", ""},
		"a condition":           {"const <2 through|b> = <1 source|req.body>\nrun(<3 sink|x ? (b.name) : 1>)", "name@body"},
		"control characters":    {"run(<2 sink|<1 source|req.query>['a\tb']>)", ""},
		"cut":                   {"const { <2 through|q> = <1 source|req.query>", ""},
		"nothing after":         {"const x = <1 source|req.query>", ""},
	} {
		t.Run(name, func(t *testing.T) {
			src, trace := marked(t, "/src/a.js", c.code)
			var got []string
			for _, p := range params(tokenize([]byte(src)), trace) {
				got = append(got, p.Name+"@"+p.In)
			}
			if s := strings.Join(got, " "); s != c.want {
				t.Errorf("got %q, want %q in:\n%s", s, c.want, src)
			}
		})
	}
}

func TestTooManyParams(t *testing.T) {
	var b strings.Builder
	b.WriteString("run(<2 sink|<1 source|req.body>.a0")
	for _, r := range "bcdefghijklmnopq" {
		b.WriteString(" + req.body." + string(r))
	}
	b.WriteString(" + req.body['" + strings.Repeat("x", MaxParamName+1) + "']>)")
	src, trace := marked(t, "/src/a.js", b.String())
	if got := params(tokenize([]byte(src)), trace); len(got) != MaxParams || got[0].Name != "a0" {
		t.Fatalf("%v", got)
	}
}

func TestTokenize(t *testing.T) {
	src := "a.b /* x */ = 'c\\'d' // e\n" + "`f ${g({h: `i${j}`})} \\` k` / 2; x = /['\"/]\\//g.test(l) ? <p>Don't</p> : ñ"
	var got []string
	for _, x := range tokenize([]byte(src)) {
		s := x.text
		if x.kind == text {
			s = "'" + s + "'"
		}
		if x.kind == pattern {
			s = "REGEX"
		}
		if x.line {
			s = "|" + s
		}
		got = append(got, s)
	}
	want := "|a . b = 'c\\'d' |` ${ g ( { h : ` ${ j } ` } ) } ` / 2 ; x = REGEX g . test ( l ) ? < p > Don ' t < / p > : ñ"
	if s := strings.Join(got, " "); s != want {
		t.Fatalf("got  %s\nwant %s", s, want)
	}
}

// Code made to take long does not. The limit leaves room for a busy computer
// and the race detector; reading a line again from each quote takes far more.
func TestSlowCode(t *testing.T) {
	const n = 1 << 16
	repeat := func(s string) string { return strings.Repeat(s, n/len(s)) }
	start := time.Now()
	for name, body := range map[string]string{
		"quotes": repeat(`\'`), "double quotes": repeat(`\"`), "expressions": repeat("=/["), "templates": repeat("`${"), "comments": repeat("/*/"),
		"brackets": repeat("("), "closed brackets": repeat("()"), "patterns": "const {" + repeat("a,") + "} = b", "braces": repeat("{") + repeat("}"),
		"calls": repeat("x(b.a)."), "arguments": repeat("(b)=>"), "names": repeat("b.a+"), "changes": repeat("b=b;"),
	} {
		one := time.Now()
		for _, text := range []string{
			"const <2 through|b> = <1 source|req.body>\n" + "run(<3 sink|b.x + CODE>)",
			"const { x: <2 through|x>, CODE } = <1 source|req.body>\nrun(<3 sink|x>)",
			"const <2 through|b> = <1 source|req.body>;CODE;run(<3 sink|b.x>)",
		} {
			src, trace := marked(t, "/src/a.js", text)
			at := strings.Index(src, "CODE")
			for i := range trace {
				if l := &trace[i].Location; l.End.Offset > at {
					l.End.Offset += len(body) - 4
					if l.Start.Offset > at {
						l.Start.Offset += len(body) - 4
					}
				}
			}
			c := code(tokenize([]byte(strings.Replace(src, "CODE", body, 1))))
			params(c, trace)
		}
		if took := time.Since(one); took > 10*time.Second {
			t.Errorf("%s: %s", name, took)
		} else {
			t.Logf("%s: %s", name, took)
		}
	}
	t.Logf("all: %s", time.Since(start))
}

// The code is of whoever uploads it: whatever it has, nothing breaks.
func FuzzParams(f *testing.F) {
	f.Add("const { q } = req.query\nrun(`a ${q}`)", 14, 23, 8, 9, 28, 37)
	f.Add("const b = req.body; const {x: {y}} = b; run(b.name + y)", 10, 18, 6, 7, 44, 54)
	f.Add("({ body: { a } }, res) => /[/`'\"${", 9, 14, 11, 12, 20, 30)
	f.Fuzz(func(t *testing.T, src string, a, b, c, d, e, g int) {
		trace := make([]traceStep, 3)
		for i, at := range [][2]int{{a, b}, {c, d}, {e, g}} {
			trace[i].Kind = []string{kindSource, kindThrough, kindSink}[i]
			trace[i].Location.Start.Offset, trace[i].Location.End.Offset = at[0], at[1]
		}
		for _, p := range params(tokenize([]byte(src)), trace) {
			if !ValidParam(p) {
				t.Fatalf("%+v", p)
			}
		}
	})
}
