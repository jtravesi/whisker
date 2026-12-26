package codelines

import (
	"os"
	"strings"
	"time"

	"github.com/jtravesi/whisker/backend/internal/opengrep/js"
)

// Flow is how a value gets from the request to a flaw.
type Flow struct {
	// Steps start with the source and end with the sink.
	Steps  []Step  `json:"steps"`
	Params []Param `json:"params,omitempty"`
}

// Step is a line of code that the value goes through.
type Step struct {
	Kind string `json:"k"` // one of the constants below
	Path string `json:"p"`
	Line int64  `json:"l"`
	Code string `json:"c"`
}

const (
	StepSource = "source"
	StepMiddle = "step"
	StepSink   = "sink"
	// MaxSteps is how many a result keeps between the source and the sink.
	MaxSteps = 20
)

// Kinds of the steps of Opengrep that matter here. There are also calls:
// "through_call", "source_in_call" and "sink_in_call".
const (
	kindSource    = "source"
	kindThrough   = "through"
	kindParameter = "parameter"
	kindReturn    = "return"
	kindSink      = "sink"
)

// traceStep is a step as Opengrep gives it with --dataflow-traces.
type traceStep struct {
	Kind     string `json:"kind"`
	Location struct {
		Path  string `json:"path"`
		Start place  `json:"start"`
		End   place  `json:"end"`
	} `json:"location"`
	// Content is the code of the place.
	Content string `json:"content"`
	// Children are the steps in the function that is called.
	Children []traceStep `json:"children"`
}

type place struct {
	Line   int64 `json:"line"`
	Offset int   `json:"offset"` // in bytes
}

// maxTrace bounds what is read of a trace.
const maxTrace = 1000

// flatten puts the steps of the calls after them.
func flatten(steps, out []traceStep) []traceStep {
	for _, s := range steps {
		if len(out) == maxTrace {
			break
		}
		children := s.Children
		s.Children = nil
		out = flatten(children, append(out, s))
	}
	return out
}

// sources reads the files of the code, and keeps the last ones.
type sources struct {
	root  *os.Root
	dir   string
	files map[string]*sourceFile
	kept  int
}

type sourceFile struct {
	*file
	code js.Code
}

// maxSources is how much code is kept in memory, in bytes. Its tokens take
// several times more.
const maxSources = 4 << 20

func (s *sources) get(path string) *sourceFile {
	if f, ok := s.files[path]; ok {
		return f
	}
	f, err := open(s.root, s.dir, path)
	if err != nil {
		return nil
	}
	if s.kept += len(f.data); s.kept > maxSources || s.files == nil {
		s.files, s.kept = map[string]*sourceFile{}, len(f.data)
	}
	s.files[path] = &sourceFile{file: f}
	return s.files[path]
}

// tokens returns those of a file, split only once.
func (f *sourceFile) tokens() js.Code {
	if f.code == nil {
		f.code = js.Tokenize(f.data)
	}
	return f.code
}

// matches says whether the code of a step is where it says. If not, the file
// is not the one that Opengrep read as whisker does, and nothing else about it
// can be trusted.
func (f *sourceFile) matches(s traceStep) bool {
	from, to := s.Location.Start.Offset, s.Location.End.Offset
	return from >= 0 && from < to && to <= len(f.data) && string(f.data[from:to]) == s.Content
}

// line returns a line without the spaces around it, cut if it is long.
func (f *file) line(n int64) string {
	if n < 1 || n > int64(len(f.starts)) {
		return ""
	}
	return Cut(strings.TrimSpace(strings.TrimSuffix(f.lines(int(n), int(n)), "\n")))
}

// addFlows gives each result its flow, from the trace of Opengrep, until the
// time given. It returns how many are left without one.
func addFlows(cfg Config, results []Result, until time.Time) (int, error) {
	missing := 0
	root, err := os.OpenRoot(cfg.Root)
	if err == nil {
		defer func() { _ = root.Close() }()
	}
	src := &sources{root: root, dir: cfg.Root}
	for i := range results {
		r := &results[i]
		trace := flatten(r.Extra.Trace, nil)
		r.Extra.Trace = nil
		if err == nil && time.Now().Before(until) {
			r.Flow = src.flow(*r, trace)
		}
		if r.Flow == nil {
			missing++
		}
	}
	return missing, err
}

func (s *sources) flow(r Result, trace []traceStep) *Flow {
	// If the value enters in a function that is called, the call goes first
	// in the trace, but the value is not there yet.
	at := 0
	for at < len(trace) && trace[at].Kind != kindSource {
		at++
	}
	if at == len(trace) {
		return nil
	}
	source := trace[at]
	calls := trace[:at]
	rest := trace[at+1:]
	end := s.get(r.Path)
	start := s.get(source.Location.Path)
	if end == nil || start == nil || !start.matches(source) {
		return nil
	}
	for _, t := range rest {
		if f := s.get(t.Location.Path); f == nil || !f.matches(t) {
			return nil
		}
	}
	f := &Flow{Steps: []Step{{StepSource, source.Location.Path, source.Location.Start.Line, start.expression(source)}}}
	f.Params = params(start.tokens(), append([]traceStep{source}, rest...))
	sink := Step{StepSink, r.Path, r.Start.Line, end.line(r.Start.Line)}
	place := func(s Step) [2]any { return [2]any{s.Path, s.Line} }
	last := place(sink)
	for _, t := range rest {
		if len(calls) > 0 && t.Kind == kindReturn {
			continue // the call comes just after, with the variable that gets it
		}
		l := t.Location
		same := l.Path == source.Location.Path && l.Start == source.Location.Start
		step := Step{StepMiddle, l.Path, l.Start.Line, ""}
		if same || t.Kind == kindSink || place(step) == place(sink) || place(step) == last || len(f.Steps) > MaxSteps {
			continue
		}
		last = place(step)
		step.Code = s.get(l.Path).line(l.Start.Line)
		f.Steps = append(f.Steps, step)
	}
	f.Steps = append(f.Steps, sink)
	return f
}

// expression is the code of the source with the name that is taken from it,
// as in req.query.name.
func (f *sourceFile) expression(s traceStep) string {
	c := f.tokens()
	to := s.Location.End.Offset
	i := c.At(to)
	if _, a := c.Access(i); a == js.Named && !c.Get(i).Is("!") && c.Get(i).Kind == js.Mark {
		n := i + 1 // .name
		switch {
		case c[i].Is("["):
			n = i + 2
		case c[i+1].Is("["):
			n = i + 3
		}
		to = c[n].End
	}
	source := string(f.data[s.Location.Start.Offset:to])
	if strings.Contains(source, "\n") {
		// Only its first line: the others have numbers of their own, and
		// maybe a secret (SEC-42).
		return f.line(s.Location.Start.Line)
	}
	return Cut(strings.TrimSpace(source))
}
