package logintests

import (
	"bytes"
	"encoding/json"
	"errors"
	"image"
	"image/draw"
	"image/png"
	"slices"
	"time"

	"github.com/jtravesi/whisker/backend/internal/gateway"
	"github.com/jtravesi/whisker/backend/internal/scope"
	"github.com/jtravesi/whisker/backend/internal/signin"
	"github.com/jtravesi/whisker/backend/internal/signin/engine"
)

// What a job writes is not trusted (SEC-15): a page may have taken over its
// browser. Everything is checked against what it can be, and its texts are
// hidden and cut again.
const (
	// maxOutput is a picture of 4 MiB in Base64 with the rest.
	maxOutput = 6 << 20
	// maxPixels and maxSide bound the picture, which is one of a window of
	// 1280 x 900.
	maxPixels = 4 << 20
	maxSide   = 4096
	// maxPicture is what it may take once made again. The database has the
	// same limit.
	maxPicture = 8 << 20

	maxDetail = 200
	maxURL    = 2048
	maxName   = 100
	maxNames  = 20
	maxMethod = 32
)

// MemoryNeed is what the worker needs to read what a job wrote: the output,
// its values, and the picture twice.
const MemoryNeed = 4*maxOutput + 2*8*maxPixels

var errOutput = errors.New("the job wrote something that it cannot write")

// lines reads those of an output that are whole.
func lines(out []byte, each func(l engine.Line)) {
	for line := range bytes.Lines(out) {
		var l engine.Line
		if json.Unmarshal(line, &l) == nil {
			each(l)
		}
	}
}

// follow says how the steps go after some lines of the output, which can be
// ones that were read before.
func follow(steps []Step, out []byte) {
	lines(out, func(l engine.Line) {
		if l.Progress == nil || !slices.Contains([]engine.State{engine.Running, engine.Done, engine.Skipped}, l.Progress.State) {
			return
		}
		if i := index(steps, l.Progress.Step); i >= 0 {
			steps[i].State = l.Progress.State
			steps[i].Millis = min(max(l.Progress.Millis, 0), TimeLimit.Milliseconds())
		}
	})
}

func index(steps []Step, s engine.Step) int {
	return slices.IndexFunc(steps, func(st Step) bool { return st.Step == s })
}

// codes are the numbers of the one-time codes that were used. One that is not
// about now is not real, and would only stop the next logins.
func codes(t *signin.TOTP, out []byte, now time.Time) []int64 {
	if t == nil {
		return nil
	}
	var used []int64
	n := t.Counter(now)
	// The codes of the whole test, and one more for its last moments.
	oldest := n - int64(TimeLimit/time.Second)/int64(t.Period) - 1
	lines(out, func(l engine.Line) {
		if l.Code >= oldest && l.Code <= n+1 && !slices.Contains(used, l.Code) {
			used = append(used, l.Code)
		}
	})
	return used
}

// end leaves the steps as they are once the test ends in one of them.
func end(steps []Step, status Status, last engine.Step) {
	state := map[Status]engine.State{NotConfirmed: StepNotConfirmed, Failed: StepFailed}[status]
	i := index(steps, last)
	for j := range steps {
		switch {
		case state != "" && j == i:
			steps[j].State = state
		case steps[j].State == engine.Running, state != "" && i >= 0 && j > i:
			// What it did after a step that did not go well is not worth
			// telling: the code was refused in the page that comes later.
			steps[j] = Step{Step: steps[j].Step, State: Pending}
		}
	}
}

// withCode adds the step of the code when the page asked for one and the test
// user has no seed for it, as with those by SMS: that is where it failed.
func withCode(steps []Step, out []byte) []Step {
	asked := false
	lines(out, func(l engine.Line) {
		asked = asked || l.Result != nil && l.Result.Step == engine.StepCode && l.Result.Reason == engine.ReasonPerson
	})
	i := index(steps, engine.StepPassword)
	if !asked || i < 0 || index(steps, engine.StepCode) >= 0 {
		return steps
	}
	return slices.Insert(slices.Clone(steps), i+1, Step{Step: engine.StepCode, State: Pending})
}

// running is the step where it is.
func running(steps []Step) engine.Step {
	for _, s := range slices.Backward(steps) {
		if s.State == engine.Running {
			return s.Step
		}
	}
	return ""
}

var (
	failures = []engine.Reason{
		engine.ReasonPage, engine.ReasonField, engine.ReasonCredentials, engine.ReasonCode, engine.ReasonCertificate,
		engine.ReasonPerson, engine.ReasonHost, engine.ReasonNoSession, engine.ReasonTimeout,
	}
	doubts = []engine.Reason{engine.ReasonSame, engine.ReasonCheck}
	// problems are the reasons of the gateway that are not already one of the
	// test.
	problems = []gateway.Reason{
		gateway.ReasonPath, gateway.ReasonPathAmbiguous, gateway.ReasonHostMismatch, gateway.ReasonProtocol, gateway.ReasonMalformed,
		gateway.ReasonTooLarge, gateway.ReasonAddress, gateway.ReasonAddressNotApproved, gateway.ReasonSignInLimit,
		gateway.ReasonUnresolved, gateway.ReasonUnreachable, gateway.ReasonCertificate, gateway.ReasonNoResponse,
		gateway.ReasonClientCertificate, gateway.ReasonGateway,
	}
)

// result reads how a test ended. hide has what must not be shown, and final
// is what the gateway saw.
func result(out []byte, steps []Step, hide *signin.Hider, final gateway.State) (Outcome, []byte, error) {
	var r *engine.Result
	lines(out, func(l engine.Line) {
		if l.Result != nil {
			r = l.Result
		}
	})
	if r == nil || index(steps, r.Step) < 0 || (r.Index != nil && (*r.Index < 0 || *r.Index > 1000)) {
		return Outcome{}, nil, errOutput
	}
	switch r.Status {
	case engine.Passed:
		if r.Proof == nil || r.Reason != "" {
			return Outcome{}, nil, errOutput
		}
		r.Index, r.Detail, r.Gateway, r.URL, r.Host, r.Picture = nil, "", "", "", nil, nil
	case engine.NotConfirmed, engine.Failed:
		if r.Proof != nil || !slices.Contains(map[engine.Status][]engine.Reason{engine.NotConfirmed: doubts, engine.Failed: failures}[r.Status], r.Reason) {
			return Outcome{}, nil, errOutput
		}
		r.Ends = nil
	default:
		return Outcome{}, nil, errOutput
	}
	show := func(s *string, most int) { *s = engine.Cut(hide.Hide(*s), most) }
	show(&r.Detail, maxDetail)
	show(&r.URL, maxURL)
	if !slices.Contains(problems, gateway.Reason(r.Gateway)) {
		r.Gateway = ""
	}
	// A person may add it to the scope, so the gateway has to say it too.
	if r.Host != nil && (r.Reason != engine.ReasonHost || !blocked(final, *r.Host) || hide.Hide(r.Host.Name) != r.Host.Name) {
		r.Host = nil
	}
	if r.Ends != nil && r.Ends.Year() > 9999 {
		r.Ends = nil
	}
	if p := r.Proof; p != nil {
		show(&p.URL, maxURL)
		show(&p.Shows, maxDetail)
		show(&p.Lacks, maxDetail)
		for _, a := range []*engine.Answer{&p.With, &p.Without} {
			show(&a.Location, maxURL)
			if a.Status < 0 || a.Status > 999 {
				a.Status = 0
			}
		}
		for _, names := range []*[]string{&p.Cookies, &p.Headers} {
			*names = (*names)[:min(len(*names), maxNames)]
			for i := range *names {
				show(&(*names)[i], maxName)
			}
		}
	}
	picture := redraw(r.Picture)
	r.Picture = nil
	return Outcome{Result: *r, Needed: needed(hide, final)}, picture, nil
}

// blocked says whether the gateway blocked a host for being out of the scope.
func blocked(final gateway.State, h scope.Host) bool {
	return slices.ContainsFunc(final.Blocked, func(b gateway.Blocked) bool {
		l, ok := scope.Locate(b.URL)
		return ok && b.Reason == gateway.ReasonHost && l.Host == h
	})
}

func needed(hide *signin.Hider, final gateway.State) []gateway.Request {
	var out []gateway.Request
	for _, n := range final.Needed {
		n.Method, n.URL = engine.Cut(hide.Hide(n.Method), maxMethod), engine.Cut(hide.Hide(n.URL), maxURL)
		if !slices.Contains(out, n) {
			out = append(out, n)
		}
	}
	return out
}

// redraw makes a picture again, so that only its pixels are kept. It returns
// nil if it is not one, or is too large.
func redraw(b []byte) []byte {
	if len(b) == 0 {
		return nil
	}
	c, err := png.DecodeConfig(bytes.NewReader(b))
	if err != nil || c.Width < 1 || c.Height < 1 || c.Width > maxSide || c.Height > maxSide || c.Width*c.Height > maxPixels {
		return nil
	}
	in, err := png.Decode(bytes.NewReader(b))
	if err != nil {
		return nil
	}
	img := image.NewNRGBA(image.Rect(0, 0, c.Width, c.Height))
	draw.Draw(img, img.Bounds(), in, in.Bounds().Min, draw.Src)
	var out bytes.Buffer
	if err := png.Encode(&out, img); err != nil || out.Len() > maxPicture {
		return nil
	}
	return out.Bytes()
}
