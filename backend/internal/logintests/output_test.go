package logintests

import (
	"bytes"
	"encoding/json"
	"image"
	"image/color"
	"image/png"
	"reflect"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/jtravesi/whisker/backend/internal/gateway"
	"github.com/jtravesi/whisker/backend/internal/scope"
	"github.com/jtravesi/whisker/backend/internal/signin"
	"github.com/jtravesi/whisker/backend/internal/signin/engine"
	"github.com/jtravesi/whisker/backend/internal/testusers"
)

func write(ls ...engine.Line) []byte {
	var out bytes.Buffer
	for _, l := range ls {
		_ = json.NewEncoder(&out).Encode(l)
	}
	return out.Bytes()
}

func progress(s engine.Step, st engine.State, millis int64) engine.Line {
	return engine.Line{Progress: &engine.Progress{Step: s, State: st, Millis: millis}}
}

func pageSteps() []Step {
	out := []Step{}
	for _, s := range []engine.Step{engine.StepOpen, engine.StepUsername, engine.StepPassword, engine.StepCode, engine.StepCheck} {
		out = append(out, Step{Step: s, State: Pending})
	}
	return out
}

func states(steps []Step) string {
	var out []string
	for _, s := range steps {
		out = append(out, string(s.State))
	}
	return strings.Join(out, " ")
}

func TestSteps(t *testing.T) {
	steps := pageSteps()
	out := write(progress(engine.StepOpen, engine.Running, 0), progress(engine.StepOpen, engine.Done, 1200), progress(engine.StepUsername, engine.Running, 0))
	// What was read is read again, cut at both ends.
	follow(steps, out)
	follow(steps, out[10:len(out)-5])
	if states(steps) != "done pending pending pending pending" && states(steps) != "done running pending pending pending" {
		t.Errorf("steps = %+v", steps)
	}
	follow(steps, write(progress("other", engine.Done, 1), progress(engine.StepUsername, "exploded", 1), progress(engine.StepPassword, engine.Done, 1<<60), progress(engine.StepCode, engine.Skipped, -4), progress(engine.StepCheck, engine.Running, 0)))
	if states(steps) != "done running done skipped running" || steps[0].Millis != 1200 || steps[2].Millis != TimeLimit.Milliseconds() || steps[3].Millis != 0 || running(steps) != engine.StepCheck {
		t.Errorf("steps = %+v", steps)
	}
	for _, tt := range []struct {
		status Status
		last   engine.Step
		want   string
	}{
		{Failed, engine.StepCheck, "done done done done failed"},
		{NotConfirmed, engine.StepCheck, "done done done done not_confirmed"},
		// The code was refused in the page that comes later.
		{Failed, engine.StepCode, "done done done failed pending"},
		{Passed, engine.StepCheck, "done done done done pending"},
		{Failed, "", "done done done done pending"},
	} {
		steps := pageSteps()
		for i := range steps {
			steps[i].State = engine.Done
		}
		steps[4].State = engine.Running
		if end(steps, tt.status, tt.last); states(steps) != tt.want {
			t.Errorf("%s at %q: %s", tt.status, tt.last, states(steps))
		}
	}
}

// A code by SMS: the test user has no seed, so no step was expected for it.
func TestCodeWithoutSeed(t *testing.T) {
	without := slices.Delete(pageSteps(), 3, 4)
	out := write(engine.Line{Result: &engine.Result{Status: engine.Failed, Step: engine.StepCode, Reason: engine.ReasonPerson, Detail: "by SMS"}})
	steps := withCode(without, out)
	o, _, err := result(out, steps, &signin.Hider{}, gateway.State{})
	if err != nil || o.Reason != engine.ReasonPerson || !reflect.DeepEqual(steps, pageSteps()) || len(without) != 4 {
		t.Errorf("= %+v, %+v, %v", o, steps, err)
	}
	for name, s := range map[string][]Step{"a script": {{Step: engine.StepScript}, {Step: engine.StepCheck}}, "with a seed": pageSteps()} {
		if got := withCode(s, out); len(got) != len(s) {
			t.Errorf("%s: %+v", name, got)
		}
	}
	other := write(engine.Line{Result: &engine.Result{Status: engine.Failed, Step: engine.StepCheck, Reason: engine.ReasonPerson}})
	if got := withCode(without, other); len(got) != 4 {
		t.Errorf("without a code: %+v", got)
	}
}

func TestCodes(t *testing.T) {
	with := func(t *signin.TOTP) job {
		return job{account: testusers.Account{TestUser: testusers.TestUser{Settings: signin.Settings{TOTP: t}}}}
	}
	now := time.Unix(30*1000+5, 0)
	out := write(engine.Line{Code: 995}, engine.Line{Code: 1000}, engine.Line{Code: 1000}, engine.Line{Code: 1001}, engine.Line{Code: 9_000_000}, engine.Line{Code: 3}, engine.Line{Code: -1})
	if got := with(&signin.TOTP{Algorithm: "SHA1", Digits: 6, Period: 30}).codes(out, now); !slices.Equal(got, []int64{995, 1000, 1001}) {
		t.Errorf("codes = %v", got)
	}
	if got := with(nil).codes(out, now); got != nil {
		t.Errorf("without a seed: %v", got)
	}
}

func picture(t *testing.T, w, h int) []byte {
	t.Helper()
	img := image.NewPaletted(image.Rect(0, 0, w, h), color.Palette{color.White, color.Black})
	img.Set(1, 1, color.Black)
	var out bytes.Buffer
	if err := png.Encode(&out, img); err != nil {
		t.Fatal(err)
	}
	return out.Bytes()
}

func TestPicture(t *testing.T) {
	in := picture(t, 1280, 900)
	// A text inside the file, before its last chunk.
	extra := slices.Concat(in[:len(in)-12], []byte("\x00\x00\x00\x03tEXtk\x00v"), []byte{0x9c, 0x3b, 0x5f, 0x5e}, in[len(in)-12:])
	for name, b := range map[string][]byte{"plain": in, "followed by something": append(slices.Clone(in), "<script>"...)} {
		out := redraw(b)
		img, err := png.Decode(bytes.NewReader(out))
		if err != nil || img.Bounds() != image.Rect(0, 0, 1280, 900) || bytes.Contains(out, []byte("<script>")) {
			t.Errorf("%s: %v", name, err)
			continue
		}
		if r, _, _, _ := img.At(1, 1).RGBA(); r != 0 {
			t.Errorf("%s: another picture", name)
		}
	}
	if bytes.Contains(redraw(extra), []byte("tEXt")) {
		t.Error("keeps the texts of the file")
	}
	for name, b := range map[string][]byte{"nothing": nil, "a page": []byte("<html>"), "cut": in[:100], "too wide": picture(t, maxSide+1, 2), "too many pixels": picture(t, 2100, 2100)} {
		if redraw(b) != nil {
			t.Errorf("%s: a picture", name)
		}
	}
}

func TestResult(t *testing.T) {
	var hide signin.Hider
	hide.Add("Password-Value-1")
	login := scope.Host{Name: "login.example.com", Port: 443}
	final := gateway.State{
		Blocked: []gateway.Blocked{{Method: "GET", URL: "https://login.example.com/", Reason: gateway.ReasonHost, Count: 1}, {Method: "GET", URL: "https://other.example.com/", Reason: gateway.ReasonPath, Count: 1}},
		Needed:  []gateway.Request{{Method: "POST", URL: "https://a.example.com/Password-Value-1"}, {Method: "POST", URL: "https://a.example.com/login"}},
	}
	read := func(r engine.Result) (Outcome, []byte, error) {
		return result(write(progress(engine.StepOpen, engine.Done, 1), engine.Line{Result: &r}), pageSteps(), &hide, final)
	}
	proof := func() *engine.Proof { return &engine.Proof{URL: "https://a.example.com/account"} }

	out, pic, err := read(engine.Result{
		Status: engine.Failed, Step: engine.StepCheck, Reason: engine.ReasonHost, Host: &login, Gateway: "made_up", Picture: picture(t, 20, 20), Ends: new(time.Now()),
		Detail: strings.Repeat("x", 200-20) + " Password%2DValue-1 \x00 and more, much more", URL: "https://a.example.com/?p=Password-Value-1",
	})
	if err != nil || len(pic) == 0 || out.Picture != nil || out.Ends != nil || out.Host == nil || out.Gateway != "" || len([]rune(out.Detail)) != 200 || out.URL != "https://a.example.com/?p=[hidden]" {
		t.Fatalf("failed = %+v, %v", out, err)
	}
	if b, _ := json.Marshal(out); strings.Contains(string(b), "Value") || strings.Contains(string(b), `\u0000`) {
		t.Errorf("shows %s", b)
	}
	if want := []gateway.Request{{Method: "POST", URL: "https://a.example.com/[hidden]"}, {Method: "POST", URL: "https://a.example.com/login"}}; !reflect.DeepEqual(out.Needed, want) {
		t.Errorf("needed = %+v", out.Needed)
	}
	// Only the gateway says which host was out of the scope: somebody may add
	// it.
	for _, h := range []scope.Host{{Name: "evil.example.com", Port: 443}, {Name: "other.example.com", Port: 443}, {Name: "login.example.com", Port: 8443}} {
		if out, _, err := read(engine.Result{Status: engine.Failed, Step: engine.StepOpen, Reason: engine.ReasonHost, Host: &h}); err != nil || out.Host != nil {
			t.Errorf("%v: %+v, %v", h, out.Host, err)
		}
	}
	p := proof()
	p.Shows, p.Cookies, p.With.Status, p.Without.Location = "Password-Value-1", slices.Repeat([]string{strings.Repeat("c", 500)}, 50), -5, "https://a.example.com/Password-Value-1"
	out, pic, err = read(engine.Result{Status: engine.Passed, Step: engine.StepCheck, Proof: p, Picture: picture(t, 20, 20), Detail: "x", URL: "x", Host: &login})
	if err != nil || pic != nil || out.Detail != "" || out.Host != nil || out.Proof.Shows != "[hidden]" || len(out.Proof.Cookies) != 20 || len([]rune(out.Proof.Cookies[0])) != 100 ||
		out.Proof.With.Status != 0 || out.Proof.Without.Location != "https://a.example.com/[hidden]" {
		t.Errorf("passed = %+v, %v", out, err)
	}
	for name, r := range map[string]engine.Result{
		"unknown status":       {Status: "great", Step: engine.StepCheck},
		"unknown step":         {Status: engine.Failed, Step: engine.StepScript, Reason: engine.ReasonPage},
		"unknown reason":       {Status: engine.Failed, Step: engine.StepCheck, Reason: "because"},
		"no reason":            {Status: engine.Failed, Step: engine.StepCheck},
		"a reason of whisker":  {Status: engine.Failed, Step: engine.StepCheck, Reason: ReasonAddress},
		"a doubt that failed":  {Status: engine.Failed, Step: engine.StepCheck, Reason: engine.ReasonSame},
		"passed without proof": {Status: engine.Passed, Step: engine.StepCheck},
		"passed with a reason": {Status: engine.Passed, Step: engine.StepCheck, Proof: proof(), Reason: engine.ReasonPage},
		"position":             {Status: engine.Failed, Step: engine.StepCheck, Reason: engine.ReasonPage, Index: new(-1)},
	} {
		if _, _, err := read(r); err == nil {
			t.Errorf("%s: no error", name)
		}
	}
	if _, _, err := result([]byte("{\"result\":\nnonsense"), pageSteps(), &hide, final); err == nil {
		t.Error("nonsense: no error")
	}
}
