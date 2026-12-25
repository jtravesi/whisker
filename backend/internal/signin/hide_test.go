package signin

import (
	"encoding/base64"
	"encoding/json"
	"fmt"
	"html"
	"net/url"
	"regexp"
	"runtime"
	"strconv"
	"strings"
	"syscall"
	"testing"
	"time"
)

func TestHiderFindsEveryWayToWriteIt(t *testing.T) {
	const secret = `Cor&rect "h0rse" +1% ñ<`
	var h Hider
	h.Add(secret)
	inJSON, _ := json.Marshal(secret)
	for name, text := range map[string]string{
		"as it is":            secret,
		"form":                "password=" + url.QueryEscape(secret) + "&x=1",
		"path":                "/a/" + url.PathEscape(secret) + "?b",
		"lower case hex":      regexp.MustCompile("%..").ReplaceAllStringFunc(url.QueryEscape(secret), strings.ToLower),
		"only what it has to": strings.NewReplacer(" ", "+", "&", "%26", "+", "%2B", "%", "%25").Replace(secret),
		"twice":               url.QueryEscape(url.QueryEscape(secret)),
		"JSON of Go":          `{"p":` + string(inJSON) + `}`,
		"JSON of others":      `{"p":"Cor&rect \"h0rse\" +1% \u00f1<"}`,
		"HTML":                `<b>` + html.EscapeString(secret) + `</b>`,
		"other HTML":          `value="Cor&amp;rect &quot;h0rse&quot; &#x2b;1% &#241;&lt;"`,
		"Basic":               "Authorization: Basic " + base64.StdEncoding.EncodeToString([]byte("bob:"+secret)),
		"Base64, moved":       base64.URLEncoding.EncodeToString([]byte("bobby:" + secret + ":more")),
		"Base64, moved again": base64.RawStdEncoding.EncodeToString([]byte("bobb:" + secret)),
	} {
		got := h.Hide(text)
		if !strings.Contains(got, hidden) || strings.Contains(got, "h0rse") {
			t.Errorf("%s: %q", name, got)
		}
	}
	const other = `the correct horse, 1% & "more"`
	if got := h.Hide(other); got != other {
		t.Errorf("changed another text: %q", got)
	}
	if got := h.Hide("a=" + url.QueryEscape(secret) + "&b=2"); got != "a=[hidden]&b=2" {
		t.Errorf("what is around: %q", got)
	}
}

// A value can have what looks like a way to write another.
func TestHiderValuesThatLookWritten(t *testing.T) {
	for _, secret := range []string{"s%3Aabc123.def", "ab%41cdef", `a\\nb\u0041cd`, "a&amp;b&lt;cd", "100%+1%25x", strings.Repeat(`\`, 40) + "x"} {
		var h Hider
		h.Add(secret)
		inJSON, _ := json.Marshal(secret)
		for _, text := range []string{secret, url.QueryEscape(secret), url.QueryEscape(url.QueryEscape(secret)), html.EscapeString(secret), string(inJSON)} {
			if got := h.Hide("x=" + text + " y"); strings.Trim(got, `"`) != "x=[hidden] y" && got != `x="[hidden]" y` {
				t.Errorf("%q in %q: %q", secret, text, got)
			}
		}
	}
}

// The target chooses the values of a session and the text.
func TestHiderIsQuick(t *testing.T) {
	var h Hider
	for i := range maxSession {
		h.AddSession(strings.Repeat(`&\%`, 20) + strconv.Itoa(i))
	}
	// The time of the processor, because other tests run at the same time.
	runtime.LockOSThread()
	defer runtime.UnlockOSThread()
	start := threadTime(t)
	h.Hide(strings.Repeat(`&\%`, 10000))
	if d := threadTime(t) - start; d > 10*time.Second || d <= 0 {
		t.Errorf("took %s", d)
	}
}

// threadTime is how long this thread has used a processor.
func threadTime(t *testing.T) time.Duration {
	t.Helper()
	const thread = 1 // RUSAGE_THREAD, which syscall does not have
	var u syscall.Rusage
	if err := syscall.Getrusage(thread, &u); err != nil {
		t.Fatal(err)
	}
	return time.Duration(u.Utime.Nano() + u.Stime.Nano())
}

func TestHiderShortOnes(t *testing.T) {
	var h Hider
	h.Add("1234")
	h.AddSession("accepted", "tok3n-abc")
	for text, want := range map[string]string{
		"pin=1234&x=12345":         "pin=[hidden]&x=12345",
		`{"pin":"1234","n":1234}`:  `{"pin":"[hidden]","n":[hidden]}`,
		"X-Pin: 1234\r\nA: b":      "X-Pin: [hidden]\r\nA: b",
		"call 1234 now":            "call 1234 now",
		"Cookie: c=accepted; d=1":  "Cookie: c=[hidden]; d=1",
		"we accepted your request": "we accepted your request",
		"see tok3n-abc here":       "see [hidden] here",
		"1234":                     "[hidden]",
	} {
		if got := h.Hide(text); got != want {
			t.Errorf("%q: %q", text, got)
		}
	}
}

func TestHiderLongestFirst(t *testing.T) {
	var h Hider
	h.Add("secret-1", "secret-1-and-more", "")
	if got := h.Hide("x secret-1-and-more y secret-1"); got != "x [hidden] y [hidden]" {
		t.Error(got)
	}
}

// A target cannot make it forget a credential, or show what does not fit.
func TestHiderNeverForgets(t *testing.T) {
	var h Hider
	for i := range 600 {
		h.Add(fmt.Sprintf("a long credential, number %d.", i))
	}
	for _, i := range []int{0, 300, 599} {
		if got := h.Hide(fmt.Sprintf("x a long credential, number %d. y", i)); got != "x [hidden] y" {
			t.Errorf("%d: %q", i, got)
		}
	}
	for i := range maxSession {
		h.AddSession(fmt.Sprintf("session-%d", i), "session-0")
	}
	if got := h.Hide("hello"); got != "hello" {
		t.Errorf("full too soon: %q", got)
	}
	h.AddSession("one-more-session")
	if got := h.Hide("a one-more-session"); got != "[hidden]" {
		t.Errorf("shows %q, with a value that did not fit", got)
	}
}

func FuzzHider(f *testing.F) {
	f.Add("p%", "p%25=%u&#;\\u12\\")
	f.Add("a+b c&d", "a%2bb+c&amp;d")
	f.Fuzz(func(t *testing.T, secret, text string) {
		if len(secret) > 1000 {
			return
		}
		var h Hider
		h.Add(secret)
		h.Hide(text)
		if len(secret) >= minAnywhere && strings.Contains(h.Hide(text+secret), secret) && !strings.Contains(hidden, secret) && !strings.Contains(secret, "[") {
			t.Errorf("%q is still in %q", secret, h.Hide(text+secret))
		}
	})
}
