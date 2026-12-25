package signin

import (
	"encoding/json"
	"fmt"
	"strings"
	"testing"
)

const launch = `{"windowHandle":"w1","browserType":"chrome","url":"https://login.example.com/in#/a","capabilities":"moz:firefoxOptions=x","headless":false,"profilePath":"/etc","index":1,"enabled":true,"elementType":"ZestClientLaunch"}`

func sendKeys(value string) string {
	return fmt.Sprintf(`{"value":%q,"windowHandle":"w1","type":"cssSelector","element":"#a","waitForMsec":999999,"index":2,"enabled":true,"elementType":"ZestClientElementSendKeys"}`, value)
}

// script is a recorded script that opens the login page and runs the
// statements.
func script(statements ...string) string {
	return `{"about":"Password: Script-Secret-1","zestVersion":"0.8","title":"t","type":"StandAlone","parameters":{"tokenStart":"{{","tokenEnd":"}}","tokens":{"username":"","password":"","other":"b"},"elementType":"ZestVariables"},` +
		`"statements":[` + strings.Join(append([]string{launch}, statements...), ",") + `],"authentication":[],"index":0,"enabled":true,"elementType":"ZestScript"}`
}

func TestParseScript(t *testing.T) {
	el := func(kind string) string {
		return `{"windowHandle":"w1","type":"xpath","element":"//a","shadowPath":["#host"],"elementType":"` + kind + `"}`
	}
	raw := script(
		`{"comment":"my password is Script-Secret-1","elementType":"ZestComment"}`, sendKeys("{{username}}"), sendKeys("{{password}}"),
		el("ZestClientElementClick"), el("ZestClientElementClear"), el("ZestClientElementSubmit"), el("ZestClientElementMouseOver"), el("ZestClientElementScrollTo"),
		`{"windowHandle":"w1","type":"id","element":"a","x":1,"y":2,"elementType":"ZestClientElementScroll"}`,
		`{"milliseconds":600000,"elementType":"ZestActionSleep"}`,
		`{"windowHandle":"w1","url":"https://staging.example.com/","elementType":"ZestClientWindowOpenUrl"}`,
		`{"windowHandle":"w2","url":".*pop.*","regex":true,"elementType":"ZestClientWindowHandle"}`,
		`{"windowHandle":"w2","sleepInSeconds":1,"elementType":"ZestClientWindowClose"}`,
		`{"windowHandle":"w1","x":800,"y":600,"elementType":"ZestClientWindowResize"}`,
		`{"windowHandle":"w1","frameIndex":0,"frameName":"f","parent":false,"elementType":"ZestClientSwitchToFrame"}`,
		`{"enabled":false,"windowHandle":"w1","type":"id","element":"off","elementType":"ZestClientElementClick"}`,
	)
	got, facts, bad := parseScript(Secret(raw), target().Scope)
	if bad != nil {
		t.Fatalf("%+v", bad)
	}
	text := got.Reveal()
	for _, gone := range []string{"capabilities", "profilePath", "/etc", "Script-Secret-1", "999999", "600000", "chrome", `"element":"off"`, `"headless":false`} {
		if strings.Contains(text, gone) {
			t.Errorf("still has %q", gone)
		}
	}
	for _, kept := range []string{`"value":"{{password}}"`, `"shadowPath":["#host"]`, `"other":"b"`, `"url":"https://login.example.com/in#/a"`} {
		if !strings.Contains(text, kept) {
			t.Errorf("lost %q", kept)
		}
	}
	if facts.Statements != 16 || fmt.Sprint(facts.Marks) != "[username password]" || len(facts.Hosts) != 2 {
		t.Errorf("facts = %+v", facts)
	}
	// Reading the clean one gives the same.
	if again, _, bad := parseScript(got, target().Scope); bad != nil || again != got {
		t.Errorf("again: %+v", bad)
	}
}

func TestParseScriptRefuses(t *testing.T) {
	for _, kind := range []string{
		"ZestActionInvoke", "ZestClientScript", "ZestClientScreenshot", "ZestClientFailException", "ZestActionPrint", "ZestActionFail", "ZestActionGlobalVariableSet",
		"ZestActionScan", "ZestRequest", "ZestConditional", "ZestLoopString", "ZestLoopFile", "ZestLoopClientElements", "ZestLoopInteger", "ZestLoopRegex",
		"ZestAssignString", "ZestAssignFieldValue", "ZestAssignGlobalVariable", "ZestClientAssignCookie", "ZestControlReturn", "ZestControlLoopBreak", "ZestScript", "zestclientlaunch",
	} {
		// Also when it is switched off.
		_, _, bad := parseScript(Secret(script(`{"enabled":false,"script":"x","elementType":"`+kind+`"}`)), target().Scope)
		if bad == nil || bad.statement != 1 || bad.reason != ReasonStatement || bad.detail != kind {
			t.Errorf("%s: %+v", kind, bad)
		}
	}
	many := make([]string, maxStatements)
	for i := range many {
		many[i] = sendKeys("a")
	}
	for name, tt := range map[string]struct {
		raw       string
		statement int
		reason    Reason
	}{
		"not JSON":       {"<xml/>", -1, ReasonInvalid},
		"not a script":   {`{"statements":[]}`, -1, ReasonInvalid},
		"no page":        {strings.Replace(script(), launch, sendKeys("a"), 1), -1, ReasonInvalid},
		"other marks":    {strings.Replace(script(), `"tokenStart":"{{"`, `"tokenStart":"[["`, 1), -1, ReasonInvalid},
		"too many":       {script(many...), -1, ReasonOutOfRange},
		"too big":        {script(sendKeys(strings.Repeat("a", MaxScriptBytes))), -1, ReasonOutOfRange},
		"authentication": {strings.Replace(script(), `"authentication":[]`, `"authentication":[{"elementType":"ZestHttpAuthentication"}]`, 1), -1, ReasonStatement},
		"other host":     {script(`{"windowHandle":"w1","url":"https://evil.example.com/","elementType":"ZestClientWindowOpenUrl"}`), 1, ReasonOutOfScope},
		"mark as host":   {script(`{"windowHandle":"w1","url":"https://{{other}}/","elementType":"ZestClientWindowOpenUrl"}`), 1, ReasonInvalid},
		"file":           {script(`{"windowHandle":"w1","url":"file:///etc/passwd","elementType":"ZestClientWindowOpenUrl"}`), 1, ReasonInvalid},
		"no window":      {script(`{"url":"https://login.example.com/","elementType":"ZestClientWindowOpenUrl"}`), 1, ReasonInvalid},
		"no element":     {script(`{"windowHandle":"w1","elementType":"ZestClientElementClick"}`), 1, ReasonInvalid},
		"wrong type":     {script(`{"windowHandle":5,"elementType":"ZestClientElementClick"}`), 1, ReasonInvalid},
		"a number":       {script(`7`), 1, ReasonInvalid},
	} {
		_, _, bad := parseScript(Secret(tt.raw), target().Scope)
		if bad == nil || bad.statement != tt.statement || bad.reason != tt.reason {
			t.Errorf("%s: %+v", name, bad)
		}
	}
	// A name that is not one is not shown.
	_, _, bad := parseScript(Secret(script(`{"elementType":"<b>\n"}`)), target().Scope)
	if bad == nil || bad.detail != "" || !json.Valid([]byte(script())) {
		t.Errorf("%+v", bad)
	}
}
