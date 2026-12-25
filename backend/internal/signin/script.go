package signin

import (
	"encoding/json"
	"errors"
	"regexp"
	"slices"
	"strings"

	"github.com/jtravesi/whisker/backend/internal/scope"
)

const (
	maxStatements = 500
	maxMillis     = 60_000
	maxShadowPath = 20
)

var (
	statementRE = regexp.MustCompile(`^[A-Za-z0-9_.]{1,64}$`)
	handleRE    = regexp.MustCompile(`^[A-Za-z0-9_-]{1,64}$`)
	markRE      = regexp.MustCompile(`\{\{([^{}]*)\}\}`)
)

// marks are the credentials that a text can ask for.
var marks = []string{"username", "password", "code"}

// element types that ZAP finds elements by.
var elementTypes = []string{"className", "cssSelector", "id", "linkText", "name", "partialLinkText", "tagName", "xpath"}

// scriptError says what is wrong with a script; statement is -1 when it is
// not one of its statements.
type scriptError struct {
	statement int
	reason    Reason
	detail    string
}

func (e *scriptError) Error() string { return "script refused: " + string(e.reason) }

type zestScript struct {
	About       string            `json:"about"`
	ZestVersion string            `json:"zestVersion"`
	Title       string            `json:"title"`
	Description string            `json:"description"`
	Type        string            `json:"type"`
	Parameters  zestVariables     `json:"parameters"`
	Statements  []json.RawMessage `json:"statements"`
	// Authentication would have credentials for HTTP requests.
	Authentication []json.RawMessage `json:"authentication"`
	Index          int               `json:"index"`
	Enabled        bool              `json:"enabled"`
	ElementType    string            `json:"elementType"`
}

type zestVariables struct {
	TokenStart  string            `json:"tokenStart"`
	TokenEnd    string            `json:"tokenEnd"`
	Tokens      map[string]string `json:"tokens"`
	ElementType string            `json:"elementType"`
}

// Statement has the fields of every statement that is allowed. Those a type
// does not use are not copied.
type Statement struct {
	Comment        *string   `json:"comment,omitempty"`
	WindowHandle   *string   `json:"windowHandle,omitempty"`
	BrowserType    *string   `json:"browserType,omitempty"`
	URL            *string   `json:"url,omitempty"`
	Headless       *bool     `json:"headless,omitempty"`
	Regex          *bool     `json:"regex,omitempty"`
	Type           *string   `json:"type,omitempty"`
	Element        *string   `json:"element,omitempty"`
	ShadowPath     *[]string `json:"shadowPath,omitempty"`
	WaitForMsec    *int      `json:"waitForMsec,omitempty"`
	Value          *string   `json:"value,omitempty"`
	X              *int      `json:"x,omitempty"`
	Y              *int      `json:"y,omitempty"`
	FrameIndex     *int      `json:"frameIndex,omitempty"`
	FrameName      *string   `json:"frameName,omitempty"`
	Parent         *bool     `json:"parent,omitempty"`
	SleepInSeconds *int      `json:"sleepInSeconds,omitempty"`
	Milliseconds   *int      `json:"milliseconds,omitempty"`
	Index          int       `json:"index"`
	Enabled        *bool     `json:"enabled"`
	ElementType    string    `json:"elementType"`
}

var errStatement = errors.New("invalid statement")

// parseScript checks a script recorded with ZAP's browser extension (Zest)
// and writes it again with only what is allowed: statements that drive the
// browser, on the hosts of the target. Whatever whisker does not know, such
// as capabilities of the browser, is left out or refused.
func parseScript(raw Secret, sc scope.Scope) (Secret, Script, *scriptError) {
	invalid := &scriptError{statement: -1, reason: ReasonInvalid}
	if len(raw) > MaxScriptBytes {
		return "", Script{}, &scriptError{statement: -1, reason: ReasonOutOfRange}
	}
	var in zestScript
	if err := json.Unmarshal([]byte(raw), &in); err != nil || in.ElementType != "ZestScript" || len(in.Parameters.Tokens) > maxStatements {
		return "", Script{}, invalid
	}
	// Other marks would hide what the script asks for.
	if p := in.Parameters; (p.TokenStart != "" && p.TokenStart != "{{") || (p.TokenEnd != "" && p.TokenEnd != "}}") {
		return "", Script{}, invalid
	}
	if len(in.Statements) > maxStatements {
		return "", Script{}, &scriptError{statement: -1, reason: ReasonOutOfRange}
	}
	if len(in.Authentication) > 0 {
		return "", Script{}, &scriptError{statement: -1, reason: ReasonStatement, detail: elementType(in.Authentication[0])}
	}
	out := zestScript{
		ZestVersion: "0.8", Title: "Sign in", Type: "StandAlone", Enabled: true, ElementType: "ZestScript",
		Parameters: zestVariables{TokenStart: "{{", TokenEnd: "}}", Tokens: map[string]string{}, ElementType: "ZestVariables"},
		Statements: []json.RawMessage{}, Authentication: []json.RawMessage{},
	}
	var facts Script
	used, launched := map[string]bool{}, false
	for k, v := range in.Parameters.Tokens {
		// whisker gives the credentials their value.
		if !slices.Contains(marks, k) {
			out.Parameters.Tokens[k] = v
			for _, m := range markRE.FindAllStringSubmatch(v, -1) {
				used[m[1]] = true
			}
		}
	}
	for i, r := range in.Statements {
		var st Statement
		if err := json.Unmarshal(r, &st); err != nil {
			return "", Script{}, &scriptError{statement: i, reason: ReasonInvalid}
		}
		clean, reason := st.clean(sc)
		if reason != "" {
			return "", Script{}, &scriptError{statement: i, reason: reason, detail: elementType(r)}
		}
		if st.Enabled != nil && !*st.Enabled {
			continue
		}
		launched = launched || clean.ElementType == "ZestClientLaunch"
		clean.Index = len(out.Statements) + 1
		b, err := json.Marshal(clean)
		if err != nil {
			return "", Script{}, invalid
		}
		out.Statements = append(out.Statements, b)
		if clean.ElementType == "ZestClientLaunch" || clean.ElementType == "ZestClientWindowOpenUrl" {
			if u, err := parsePageURL(*clean.URL); err == nil && !slices.Contains(facts.Hosts, u.Host) {
				facts.Hosts = append(facts.Hosts, u.Host)
			}
		}
		for _, v := range []*string{clean.Value, clean.Element, clean.URL} {
			if v != nil {
				for _, m := range markRE.FindAllStringSubmatch(*v, -1) {
					used[m[1]] = true
				}
			}
		}
	}
	if !launched {
		return "", Script{}, invalid
	}
	facts.Statements = len(out.Statements)
	for _, m := range marks {
		if used[m] {
			facts.Marks = append(facts.Marks, m)
		}
	}
	b, err := json.Marshal(out)
	if err != nil {
		return "", Script{}, invalid
	}
	return Secret(b), facts, nil
}

// elementType names a statement in an error, when its name is one.
func elementType(raw json.RawMessage) string {
	var e struct {
		ElementType string `json:"elementType"`
	}
	if json.Unmarshal(raw, &e) != nil || !statementRE.MatchString(e.ElementType) {
		return ""
	}
	return e.ElementType
}

// clean returns the statement with only the fields of its type, or why it is
// refused.
func (st Statement) clean(sc scope.Scope) (Statement, Reason) {
	yes := true
	out := Statement{ElementType: st.ElementType, Enabled: &yes}
	var err error
	window := func() {
		if st.WindowHandle == nil || !handleRE.MatchString(*st.WindowHandle) {
			err = errStatement
		}
		out.WindowHandle = st.WindowHandle
	}
	wait := func() { out.WaitForMsec = clamp(st.WaitForMsec, maxMillis) }
	element := func() {
		window()
		wait()
		if st.Type == nil || !slices.Contains(elementTypes, *st.Type) || !short(st.Element, maxValue) || *st.Element == "" {
			err = errStatement
			return
		}
		out.Type, out.Element = st.Type, st.Element
		if st.ShadowPath != nil && len(*st.ShadowPath) > 0 {
			if len(*st.ShadowPath) > maxShadowPath {
				err = errStatement
			}
			out.ShadowPath = st.ShadowPath
		}
	}
	switch st.ElementType {
	case "ZestComment":
		empty := ""
		out.Comment = &empty // it could have a password
	case "ZestActionSleep":
		out.Milliseconds = clamp(st.Milliseconds, maxMillis)
	case "ZestClientLaunch", "ZestClientWindowOpenUrl":
		window()
		if st.URL == nil {
			return Statement{}, ReasonInvalid
		}
		u, urlErr := parsePageURL(*st.URL)
		if urlErr != nil {
			return Statement{}, ReasonInvalid
		}
		if !reaches(sc, u) {
			return Statement{}, ReasonOutOfScope
		}
		out.URL = &u.Text
		if st.ElementType == "ZestClientLaunch" {
			browser := "firefox"
			out.BrowserType, out.Headless = &browser, &yes
		}
	case "ZestClientWindowHandle":
		window()
		if !short(st.URL, scope.MaxURLBytes) {
			err = errStatement
		}
		out.URL, out.Regex = st.URL, st.Regex
	case "ZestClientWindowClose":
		window()
		out.SleepInSeconds = clamp(st.SleepInSeconds, maxMillis/1000)
	case "ZestClientWindowResize":
		window()
		out.X, out.Y = clamp(st.X, 4096), clamp(st.Y, 4096)
	case "ZestClientSwitchToFrame":
		window()
		wait()
		if st.FrameName != nil && !short(st.FrameName, maxText) {
			err = errStatement
		}
		out.FrameIndex, out.FrameName, out.Parent = st.FrameIndex, st.FrameName, st.Parent
	case "ZestClientElementSendKeys":
		element()
		if !short(st.Value, maxValue) {
			err = errStatement
		}
		out.Value = st.Value
	case "ZestClientElementClick", "ZestClientElementClear", "ZestClientElementSubmit", "ZestClientElementMouseOver", "ZestClientElementScrollTo":
		element()
	case "ZestClientElementScroll":
		element()
		out.X, out.Y = st.X, st.Y
	default:
		return Statement{}, ReasonStatement
	}
	if err != nil {
		return Statement{}, ReasonInvalid
	}
	return out, ""
}

func short(s *string, limit int) bool { return s != nil && len(*s) <= limit }

func clamp(n *int, limit int) *int {
	if n == nil {
		return nil
	}
	v := max(0, min(*n, limit))
	return &v
}

// fileName keeps the name of an uploaded file, to show it.
func fileName(s string) string {
	if i := strings.LastIndexAny(s, `/\`); i >= 0 {
		s = s[i+1:]
	}
	return display(s, maxText)
}
