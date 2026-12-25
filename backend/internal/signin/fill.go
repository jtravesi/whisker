package signin

import (
	"encoding/json"
	"errors"
	"slices"
	"strings"

	"github.com/jtravesi/whisker/backend/internal/scope"
)

// Fill replaces the marks of a text, such as {{password}}, with what value
// returns. It reads the text once: a mark inside a value stays as it is, so
// a credential cannot ask for another. Unknown marks stay too.
func Fill(text string, value func(mark string) (string, bool)) string {
	return FillAt(text, func(m string, _ int) (string, bool) { return value(m) })
}

// FillAt is Fill with the place of each mark in the text.
func FillAt(text string, value func(mark string, at int) (string, bool)) string {
	var b strings.Builder
	done := 0
	for _, m := range markRE.FindAllStringSubmatchIndex(text, -1) {
		if v, ok := value(text[m[2]:m[3]], m[0]); ok {
			b.WriteString(text[done:m[0]])
			b.WriteString(v)
			done = m[1]
		}
	}
	b.WriteString(text[done:])
	return b.String()
}

// Literals returns what a text has around its marks.
func Literals(text string) []string { return markRE.Split(text, -1) }

// StoredScript is a recorded script that was checked when it was saved.
type StoredScript struct {
	Statements []Statement
	// Values are those of the marks that the script defines itself. They can
	// have the marks of the credentials.
	Values map[string]string
}

// ReadScript reads a script as parseScript stored it.
func ReadScript(raw Secret) (StoredScript, error) {
	invalid := errors.New("invalid stored script") // never what it has
	var in zestScript
	if json.Unmarshal([]byte(raw.Reveal()), &in) != nil {
		return StoredScript{}, invalid
	}
	out := StoredScript{Values: in.Parameters.Tokens}
	for _, r := range in.Statements {
		var st Statement
		if json.Unmarshal(r, &st) != nil {
			return StoredScript{}, invalid
		}
		out.Statements = append(out.Statements, st)
	}
	return out, nil
}

// Outdated says whether something changed in the target since the
// credentials were typed, so that they would go to a place they were not
// typed for, or to one that the target no longer has (SEC-44). They have to be
// typed again then.
func (s Settings) Outdated(t Target) bool {
	all := slices.Concat(t.Scope.Hosts, t.Scope.SignIn)
	outside := func(raw string, parse func(string) (scope.URL, error)) bool {
		if raw == "" {
			return false
		}
		u, err := parse(raw)
		return err != nil || !reaches(t.Scope, u)
	}
	switch {
	case s.Page != nil && outside(s.Page.URL, parsePageURL),
		s.Request != nil && (outside(s.Request.URL, scope.ParseURL) || outside(s.Request.OpenFirst, scope.ParseURL) || s.Request.Goes.outdated(t)),
		s.OAuth != nil && (outside(s.OAuth.TokenURL, scope.ParseURL) || s.OAuth.Goes.outdated(t)),
		s.HTTP != nil && (s.HTTP.Host != t.Start || s.HTTP.Secure && !t.Secure),
		s.Tokens != nil && (!within(s.Tokens.Hosts, t.Scope.Hosts) || s.Tokens.Secure && !t.Secure),
		s.Script != nil && !within(s.Script.Hosts, all),
		s.Certificate != nil && !within(s.Certificate.Hosts, all):
		return true
	}
	if s.Check == nil {
		return false
	}
	u, err := scope.ParseURL(s.Check.URL)
	return err != nil || !t.Scope.Allows(u.Host, u.Path)
}

// outdated: a host that the target lost is not a reason, because the token
// just does not go there. One that it gained does not get it either.
func (d Destination) outdated(t Target) bool {
	return d.Secure && !t.Secure || !slices.ContainsFunc(d.Hosts, func(h scope.Host) bool { return slices.Contains(t.Scope.Hosts, h) })
}
