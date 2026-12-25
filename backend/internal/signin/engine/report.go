// Package engine signs in to a target as a test user, inside a job's
// container (F-008). The credentials come through the gateway's handover, and
// everything it asks for goes through the gateway, which has the scope.
//
// It signs in once: a login that fails is never tried again here, so that the
// account is not locked. It does not say that it is signed in because the
// login ended well, but because the application answers something else.
package engine

import (
	"encoding/json"
	"net/url"
	"time"

	"github.com/jtravesi/whisker/backend/internal/scope"
	"github.com/jtravesi/whisker/backend/internal/signin"
)

// ConfigEnv is the variable with the Config of a login test.
const ConfigEnv = "WHISKER_LOGIN_TEST"

// Config is a job without its credentials.
type Config struct {
	Method   signin.Method   `json:"method"`
	Settings signin.Settings `json:"settings"`
	StartURL string          `json:"start_url"`
	Scope    scope.Scope     `json:"scope"`
	// LastCode is the number of the last one-time code that was used, which
	// is never used again.
	LastCode int64 `json:"last_code"`
	// Seconds is the time limit.
	Seconds int64 `json:"seconds"`
}

// Credentials are what the handover has, as JSON.
type Credentials map[signin.Kind]string

// Step is a part of signing in.
type Step string

// Steps, in order. A method has only some of them.
const (
	StepOpen     Step = "open_page"
	StepUsername Step = "username"
	StepPassword Step = "password"
	StepCode     Step = "code"
	// StepSend is the login request, the one to the token URL, or the first
	// one with HTTP authentication, a token or a certificate.
	StepSend Step = "send_request"
	// StepActions are the steps of a person in a login page, and StepScript
	// the statements of a recorded script.
	StepActions Step = "steps"
	StepScript  Step = "script"
	StepCheck   Step = "check_session"
)

// Steps returns those of a method, to show what is left.
func Steps(m signin.Method, s signin.Settings) []Step {
	switch m {
	case signin.MethodPage:
		if s.Page != nil && len(s.Page.Steps) > 0 {
			return []Step{StepOpen, StepActions, StepCheck}
		}
		if s.TOTP != nil {
			return []Step{StepOpen, StepUsername, StepPassword, StepCode, StepCheck}
		}
		return []Step{StepOpen, StepUsername, StepPassword, StepCheck}
	case signin.MethodScript:
		return []Step{StepScript, StepCheck}
	case signin.MethodRequest:
		if s.Request != nil && s.Request.OpenFirst != "" {
			return []Step{StepOpen, StepSend, StepCheck}
		}
	}
	return []Step{StepSend, StepCheck}
}

// State is how a step goes.
type State string

// States.
const (
	Running State = "running"
	Done    State = "done"
	// Skipped: it was not needed, such as a code that the page did not ask
	// for.
	Skipped State = "skipped"
)

// Line is one line of the output: exactly one of its fields is set. The
// Result is the last one.
type Line struct {
	Progress *Progress `json:"progress,omitempty"`
	// Code is the number of the one-time code that is about to be used.
	Code   int64   `json:"code,omitempty"`
	Result *Result `json:"result,omitempty"`
}

// Progress says that a step starts or ends.
type Progress struct {
	Step   Step  `json:"step"`
	State  State `json:"state"`
	Millis int64 `json:"millis,omitempty"`
}

// Status is how a login test ends.
type Status string

// Statuses.
const (
	Passed       Status = "passed"
	NotConfirmed Status = "not_confirmed"
	Failed       Status = "failed"
)

// Reason says why it failed, or was not confirmed.
type Reason string

// Reasons (F-008).
const (
	ReasonPage        Reason = "page_not_reached"
	ReasonField       Reason = "field_not_found"
	ReasonCredentials Reason = "credentials_refused"
	ReasonCode        Reason = "code_refused"
	ReasonCertificate Reason = "certificate_refused"
	ReasonPerson      Reason = "person_needed"
	ReasonHost        Reason = "host_out_of_scope"
	ReasonNoSession   Reason = "no_session"
	ReasonTimeout     Reason = "timeout"

	// ReasonSame: no page changes with the session.
	ReasonSame Reason = "nothing_changes"
	// ReasonCheck: the person's check says the same with and without it: its
	// text is always there, or never.
	ReasonCheck Reason = "check_always_same"
)

// Result is how it ended. Texts that come from the target are hidden and cut.
type Result struct {
	Status Status `json:"status"`
	Step   Step   `json:"step"`
	// Index is the person's step or the statement of the script, from 0.
	Index  *int   `json:"index,omitempty"`
	Reason Reason `json:"reason,omitempty"`
	// Detail is what the target said, or what was not found.
	Detail string `json:"detail,omitempty"`
	// Gateway is its reason when the request did not reach the target.
	Gateway string `json:"gateway,omitempty"`
	// URL is the page of the failure, or the last one.
	URL string `json:"url,omitempty"`
	// Host is the one that is out of the scope.
	Host  *scope.Host `json:"host,omitempty"`
	Proof *Proof      `json:"proof,omitempty"`
	// Ends is when the session or its token ends, if it says so.
	Ends *time.Time `json:"ends,omitempty"`
	// Picture is the last page, as a PNG, when it did not pass.
	Picture []byte `json:"picture,omitempty"`
}

// Proof is a page that changes with the session.
type Proof struct {
	URL string `json:"url"`
	// Shows is a text that is only there with the session, and Lacks one that
	// is only there without it. SignInForm: there is only one without it.
	Shows      string `json:"shows,omitempty"`
	Lacks      string `json:"lacks,omitempty"`
	SignInForm bool   `json:"sign_in_form,omitempty"`
	With       Answer `json:"with"`
	Without    Answer `json:"without"`
	// Cookies are the names of the new ones, and Headers those of the headers
	// that carry the session.
	Cookies []string `json:"cookies,omitempty"`
	Headers []string `json:"headers,omitempty"`
	// page is the URL as it was asked for.
	page *url.URL
}

// Answer is what a page said.
type Answer struct {
	// Status is 0 when the target refused the connection, for lack of the
	// client certificate.
	Status int `json:"status"`
	// Location is where it redirects to, without the query.
	Location string `json:"location,omitempty"`
}

// failure is an error with what the person has to know.
type failure struct {
	reason  Reason
	detail  string
	gateway string
	url     string
	host    *scope.Host
}

func (f *failure) Error() string { return "could not sign in: " + string(f.reason) }

// Handover returns the credentials as the job reads them.
func Handover(creds map[signin.Kind]signin.Secret) ([]byte, error) {
	return json.Marshal(ForJob(creds))
}

// ForJob are the credentials that the job gets. The certificate is not one of
// them: only the gateway has it.
func ForJob(creds map[signin.Kind]signin.Secret) Credentials {
	out := Credentials{}
	for k, v := range creds {
		if k != signin.KindCertificate {
			out[k] = v.Reveal()
		}
	}
	return out
}
