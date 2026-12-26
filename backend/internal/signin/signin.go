// Package signin describes how a test user signs in to a target (F-008): the
// methods, their settings, their credentials, and what makes them valid. It
// has no database: internal/testusers stores them, and what signs in reads
// them.
//
// Settings can be read by the Managers of the project. Credentials cannot be
// read by anyone (SEC-41): they have a type that hides them, and are stored
// apart and encrypted.
package signin

import (
	"encoding/json"
	"fmt"
	"log/slog"
	"strings"
	"time"

	"github.com/jtravesi/whisker/backend/internal/scope"
)

// Method is a way to sign in.
type Method string

// Methods.
const (
	// MethodPage fills a login page with a headless browser.
	MethodPage Method = "login_page"
	// MethodRequest sends a request with the credentials.
	MethodRequest Method = "login_request"
	// MethodOAuth gets a token from an OAuth 2.0 token URL.
	MethodOAuth Method = "oauth2"
	// MethodHTTP is Basic, Digest or NTLM.
	MethodHTTP Method = "http_auth"
	// MethodToken sends headers or cookies that a person got by hand.
	MethodToken Method = "token"
	// MethodCertificate is the client certificate alone.
	MethodCertificate Method = "client_certificate"
	// MethodScript replays a login recorded with ZAP's browser extension.
	MethodScript Method = "recorded_script"
)

// Limits (docs/specs.md, F-008).
const (
	MaxNameLength      = 64
	MaxSteps           = 20
	MaxTokens          = 10
	MaxScriptBytes     = 1 << 20
	MaxCertificateFile = 100 << 10

	maxUsername = 256
	maxSecret   = 1024
	maxValue    = 8192
	maxBody     = 10_000
	maxSelector = 500
	maxText     = 200
	maxScopes   = 1000
	maxWait     = 60
)

// Secret is a credential. It prints as [hidden] wherever it ends up; only
// Reveal gives its value.
type Secret string

const hidden = "[hidden]"

// Reveal returns the value, to store it encrypted or to sign in.
func (s Secret) Reveal() string { return string(s) }

// Format hides the value from every verb of fmt.
func (Secret) Format(f fmt.State, _ rune) { _, _ = f.Write([]byte(hidden)) }

// LogValue hides the value from slog.
func (Secret) LogValue() slog.Value { return slog.StringValue(hidden) }

// MarshalJSON hides the value from encoding/json.
func (Secret) MarshalJSON() ([]byte, error) { return json.Marshal(hidden) }

// Settings is how a test user signs in, without its credentials. Only the
// block of its method is set, and the options it has.
type Settings struct {
	Username string    `json:"username,omitempty"`
	Page     *Page     `json:"login_page,omitempty"`
	Request  *Request  `json:"login_request,omitempty"`
	OAuth    *OAuth    `json:"oauth2,omitempty"`
	HTTP     *HTTPAuth `json:"http_auth,omitempty"`
	Tokens   *Tokens   `json:"token,omitempty"`
	Script   *Script   `json:"recorded_script,omitempty"`

	TOTP        *TOTP        `json:"totp,omitempty"`
	Certificate *Certificate `json:"certificate,omitempty"`
	// Check is how to know that it is signed in; nil when whisker finds out.
	Check *Check `json:"check,omitempty"`
}

// Page is a login page. Without steps the browser finds the fields by itself.
type Page struct {
	URL   string `json:"url"`
	Steps []Step `json:"steps,omitempty"`
}

// Action is what a step does.
type Action string

// Actions.
const (
	ActionClick    Action = "click"
	ActionUsername Action = "username"
	ActionPassword Action = "password"
	ActionCode     Action = "code"
	// ActionValue types a value of its own, which is a credential.
	ActionValue Action = "value"
	// ActionEnter presses Enter on the focused field.
	ActionEnter Action = "enter"
	ActionWait  Action = "wait"
)

// Step is something the browser does in a login page.
type Step struct {
	Action Action `json:"action"`
	// Selector is CSS, or an XPath starting with a slash.
	Selector string `json:"selector,omitempty"`
	// Seconds is for ActionWait.
	Seconds int `json:"seconds,omitempty"`
}

// Request is a request that signs in. Its body has marks for the
// credentials, such as {{password}}.
type Request struct {
	HTTPMethod string `json:"http_method"`
	URL        string `json:"url"`
	// OpenFirst is a page to open before, for its cookies and hidden fields.
	OpenFirst string `json:"open_first,omitempty"`
	JSON      bool   `json:"json"`
	Body      string `json:"body"`
	// Token is set when the answer is a token instead of cookies.
	Token *AnswerToken `json:"token,omitempty"`
	Goes  Destination  `json:"goes"`
}

// Destination is where the token that a sign-in gets is sent: the allowed
// hosts that the target had when the credentials were typed. A host added
// later does not get it until they are typed again (SEC-44).
type Destination struct {
	Hosts []scope.Host `json:"hosts"`
	// Secure is whether the start URL was https then: the token only goes
	// over https if it was.
	Secure bool `json:"secure"`
}

// AnswerToken says where a token is in an answer and how it is sent.
type AnswerToken struct {
	// Location is a JSON path ($.access_token) or the name of a header.
	Location string `json:"location"`
	// Header is "Authorization: Bearer {{token}}".
	Header string `json:"header"`
}

// OAuth is a token URL of OAuth 2.0.
type OAuth struct {
	TokenURL string `json:"token_url"`
	// PasswordGrant, or client credentials.
	PasswordGrant bool   `json:"password_grant"`
	ClientID      string `json:"client_id"`
	Scopes        string `json:"scopes,omitempty"`
	// BasicHeader sends the client's credentials in an HTTP Basic header
	// instead of the body.
	BasicHeader bool        `json:"basic_header"`
	Goes        Destination `json:"goes"`
}

// Scheme is one of HTTP authentication.
type Scheme string

// Schemes.
const (
	SchemeBasic  Scheme = "basic"
	SchemeDigest Scheme = "digest"
	SchemeNTLM   Scheme = "ntlm"
)

// HTTPAuth answers the browser's own sign-in box.
type HTTPAuth struct {
	Scheme Scheme `json:"scheme"`
	Domain string `json:"domain,omitempty"`
	// Host receives the credentials: the start URL's when they were typed.
	// If the target starts somewhere else, they have to be typed again.
	Host scope.Host `json:"host"`
	// Secure is whether the start URL was https then.
	Secure bool `json:"secure"`
}

// Tokens are headers and cookies, and the hosts that receive them.
type Tokens struct {
	Items []TokenItem  `json:"items"`
	Hosts []scope.Host `json:"hosts"`
	// Secure is whether the start URL was https when they were typed: they
	// are asked for again before they go to one without it.
	Secure bool `json:"secure"`
}

// TokenItem is a header or a cookie, without its value.
type TokenItem struct {
	Cookie bool   `json:"cookie"`
	Name   string `json:"name"`
	// ExpiresAt is known only for tokens that say it.
	ExpiresAt *time.Time `json:"expires_at,omitempty"`
}

// TokenExpiry is when the first of the pasted tokens ends, if they say so.
func (s Settings) TokenExpiry() *time.Time {
	if s.Tokens == nil {
		return nil
	}
	var first *time.Time
	for _, i := range s.Tokens.Items {
		if i.ExpiresAt != nil && (first == nil || i.ExpiresAt.Before(*first)) {
			first = i.ExpiresAt
		}
	}
	return first
}

// Script is what is known of a recorded script, which is a credential.
type Script struct {
	FileName   string `json:"file_name"`
	Statements int    `json:"statements"`
	// Marks are the credentials it asks for: username, password, code.
	Marks []string `json:"marks,omitempty"`
	// Hosts are those of the pages it opens.
	Hosts []scope.Host `json:"hosts"`
}

// TOTP is how the one-time codes are made from the seed.
type TOTP struct {
	Algorithm string `json:"algorithm"` // SHA1, SHA256 or SHA512
	Digits    int    `json:"digits"`
	Period    int    `json:"period"`
}

// Certificate is a client certificate: who receives it and what it says.
type Certificate struct {
	Hosts    []scope.Host `json:"hosts"`
	Subject  string       `json:"subject"`
	Issuer   string       `json:"issuer"`
	NotAfter time.Time    `json:"not_after"`
}

// Check is a text that tells whether the test user is signed in.
type Check struct {
	URL  string `json:"url"`
	Text string `json:"text"`
	// SignedOut: the text is there only when it is not signed in.
	SignedOut bool `json:"signed_out"`
}

// Kind names a credential of a test user. Each one is stored on its own.
type Kind string

// Kinds. Those of headers and cookies have their name: see TokenItem.Kind.
const (
	KindPassword     Kind = "password"
	KindClientSecret Kind = "client_secret"
	KindTOTPSeed     Kind = "totp_seed"
	// KindStepValues has the values of the steps that type one, as JSON.
	KindStepValues Kind = "step_values"
	KindScript     Kind = "script"
	// KindCertificate has the certificate, its chain and its key, as PEM.
	KindCertificate Kind = "certificate"

	headerPrefix = "header:"
	cookiePrefix = "cookie:"
)

// Kind returns the kind of the item's value.
func (i TokenItem) Kind() Kind {
	if i.Cookie {
		return Kind(cookiePrefix + i.Name)
	}
	return Kind(headerPrefix + strings.ToLower(i.Name))
}

// Credentials is what a person types or uploads. What is left empty keeps
// the saved value, when that is allowed.
type Credentials struct {
	Password     Secret
	ClientSecret Secret
	// TOTPSeed is Base32 text or an otpauth:// address.
	TOTPSeed Secret
	// StepValues has one value for each step that types one: all or none.
	StepValues []Secret
	// TokenValues go with Settings.Tokens.Items, in order.
	TokenValues []Secret
	Script      Secret
}

// Input is what a person writes about a test user.
type Input struct {
	Name        string
	Method      Method
	Settings    Settings
	Credentials Credentials
}

// Field is a part of a test user that can be wrong. Values are those of the
// API contract.
type Field string

// Fields.
const (
	FieldName                Field = "name"
	FieldMethod              Field = "method"
	FieldUsername            Field = "username"
	FieldPassword            Field = "password"
	FieldLoginURL            Field = "login_url"
	FieldSteps               Field = "steps"
	FieldStepValues          Field = "step_values"
	FieldRequestURL          Field = "request_url"
	FieldOpenFirst           Field = "open_first"
	FieldRequestBody         Field = "request_body"
	FieldTokenLocation       Field = "token_location"
	FieldTokenHeader         Field = "token_header"
	FieldTokenURL            Field = "token_url"
	FieldClientID            Field = "client_id"
	FieldClientSecret        Field = "client_secret"
	FieldScopes              Field = "scopes"
	FieldDomain              Field = "domain"
	FieldTokens              Field = "tokens"
	FieldTokenValues         Field = "token_values"
	FieldTokenHosts          Field = "token_hosts"
	FieldScript              Field = "script"
	FieldTOTP                Field = "totp"
	FieldTOTPSeed            Field = "totp_seed"
	FieldCertificate         Field = "certificate"
	FieldCertificatePassword Field = "certificate_password"
	FieldCertificateHosts    Field = "certificate_hosts"
	FieldCheckURL            Field = "check_url"
	FieldCheckText           Field = "check_text"
)

// Reason says what is wrong with a field.
type Reason string

// Reasons.
const (
	ReasonInvalid    Reason = "invalid"
	ReasonRequired   Reason = "required"
	ReasonOutOfRange Reason = "out_of_range"
	ReasonDuplicate  Reason = "duplicate"
	// ReasonOutOfScope: the address is not one of the target's.
	ReasonOutOfScope Reason = "out_of_scope"
	// ReasonAgain: there was a saved value, but it cannot be used for this
	// (SEC-44) or cannot be read any more.
	ReasonAgain Reason = "required_again"
	// ReasonNotAllowed: this method has no use for it.
	ReasonNotAllowed Reason = "not_allowed"
	// ReasonNoCode: there is a one-time code, and nowhere to send it.
	ReasonNoCode Reason = "code_missing"
	// ReasonNoTOTP: a code is asked for, and there is no seed.
	ReasonNoTOTP Reason = "totp_missing"
	// ReasonStatement: a script has a statement that is not allowed.
	ReasonStatement     Reason = "statement_not_allowed"
	ReasonWrongPassword Reason = "wrong_password"
	ReasonNoPrivateKey  Reason = "no_private_key"
	ReasonKeyEncrypted  Reason = "key_encrypted"
)

// FieldError is one thing wrong with what the person wrote.
type FieldError struct {
	Field Field
	// Index is the position in the fields that are lists, or the statement
	// of a script.
	Index  *int
	Reason Reason
	// Detail is the type of the statement that is not allowed. It never has
	// a credential.
	Detail string
}

// InvalidError lists everything that is wrong.
type InvalidError struct{ Fields []FieldError }

func (e *InvalidError) Error() string {
	return fmt.Sprintf("invalid test user: %d fields", len(e.Fields))
}

func (e *InvalidError) add(f Field, r Reason) {
	e.Fields = append(e.Fields, FieldError{Field: f, Reason: r})
}

func (e *InvalidError) addAt(f Field, i int, r Reason) {
	e.Fields = append(e.Fields, FieldError{Field: f, Index: &i, Reason: r})
}
