package engine

import (
	"bytes"
	"encoding/json"
	"net/url"
	"regexp"
	"slices"
	"strconv"
	"strings"
	"unicode"

	"golang.org/x/net/html"
)

// document is what matters of an HTML page.
type document struct {
	// text is what a person sees, with single spaces.
	text   string
	links  []link
	hidden []field
	// form: there is a password field.
	form bool
	// code: there is a field for a one-time code.
	code    bool
	captcha bool
	csrf    string
}

type link struct{ href, text string }

type field struct{ name, value string }

const (
	maxLinks  = 500
	maxDetail = 200
	// maxRead is how much of a page is searched for a message.
	maxRead = 256 << 10
)

// read parses a page. The parser of x/net never fails on bad HTML.
func read(a *answer) document {
	var d document
	if kind := a.header.Get("Content-Type"); !strings.Contains(kind, "html") && (kind != "" || !bytes.HasPrefix(bytes.TrimSpace(a.body), []byte("<"))) {
		d.text = squeeze(string(a.body))
		return d
	}
	var text strings.Builder
	var fields, own []field
	var anchor *link
	skip, inForm, formHasPassword := "", false, false
	z := html.NewTokenizer(bytes.NewReader(a.body))
	for {
		kind := z.Next()
		if kind == html.ErrorToken {
			break
		}
		t := z.Token()
		attr := func(name string) string {
			for _, v := range t.Attr {
				if v.Key == name {
					return v.Val
				}
			}
			return ""
		}
		switch kind {
		case html.TextToken:
			if skip == "" {
				text.WriteString(t.Data)
				if anchor != nil {
					anchor.text += t.Data
				}
			}
		case html.StartTagToken, html.SelfClosingTagToken:
			if robotRE.MatchString(attr("class")) || robotRE.MatchString(attr("src")) || robotRE.MatchString(attr("id")) {
				d.captcha = true
			}
			switch t.Data {
			case "script", "style", "template", "noscript":
				if kind == html.StartTagToken {
					skip = t.Data
				}
			case "a":
				if href := attr("href"); href != "" && len(d.links) < maxLinks {
					d.links = append(d.links, link{href: href})
					anchor = &d.links[len(d.links)-1]
				}
			case "form":
				inForm, formHasPassword, own = true, false, nil
			case "meta":
				if n := strings.ToLower(attr("name")); n == "csrf-token" || n == "_csrf" {
					d.csrf = attr("content")
				}
			case "input", "button":
				switch f := (field{attr("name"), attr("value")}); strings.ToLower(attr("type")) {
				case "password":
					d.form, formHasPassword = true, true
				case "hidden":
					if f.name != "" {
						own = append(own, f)
						fields = append(fields, f)
					}
				case "submit", "button":
					text.WriteString(" " + f.value)
				case "", "text", "tel", "number":
					d.code = d.code || t.Data == "input" && (attr("autocomplete") == "one-time-code" || codeFieldRE.MatchString(attr("name")+" "+attr("id")))
				}
			}
			if t.Data != "a" && t.Data != "b" && t.Data != "span" {
				text.WriteByte(' ')
			}
		case html.EndTagToken:
			switch t.Data {
			case skip:
				skip = ""
			case "a":
				anchor = nil
			case "form":
				// Those of the form that signs in are the ones that count.
				if inForm && formHasPassword && d.hidden == nil {
					d.hidden = own
				}
				inForm = false
			}
			text.WriteByte(' ')
		}
	}
	if d.hidden == nil {
		d.hidden = fields
	}
	d.text = squeeze(text.String())
	return d
}

func squeeze(s string) string { return strings.Join(strings.Fields(s), " ") }

var (
	robotRE = regexp.MustCompile(`(?i)recaptcha|hcaptcha|h-captcha|turnstile|captcha`)
	// Ways to say that a login did not work.
	wrongRE = regexp.MustCompile(`(?i)\b(invalid|incorrect|wrong|failed|denied|not (valid|recogni[sz]ed|found|match)|do(es)?n[o']t match|unauthori[sz]ed|locked|disabled|expired|bad credentials|inv[aá]lid[ao]s?|incorrect[ao]s?|err[oó]ne[ao]s?|no (es|son) (correct|v[aá]lid)|bloquead[ao])`)
	codeRE  = regexp.MustCompile(`(?i)\b(one.?time|otp|totp|mfa|2fa|two.?factor|second factor|verification code|authenticat(or|ion) code|security code|c[oó]digo)\b`)
	// Names of the field for a one-time code, and pages that ask for one.
	codeFieldRE = regexp.MustCompile(`(^|[^A-Za-z])(?i:t?otp)([^a-z]|$)|[a-z]T?O(TP|tp)([^a-z]|$)|(?i:otp.?code|2fa|mfa|two.?factor|one.?time.?code|verification.?code|auth.?code|passcode)`)
	halfRE      = regexp.MustCompile(`(?i)2fa|mfa|\b(t?otp|challenge)\b|two.?factor|second.?factor|one.?time.?code|verif(y|ication).?(code|otp)`)
	// Ways to ask for something that only a person can do.
	personRE = regexp.MustCompile(`(?i)(sent (you )?(a|the|an) .{0,20}(code|link|email|message|sms)|text message|\bsms\b|check your (email|inbox|phone)|approve (the|this|your) .{0,20}(request|sign|notification)|push notification|passkey|security key|te hemos enviado|revisa tu (correo|m[oó]vil))`)
	// Links and buttons that end the session. Nothing here follows them.
	outRE = regexp.MustCompile(`(?i)(log|sign)[\s_\-+.]*(out|off)|cerrar[\s_\-+]*sesi[oó]n|\bdesconectar|d[eé]connexion|abmelden|\besci\b|terminar[\s_\-+]*sess[aã]o|\bsair\b`)
	// Links that usually need a session.
	ownRE = regexp.MustCompile(`(?i)account|profile|\bme\b|/me$|whoami|dashboard|settings|orders|\buser|cuenta|perfil|panel|admin|private|member`)
)

// complaint returns what an answer says of a login that did not work, or
// empty. Credentials are hidden before anything is cut: a part of one could
// not be found later.
func (e *engine) complaint(a *answer) string {
	var v any
	if json.Unmarshal(a.body, &v) == nil {
		return e.say(said(v, 0))
	}
	return e.sentence(a, wrongRE)
}

// say makes a text of the target fit to show, without what has to be hidden.
func (e *engine) say(text string) string { return cut(e.hide.Hide(text)) }

// sentence returns the piece of a page around what the expression finds.
func (e *engine) sentence(a *answer, re *regexp.Regexp) string {
	// First as it came: reading it joins spaces, also those of a password.
	b := *a
	if len(b.body) > maxRead {
		b.body = b.body[:maxRead]
	}
	b.body = []byte(e.hide.Hide(string(b.body)))
	if len(a.body) > maxRead {
		// A credential cut at the end was not found.
		b.body = b.body[:max(0, len(b.body)-maxRead/8)]
	}
	return cut(around(e.hide.Hide(read(&b).text), re))
}

// said looks for the message of an error in an answer in JSON.
func said(v any, depth int) string {
	if depth > 3 {
		return ""
	}
	switch v := v.(type) {
	case map[string]any:
		for _, k := range []string{"error_description", "message", "detail", "error", "errors", "title", "msg", "reason"} {
			if s := said(v[k], depth+1); s != "" {
				return s
			}
		}
	case []any:
		if len(v) > 0 {
			return said(v[0], depth+1)
		}
	case string:
		if depth > 0 && strings.TrimSpace(v) != "" {
			return v
		}
	}
	return ""
}

// around returns the piece of a text around what the expression finds.
func around(text string, re *regexp.Regexp) string {
	at := re.FindStringIndex(text)
	if at == nil {
		return ""
	}
	start := max(0, at[0]-80)
	if i := strings.LastIndexAny(text[start:at[0]], ".!?\n|"); i >= 0 {
		start += i + 1
	} else if start > 0 {
		if i := strings.IndexByte(text[start:at[0]], ' '); i >= 0 {
			start += i
		}
	}
	end := min(len(text), at[1]+120)
	if i := strings.IndexAny(text[at[1]:end], ".!?\n|"); i >= 0 {
		end = at[1] + i + 1
	} else if end < len(text) {
		if i := strings.LastIndexByte(text[at[1]:end], ' '); i > 0 {
			end = at[1] + i
		}
	}
	return strings.TrimSpace(text[start:end])
}

func cut(s string) string { return Cut(s, maxDetail) }

// Cut makes a text fit to show, in one line of most characters at most.
func Cut(s string, most int) string {
	s = strings.Map(func(r rune) rune {
		if unicode.IsControl(r) || unicode.Is(unicode.Cf, r) {
			return ' '
		}
		return r
	}, strings.ToValidUTF8(s, ""))
	s = squeeze(s)
	if r := []rune(s); len(r) > most {
		s = string(r[:most-1]) + "…"
	}
	return s
}

// at reads a value of an answer in JSON by its path, such as
// $.data.tokens[0]['access-token'].
func at(body []byte, path string) (string, bool) {
	var v any
	dec := json.NewDecoder(bytes.NewReader(body))
	dec.UseNumber()
	if dec.Decode(&v) != nil {
		return "", false
	}
	for _, m := range pathRE.FindAllStringSubmatch(path, -1) {
		if m[2] != "" {
			i, _ := strconv.Atoi(m[2])
			list, ok := v.([]any)
			if !ok || i >= len(list) {
				return "", false
			}
			v = list[i]
			continue
		}
		object, ok := v.(map[string]any)
		if !ok {
			return "", false
		}
		if v, ok = object[m[1]+m[3]]; !ok {
			return "", false
		}
	}
	switch v := v.(type) {
	case string:
		return v, v != ""
	case json.Number:
		return v.String(), true
	}
	return "", false
}

// The parts of a path that signin accepts.
var pathRE = regexp.MustCompile(`\.([A-Za-z0-9_-]+)|\[([0-9]{1,4})\]|\['([^'\\]+)'\]`)

// pages returns where the links of a page go, those that usually need a
// session first. None signs out.
func (e *engine) pages(a *answer) []*url.URL {
	var first, rest []*url.URL
	for _, l := range read(a).links {
		u, err := a.url.Parse(l.href)
		if err != nil || !e.allowed(u) || outRE.MatchString(l.href) || outRE.MatchString(l.text) {
			continue
		}
		u.Fragment = ""
		if ownRE.MatchString(u.Path) || ownRE.MatchString(l.text) {
			first = append(first, u)
		} else {
			rest = append(rest, u)
		}
	}
	return slices.Concat(first, rest)
}
