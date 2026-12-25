package engine

import (
	"bytes"
	"context"
	"crypto/tls"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/url"
	"slices"
	"strconv"
	"strings"
	"time"
	"unicode/utf8"

	"golang.org/x/net/html/charset"

	"github.com/jtravesi/whisker/backend/internal/gateway"
	"github.com/jtravesi/whisker/backend/internal/scope"
)

const (
	maxRedirects = 10
	maxPage      = 2 << 20
	pageTimeout  = 30 * time.Second
	userAgent    = "Mozilla/5.0 (X11; Linux x86_64; rv:140.0) Gecko/20100101 Firefox/140.0"
)

// blockedError is the gateway's answer when a request does not reach the
// target.
type blockedError struct {
	reason gateway.Reason
	url    string
}

func (e *blockedError) Error() string { return "the gateway says " + string(e.reason) }

// newTransport returns the way to the target: the gateway's proxy, on the
// scan's socket.
func newTransport(socket string) *http.Transport {
	var d net.Dialer
	return &http.Transport{
		Proxy: http.ProxyURL(&url.URL{Scheme: "http", Host: "gateway"}),
		DialContext: func(ctx context.Context, _, _ string) (net.Conn, error) {
			return d.DialContext(ctx, "unix", socket)
		},
		// At the other end there is only the gateway, which checks the
		// certificate of the target.
		TLSClientConfig: &tls.Config{InsecureSkipVerify: true, MinVersion: tls.VersionTLS12}, //nolint:gosec // G402: see above
		OnProxyConnectResponse: func(_ context.Context, _ *url.URL, r *http.Request, resp *http.Response) error {
			if why := resp.Header.Get(gateway.Header); why != "" {
				return &blockedError{reason: gateway.Reason(why), url: "https://" + strings.TrimSuffix(r.Host, ":443") + "/"}
			}
			return nil
		},
		MaxResponseHeaderBytes: 1 << 20,
		DisableCompression:     true,
		IdleConnTimeout:        time.Minute,
	}
}

// way sends requests, and returns the answers of the gateway as errors.
type way struct{ next http.RoundTripper }

func (w way) RoundTrip(r *http.Request) (*http.Response, error) {
	resp, err := w.next.RoundTrip(r)
	if err != nil {
		var blocked *blockedError
		if errors.As(err, &blocked) {
			return nil, blocked
		}
		return nil, err
	}
	if why := resp.Header.Get(gateway.Header); why != "" {
		_ = resp.Body.Close()
		u := *r.URL
		u.RawQuery, u.Fragment = "", ""
		return nil, &blockedError{reason: gateway.Reason(why), url: u.String()}
	}
	return resp, nil
}

// answer is a response, read.
type answer struct {
	url    *url.URL
	status int
	header http.Header
	body   []byte
}

func (a *answer) ok() bool { return a.status >= 200 && a.status < 300 }

// location is where it redirects to, or nil.
func (a *answer) location() *url.URL {
	if a.status < 300 || a.status > 399 {
		return nil
	}
	raw := a.header.Get("Location")
	if raw == "" {
		return nil
	}
	u, err := a.url.Parse(raw)
	if err != nil || (u.Scheme != "http" && u.Scheme != "https") || u.User != nil {
		return nil
	}
	return u
}

// message is a request to send.
type message struct {
	method string
	url    *url.URL
	header http.Header
	body   []byte
	// anonymous leaves out the client certificate, to see what the target
	// answers without it.
	anonymous bool
}

// send sends one request with a session, and keeps the cookies it gets.
func (e *engine) send(ctx context.Context, s *session, m message) (*answer, error) {
	ctx, cancel := context.WithTimeout(ctx, pageTimeout)
	defer cancel()
	try := func(authorization string) (*answer, error) {
		req, err := http.NewRequestWithContext(ctx, m.method, m.url.String(), bytes.NewReader(m.body))
		if err != nil {
			return nil, errors.New("invalid request") // the URL could have a credential
		}
		req.Header.Set("User-Agent", userAgent)
		if e.watcher != nil {
			req.Header.Set("User-Agent", e.watcher.name())
		}
		req.Header.Set("Accept", "text/html,application/json;q=0.9,*/*;q=0.8")
		req.Header.Set("Accept-Language", "en")
		for k, v := range m.header {
			req.Header[k] = v
		}
		s.dress(req)
		if authorization != "" {
			req.Header.Set("Authorization", authorization)
		}
		if m.anonymous {
			req.Header.Set(gateway.Header, gateway.WithoutCertificate)
		}
		resp, err := e.way(s).RoundTrip(req)
		if err != nil {
			return nil, err
		}
		defer func() { _ = resp.Body.Close() }()
		body, err := io.ReadAll(io.LimitReader(resp.Body, maxPage))
		if err != nil {
			return nil, err
		}
		s.jar.SetCookies(m.url, setCookies(resp.Header))
		return &answer{url: m.url, status: resp.StatusCode, header: resp.Header, body: inUTF8(resp.Header.Get("Content-Type"), body)}, nil
	}
	a, err := try("")
	if err != nil || a.status != http.StatusUnauthorized || s.auth == nil || !s.auth.digest(m.url) {
		return a, err
	}
	authorization, ok := s.auth.answer(a.header.Values("WWW-Authenticate"), m.method, m.url)
	if !ok {
		return a, nil
	}
	return try(authorization)
}

// inUTF8 changes the text of a page that is written in another way.
func inUTF8(kind string, body []byte) []byte {
	if !strings.Contains(kind, "html") && !strings.Contains(kind, "charset") {
		return body
	}
	encoding, name, certain := charset.DetermineEncoding(body, kind)
	if name == "utf-8" || !certain && utf8.Valid(body) {
		return body
	}
	if out, err := encoding.NewDecoder().Bytes(body); err == nil {
		return out
	}
	return body
}

// deliver sends a request with credentials. If the same host answers that it
// is at another address, with a code that says to send the same again, it does:
// nobody has looked at the credentials yet.
func (e *engine) deliver(ctx context.Context, s *session, m message) (*answer, error) {
	for range maxRedirects {
		if t, ok := newAttempt(m.method, m.url, m.body, func(text string) bool { return e.hide.Hide(text) != text }); ok {
			e.attempts = append(e.attempts, t)
		}
		a, err := e.send(ctx, s, m)
		if err != nil {
			return nil, err
		}
		next := a.location()
		if next == nil || a.status != http.StatusTemporaryRedirect && a.status != http.StatusPermanentRedirect || !again(m.url, next) {
			return a, nil
		}
		m.url = next
	}
	return nil, errors.New("too many redirects")
}

// again says whether a request with credentials for one address can go to
// another: only on the same host, and never without HTTPS if it had it. With a
// port of its own, a host is the same with both.
func again(from, to *url.URL) bool {
	return hostOf(from) == hostOf(to) && (from.Scheme != "https" || to.Scheme == "https")
}

// open asks for a page and follows its redirects. When one of them fails, it
// returns it too.
func (e *engine) open(ctx context.Context, s *session, m message) (*answer, error) {
	var last *answer
	for range maxRedirects {
		a, err := e.send(ctx, s, m)
		if err != nil {
			return last, err
		}
		last = a
		next := a.location()
		if next == nil {
			return a, nil
		}
		if a.status == http.StatusTemporaryRedirect || a.status == http.StatusPermanentRedirect {
			// Those send the same again, credentials included: only to where
			// they were for.
			if len(m.body) > 0 && !again(m.url, next) {
				return a, nil
			}
		} else {
			m.method, m.body = http.MethodGet, nil
			m.header = nil
		}
		m.url = next
	}
	return last, errors.New("too many redirects")
}

// unreached turns an error of a request into a failure.
func unreached(err error, u *url.URL) error {
	at := clean(u)
	var blocked *blockedError
	if errors.As(err, &blocked) {
		return refusedBy(blocked)
	}
	if errors.Is(err, context.Canceled) {
		return err
	}
	return &failure{reason: ReasonPage, url: at}
}

func refusedBy(b *blockedError) *failure {
	f := &failure{reason: ReasonPage, gateway: string(b.reason), url: b.url}
	switch b.reason {
	case gateway.ReasonHost:
		f.reason = ReasonHost
		if u, err := url.Parse(b.url); err == nil {
			if h := hostOf(u); h.Name != "" {
				f.host = &h
			}
		}
	case gateway.ReasonClientCertificate:
		f.reason = ReasonCertificate
	}
	return f
}

func hostOf(u *url.URL) scope.Host {
	port := 80
	if u.Scheme == "https" {
		port = 443
	}
	if p := u.Port(); p != "" {
		n, err := strconv.Atoi(p)
		if err != nil {
			return scope.Host{}
		}
		port = n
	}
	h, err := scope.ParseHost(u.Hostname(), port)
	if err != nil {
		return scope.Host{}
	}
	return h
}

// clean is a URL to show: without query or fragment, where secrets travel.
func clean(u *url.URL) string {
	if u == nil {
		return ""
	}
	c := url.URL{Scheme: u.Scheme, Host: u.Host, Path: u.Path, RawPath: u.RawPath}
	return c.String()
}

func (e *engine) allowed(u *url.URL) bool {
	return (u.Scheme == "http" || u.Scheme == "https") && e.cfg.Scope.Check(hostOf(u), u.EscapedPath()) == nil
}

// signs reports whether it is a place where signing in can go.
func (e *engine) signs(u *url.URL) bool {
	return e.allowed(u) || slices.Contains(e.cfg.Scope.SignIn, hostOf(u))
}

func parse(raw string) (*url.URL, error) {
	u, err := url.Parse(raw)
	if err != nil || u.Host == "" {
		return nil, fmt.Errorf("invalid address in the job")
	}
	if u.Path == "" {
		u.Path = "/"
	}
	return u, nil
}
