package engine

import (
	"context"
	"encoding/json"
	"fmt"
	"io"
	"log/slog"
	"net/http"
	"net/http/cookiejar"
	"net/http/httptest"
	"net/url"
	"slices"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/jtravesi/whisker/backend/internal/gateway"
	"github.com/jtravesi/whisker/backend/internal/scope"
	"github.com/jtravesi/whisker/backend/internal/signin"
)

// shop is an application with a login request whose sessions the tests end.
type shop struct {
	mu     sync.Mutex
	logins int
	// live is the only session that works, or empty. refuse: no login works.
	live   string
	refuse bool
	// rotate changes the session in each answer, and silent answers to who has
	// not signed in with a page like the others.
	rotate, silent bool
	// once: each session is good for one request, and the answer has the next.
	once   bool
	bodies []string
	exits  int
	seen   []http.Header
	mux    *http.ServeMux
}

func newShop() *shop {
	s := &shop{mux: http.NewServeMux()}
	s.mux.HandleFunc("POST /login", func(w http.ResponseWriter, r *http.Request) {
		s.mu.Lock()
		defer s.mu.Unlock()
		s.logins++
		if s.refuse || r.PostFormValue("password") != "right password" {
			w.WriteHeader(http.StatusUnauthorized)
			return
		}
		s.live = fmt.Sprintf("session-number-%d", s.logins)
		http.SetCookie(w, &http.Cookie{Name: "sid", Value: s.live, Path: "/"})
		http.Redirect(w, r, "/account", http.StatusSeeOther)
	})
	s.mux.HandleFunc("GET /login", func(w http.ResponseWriter, _ *http.Request) { write(w, `<input type="password">`) })
	s.mux.HandleFunc("GET /account", s.member(func(w http.ResponseWriter, _ *http.Request) { write(w, `Hello, bob <a href="/logout">Log out</a>`) }))
	s.mux.HandleFunc("POST /orders", s.member(func(w http.ResponseWriter, r *http.Request) {
		b, _ := io.ReadAll(r.Body)
		s.bodies = append(s.bodies, string(b))
		write(w, "ordered")
	}))
	s.mux.HandleFunc("GET /exit", s.member(func(w http.ResponseWriter, r *http.Request) {
		s.live = ""
		s.exits++
		http.Redirect(w, r, "/login", http.StatusFound)
	}))
	s.mux.HandleFunc("GET /admin", s.member(func(w http.ResponseWriter, _ *http.Request) { w.WriteHeader(http.StatusForbidden) }))
	s.mux.HandleFunc("GET /evil", s.member(func(w http.ResponseWriter, _ *http.Request) {
		http.SetCookie(w, &http.Cookie{Name: "injected", Value: "by-an-attack", Path: "/"})
		write(w, "ok")
	}))
	s.mux.HandleFunc("GET /news", s.member(func(w http.ResponseWriter, _ *http.Request) { write(w, "Hello, bob") }))
	s.mux.HandleFunc("GET /{$}", func(w http.ResponseWriter, _ *http.Request) { write(w, `<a href="/account">Account</a>`) })
	return s
}

func (s *shop) member(next http.HandlerFunc) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		s.mu.Lock()
		defer s.mu.Unlock()
		s.seen = append(s.seen, r.Header.Clone())
		c, err := r.Cookie("sid")
		if err != nil || s.live == "" || c.Value != s.live {
			if s.silent && r.URL.Path != "/account" {
				write(w, "Welcome, visitor")
				return
			}
			http.Redirect(w, r, "/login", http.StatusFound)
			return
		}
		if s.rotate || s.once {
			s.live += "x"
			http.SetCookie(w, &http.Cookie{Name: "sid", Value: s.live, Path: "/"})
		}
		next(w, r)
	}
}

func (s *shop) lose() {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.live = ""
}

func (s *shop) count() int {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.logins
}

// quickly is the pace of the tests: checks only happen when they ask for them.
var quickly = pace{busy: time.Hour, idle: time.Hour, quick: time.Hour, pause: time.Millisecond, tick: time.Millisecond}

type kept struct {
	*Keeper
	url    string
	client *http.Client
	mu     sync.Mutex
	states []Session
}

func (k *kept) last() Session {
	k.mu.Lock()
	defer k.mu.Unlock()
	return k.states[len(k.states)-1]
}

func keep(t *testing.T, app http.Handler, change func(*Config, *Options, *pace)) (*kept, *Result) {
	t.Helper()
	srv := httptest.NewServer(app)
	t.Cleanup(srv.Close)
	u, _ := url.Parse(srv.URL)
	cfg := Config{Method: signin.MethodRequest, StartURL: srv.URL + "/", Seconds: 60, Scope: scope.Scope{Hosts: []scope.Host{hostOf(u)}},
		Settings: signin.Settings{Username: "bob", Request: &signin.Request{HTTPMethod: "POST", URL: srv.URL + "/login", Body: "user={{username}}&password={{password}}"}}}
	k := &kept{url: srv.URL}
	opt := Options{Full: true, Code: func(int64) error { return nil }, Say: func(s Session) {
		k.mu.Lock()
		defer k.mu.Unlock()
		k.states = append(k.states, s)
	}}
	p := quickly
	if change != nil {
		change(&cfg, &opt, &p)
	}
	ctx, cancel := context.WithCancel(t.Context())
	t.Cleanup(cancel)
	var err error
	k.Keeper, err = Keep(ctx, cfg, Credentials{signin.KindPassword: "right password"}, proxyTo(t, u.Host), opt, slog.New(slog.DiscardHandler))
	if err != nil {
		t.Fatal(err)
	}
	k.pace = p
	proxy := &url.URL{Scheme: "http", Host: k.Addr().String()}
	k.client = &http.Client{
		Transport:     &http.Transport{Proxy: func(*http.Request) (*url.URL, error) { return proxy, nil }},
		CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse },
	}
	result, err := k.Start()
	if err != nil {
		t.Fatal(err)
	}
	return k, result
}

type reply struct {
	status  int
	body    string
	gateway gateway.Reason
	header  http.Header
}

func (k *kept) ask(t *testing.T, method, path, body string, headers ...string) reply {
	t.Helper()
	req, err := http.NewRequestWithContext(t.Context(), method, k.url+path, strings.NewReader(body))
	if err != nil {
		t.Fatal(err)
	}
	for i := 0; i < len(headers); i += 2 {
		req.Header.Set(headers[i], headers[i+1])
	}
	resp, err := k.client.Do(req)
	if err != nil {
		t.Error(err)
		return reply{}
	}
	defer func() { _ = resp.Body.Close() }()
	b, _ := io.ReadAll(resp.Body)
	return reply{resp.StatusCode, string(b), gateway.Reason(resp.Header.Get(gateway.Header)), resp.Header}
}

func TestSessionIsPutInEveryRequest(t *testing.T) {
	s := newShop()
	k, _ := keep(t, s.mux, nil)
	// What the scanner has of the session does not count, and the rest does.
	r := k.ask(t, "GET", "/account", "", "Cookie", "sid=stolen; theme=dark", "User-Agent", "scanner")
	if r.status != 200 || !strings.Contains(r.body, "Hello, bob") {
		t.Fatalf("answer = %+v", r)
	}
	last := s.seen[len(s.seen)-1]
	if got := last.Get("Cookie"); got != "sid=session-number-1; theme=dark" || last.Get("User-Agent") != userAgent {
		t.Errorf("headers = %v", last)
	}
	if got := k.last(); got.State != SessionSignedIn || got.Renewals != 0 {
		t.Errorf("state = %+v", got)
	}
}

func TestLostSessionIsRenewedOnce(t *testing.T) {
	s := newShop()
	k, _ := keep(t, s.mux, nil)
	s.lose()
	var wg sync.WaitGroup
	for i := range 30 {
		wg.Go(func() {
			if i%2 == 0 {
				if r := k.ask(t, "GET", "/account", ""); r.status != 200 {
					t.Errorf("GET = %+v", r)
				}
			} else if r := k.ask(t, "POST", "/orders", fmt.Sprint("order ", i)); r.body != "ordered" {
				t.Errorf("POST = %+v", r)
			}
		})
	}
	wg.Wait()
	if n := s.count(); n != 2 {
		t.Errorf("%d logins", n)
	}
	// Each one arrived whole, and once.
	slices.Sort(s.bodies)
	if len(s.bodies) != 15 || len(slices.Compact(s.bodies)) != 15 || s.bodies[0] != "order 1" {
		t.Errorf("bodies = %q", s.bodies)
	}
	if got := k.last(); got.State != SessionSignedIn || got.Renewals != 1 || got.LostSeconds != 0 {
		t.Errorf("state = %+v", got)
	}
}

func TestSessionThatChangesEachTime(t *testing.T) {
	s := newShop()
	s.rotate = true
	k, _ := keep(t, s.mux, nil)
	for range 5 {
		if r := k.ask(t, "GET", "/account", ""); r.status != 200 {
			t.Fatalf("answer = %+v", r)
		}
	}
	// Some of these go with a value that another one has used.
	var wg sync.WaitGroup
	for range 4 {
		wg.Go(func() { _ = k.ask(t, "GET", "/account", "") })
	}
	wg.Wait()
	if k.ask(t, "GET", "/account", "").status != 200 {
		t.Error("the session was lost")
	}
}

// A page that is refused to who has signed in too is not a lost session.
func TestRefusedPageIsNotALostSession(t *testing.T) {
	s := newShop()
	k, _ := keep(t, s.mux, nil)
	if r := k.ask(t, "GET", "/admin", ""); r.status != 403 || r.gateway != "" {
		t.Fatalf("answer = %+v", r)
	}
	asked := len(s.seen)
	for range 3 {
		_ = k.ask(t, "GET", "/admin", "")
	}
	if n := len(s.seen) - asked; s.count() != 1 || n != 3 {
		t.Errorf("%d logins, and %d requests for 3 of the scanner", s.count(), n)
	}
}

func TestCookiesOfAnAttackAreNotTheSession(t *testing.T) {
	s := newShop()
	k, _ := keep(t, s.mux, nil)
	_ = k.ask(t, "GET", "/evil", "")
	_ = k.ask(t, "GET", "/account", "")
	if got := s.seen[len(s.seen)-1].Get("Cookie"); strings.Contains(got, "injected") {
		t.Errorf("cookies = %q", got)
	}
}

// Nothing says that the session ended until a check: that time is told.
func TestLossThatNothingSays(t *testing.T) {
	s := newShop()
	s.silent = true
	k, _ := keep(t, s.mux, func(_ *Config, _ *Options, p *pace) { p.busy = 400 * time.Millisecond })
	s.lose()
	if r := k.ask(t, "GET", "/news", ""); !strings.Contains(r.body, "visitor") {
		t.Fatalf("answer = %+v", r)
	}
	at := time.Now()
	for end := at.Add(5 * time.Second); s.count() < 2 || k.last().State != SessionSignedIn; {
		if time.Now().After(end) {
			t.Fatal("the loss was never noticed")
		}
		time.Sleep(5 * time.Millisecond)
	}
	if !k.Unsure(at) || k.Unsure(time.Now()) || k.last().LostSeconds < 1 {
		t.Errorf("unsure = %v and %v, state %+v", k.Unsure(at), k.Unsure(time.Now()), k.last())
	}
	if r := k.ask(t, "GET", "/news", ""); r.body != "Hello, bob" {
		t.Errorf("answer = %+v", r)
	}
}

// The loss is noticed by another page, later than the first answers without a
// session.
func TestLossThatAnotherPageSays(t *testing.T) {
	s := newShop()
	k, _ := keep(t, s.mux, nil)
	_ = k.ask(t, "GET", "/account", "")
	s.mu.Lock()
	s.live, s.silent = "", true
	s.mu.Unlock()
	time.Sleep(5 * time.Millisecond)
	at := time.Now()
	_ = k.ask(t, "GET", "/news", "")
	if r := k.ask(t, "GET", "/account", ""); r.status != 200 {
		t.Fatalf("answer = %+v", r)
	}
	if !k.Unsure(at) || k.last().LostSeconds < 1 {
		t.Errorf("unsure = %v, state %+v", k.Unsure(at), k.last())
	}
}

// A body that is too long to keep cannot be sent again, and that is told.
func TestRequestThatCannotBeRepeated(t *testing.T) {
	s := newShop()
	k, _ := keep(t, s.mux, nil)
	s.lose()
	at := time.Now()
	if r := k.ask(t, "POST", "/orders", strings.Repeat("a", maxBody+10)); r.status != 302 {
		t.Fatalf("answer = %+v", r)
	}
	if !k.Unsure(at) {
		t.Error("nothing says that it had no session")
	}
	if r := k.ask(t, "POST", "/orders", strings.Repeat("a", maxBody+10)); r.body != "ordered" || len(s.bodies[0]) != maxBody+10 {
		t.Errorf("answer = %+v, a body of %d bytes", r, len(s.bodies[0]))
	}
}

// A page that ends the session, and does not say so in its address.
func TestRequestThatEndsTheSession(t *testing.T) {
	s := newShop()
	k, _ := keep(t, s.mux, nil)
	var wg sync.WaitGroup
	for range 5 {
		wg.Go(func() {
			if r := k.ask(t, "GET", "/account", ""); r.status != 200 {
				t.Errorf("answer = %+v", r)
			}
		})
	}
	if r := k.ask(t, "GET", "/exit", ""); r.status != 302 {
		t.Errorf("answer = %+v", r)
	}
	wg.Wait()
	for range 3 {
		if r := k.ask(t, "GET", "/exit?x=1", ""); r.gateway != ReasonSignOut {
			t.Errorf("again = %+v", r)
		}
	}
	if r := k.ask(t, "GET", "/account", ""); r.status != 200 {
		t.Errorf("another page = %+v", r)
	}
	if s.exits != 3 || s.count() != 4 || k.losses != 0 {
		t.Errorf("sent %d times, %d logins, %d losses", s.exits, s.count(), k.losses)
	}
}

// Where one page does everything, only the same request is not sent again.
func TestBlame(t *testing.T) {
	s := newShop()
	k, _ := keep(t, s.mux, nil)
	u, _ := url.Parse(k.url + "/index.php?do=exit")
	other, _ := url.Parse(k.url + "/index.php?do=list")
	refused := func(u *url.URL) bool {
		r, _ := http.NewRequestWithContext(t.Context(), "GET", u.String(), nil)
		return k.refuses(r, u, nil) != ""
	}
	k.blame("GET", u, nil)
	if !refused(u) || refused(other) {
		t.Errorf("refused = %v, and another %v", refused(u), refused(other))
	}
	for i := range maxEnders - 1 {
		u.RawQuery = fmt.Sprint("do=exit&n=", i)
		k.blame("GET", u, nil)
	}
	if !refused(other) {
		t.Error("a page that always ends the session goes on")
	}
}

// Each session is good once, and the next one also comes in a refusal.
func TestSessionThatIsGoodOnce(t *testing.T) {
	s := newShop()
	s.once = true
	k, _ := keep(t, s.mux, nil)
	for range 3 {
		if r := k.ask(t, "GET", "/admin", ""); r.status != 403 {
			t.Fatalf("answer = %+v", r)
		}
		if r := k.ask(t, "GET", "/account", ""); r.status != 200 {
			t.Fatalf("answer = %+v", r)
		}
	}
	if s.count() != 1 {
		t.Errorf("%d logins", s.count())
	}
	// Those of the checks are hidden too.
	k.mu.Lock()
	turn := k.turn
	k.mu.Unlock()
	if k.check(turn, time.Now()) != alive {
		t.Fatal("the session was lost")
	}
	now := time.Now()
	if got := k.Hiding(now, now).Hide(s.live); got != hidden {
		t.Errorf("the session of a check is shown: %q", got)
	}
}

// A page that gives every visitor a session does not take the good one away.
func TestSessionOfAVisitor(t *testing.T) {
	s := newShop()
	s.mux.HandleFunc("GET /enter", func(w http.ResponseWriter, _ *http.Request) {
		http.SetCookie(w, &http.Cookie{Name: "sid", Value: "session-of-a-visitor", Path: "/"})
		w.WriteHeader(http.StatusUnauthorized)
	})
	k, _ := keep(t, s.mux, nil)
	for range 3 {
		_ = k.ask(t, "GET", "/enter", "")
		if r := k.ask(t, "GET", "/account", ""); r.status != 200 {
			t.Fatalf("answer = %+v", r)
		}
	}
	if s.count() != 1 {
		t.Errorf("%d logins", s.count())
	}
}

// ending is a shop whose session says when it ends.
func ending(s *shop) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Method == http.MethodPost && r.URL.Path == "/login" {
			rec := httptest.NewRecorder()
			s.mux.ServeHTTP(rec, r)
			w.Header().Set("Location", "/account")
			w.Header().Set("Set-Cookie", rec.Header().Get("Set-Cookie")+"; Max-Age=2")
			w.WriteHeader(rec.Code)
			return
		}
		s.mux.ServeHTTP(w, r)
	})
}

// It would sign in all the time: the clock of the target may be wrong.
func TestSessionThatSaysItEndsTooSoon(t *testing.T) {
	s := newShop()
	k, _ := keep(t, ending(s), func(_ *Config, _ *Options, p *pace) { p.least = usual.least })
	time.Sleep(1500 * time.Millisecond)
	if s.count() != 1 || k.last().State != SessionSignedIn {
		t.Errorf("%d logins, state %+v", s.count(), k.last())
	}
}

func TestSessionThatSaysWhenItEnds(t *testing.T) {
	s := newShop()
	k, _ := keep(t, ending(s), nil)
	for end := time.Now().Add(10 * time.Second); s.count() < 3; time.Sleep(10 * time.Millisecond) {
		if time.Now().After(end) {
			t.Fatal("it was not renewed")
		}
		if r := k.ask(t, "GET", "/account", ""); r.status != 200 {
			t.Fatalf("answer = %+v", r)
		}
	}
	if got := k.last(); got.Renewals < 1 || got.LostSeconds != 0 {
		t.Errorf("state = %+v", got)
	}
}

func TestSessionIsGivenUp(t *testing.T) {
	over := func(t *testing.T, k *kept) {
		t.Helper()
		select {
		case <-k.Lost():
		case <-time.After(5 * time.Second):
			t.Fatal("it goes on")
		}
		if r := k.ask(t, "GET", "/account", ""); r.gateway != ReasonSession {
			t.Errorf("answer = %+v", r)
		}
		if k.last().State != SessionLost {
			t.Errorf("state = %+v", k.last())
		}
	}
	t.Run("three failed attempts", func(t *testing.T) {
		s := newShop()
		k, _ := keep(t, s.mux, nil)
		s.mu.Lock()
		s.live, s.refuse = "", true
		s.mu.Unlock()
		_ = k.ask(t, "GET", "/account", "")
		over(t, k)
		if s.count() != 4 || k.last().Reason != ReasonCredentials {
			t.Errorf("%d logins, state %+v", s.count(), k.last())
		}
	})
	t.Run("five short sessions", func(t *testing.T) {
		s := newShop()
		k, _ := keep(t, s.mux, nil)
		for range maxLosses {
			s.lose()
			_ = k.ask(t, "GET", "/account", "")
		}
		over(t, k)
		if s.count() != maxLosses {
			t.Errorf("%d logins", s.count())
		}
	})
	t.Run("a cookie of a person", func(t *testing.T) {
		s := newShop()
		s.live = "pasted-session"
		k, r := keep(t, s.mux, func(c *Config, _ *Options, _ *pace) {
			c.Method, c.Settings = signin.MethodToken, signin.Settings{Tokens: &signin.Tokens{Items: []signin.TokenItem{{Name: "sid", Cookie: true}}, Hosts: c.Scope.Hosts}}
		})
		// The credentials of the tests have no such cookie.
		if r == nil || r.Status == Passed || k.last().State != SessionSigningIn {
			t.Fatalf("result = %+v", r)
		}
	})
}

func TestCannotSignIn(t *testing.T) {
	s := newShop()
	s.refuse = true
	k, r := keep(t, s.mux, nil)
	if r == nil || r.Reason != ReasonCredentials || r.Step != StepSend || s.count() != 1 {
		t.Errorf("result = %+v, %d logins", r, s.count())
	}
	if got := k.ask(t, "GET", "/account", ""); got.gateway != ReasonSession {
		t.Errorf("answer = %+v", got)
	}
}

func TestWhatTheScannerCannotSend(t *testing.T) {
	s := newShop()
	k, _ := keep(t, s.mux, func(c *Config, _ *Options, _ *pace) { c.Scope.SignIn = []scope.Host{{Name: "sso.example", Port: 80}} })
	for _, x := range []struct {
		method, path, body string
		want               gateway.Reason
	}{
		{"GET", "/logout", "", ReasonSignOut},
		{"POST", "/users/sign_out", "", ReasonSignOut},
		{"GET", "/index.php?action=logout", "", ReasonSignOut},
		{"GET", "/doLogOut", "", ReasonSignOut},
		{"DELETE", "/api/session", "", ReasonSignOut},
		{"POST", "/graphql", `{"query":"mutation { logout }"}`, ReasonSignOut},
		{"POST", "/account", "action=log%2Dout", ReasonSignOut},
		{"POST", "/account", "text=the+blog+outside", ""},
		{"GET", "/design-offers", "", ""},
		{"DELETE", "/api/orders", "", ""},
		{"POST", "/login", "user=x&password=y", ReasonSignIn},
		{"POST", "/login", "q=another", ""},
		{"GET", "/login", "", ""},
	} {
		if r := k.ask(t, x.method, x.path, x.body, "Content-Type", "application/x-www-form-urlencoded"); r.gateway != x.want {
			t.Errorf("%s %s %q = %+v", x.method, x.path, x.body, r)
		}
	}
	req, _ := http.NewRequestWithContext(t.Context(), "GET", "http://sso.example/authorize", nil)
	resp, err := k.client.Do(req)
	if err != nil {
		t.Fatal(err)
	}
	_ = resp.Body.Close()
	if got := resp.Header.Get(gateway.Header); got != string(ReasonSignIn) {
		t.Errorf("the sign-in host answered %q", got)
	}
}

func TestStorageIsPutInTheBrowser(t *testing.T) {
	s := newShop()
	k, _ := keep(t, s.mux, nil)
	k.mu.Lock()
	k.turn.kept, k.turn.site = &storage{Local: map[string]string{"token": "</script><b>"}, Cookies: []string{"a=b"}}, k.cfg.Scope.Hosts[0]
	k.mu.Unlock()
	page := []string{"Accept", "text/html,application/xhtml+xml"}
	if r := k.ask(t, "GET", "/account", "", page...); r.gateway != "" {
		t.Errorf("without a browser = %+v", r)
	}
	k.Browse(true)
	if r := k.ask(t, "GET", "/api", "", "Accept", "application/json"); r.gateway != "" {
		t.Errorf("data = %+v", r)
	}
	r := k.ask(t, "GET", "/account", "", page...)
	if r.gateway != ReasonStorage || strings.Count(r.body, "</script>") != 1 || !strings.Contains(r.body, "localStorage") {
		t.Errorf("first page = %+v", r)
	}
	if r := k.ask(t, "GET", "/account", "", page...); r.gateway != "" || r.status != 200 {
		t.Errorf("second page = %+v", r)
	}
	// Another session leaves something else there.
	k.Browse(true)
	if r := k.ask(t, "GET", "/account", "", page...); r.gateway != ReasonStorage {
		t.Errorf("another browser = %+v", r)
	}
}

func TestWear(t *testing.T) {
	u, _ := url.Parse("http://a.example/x")
	std, _ := cookiejar.New(nil)
	j := &jar{CookieJar: std, ends: map[string]time.Time{}, all: map[place]string{}}
	j.SetCookies(u, []*http.Cookie{{Name: "sid", Value: "live"}, {Name: "XSRF-TOKEN", Value: "new%3D"}, {Name: "lang", Value: "en"}})
	h := []scope.Host{{Name: "a.example", Port: 80}}
	turn := &turn{names: map[string]bool{"sid": true, "XSRF-TOKEN": true}, csrf: map[string]string{},
		s: &session{jar: j, headers: []header{{name: "Authorization", value: "Bearer live", hosts: h}}}}
	req := func(to string, headers ...string) http.Header {
		r, _ := http.NewRequestWithContext(t.Context(), "GET", to, nil)
		for i := 0; i < len(headers); i += 2 {
			r.Header.Set(headers[i], headers[i+1])
		}
		turn.wear(r)
		return r.Header
	}
	got := req("http://a.example/x", "Cookie", "sid=old; XSRF-TOKEN=old%3D; lang=es; form=1", "X-Xsrf-Token", "old=", "Authorization", "Bearer old")
	if got.Get("Cookie") != "XSRF-TOKEN=new%3D; sid=live; lang=es; form=1" && got.Get("Cookie") != "sid=live; XSRF-TOKEN=new%3D; lang=es; form=1" {
		t.Errorf("cookies = %q", got.Get("Cookie"))
	}
	if got.Get("X-Xsrf-Token") != "new=" || got.Get("Authorization") != "Bearer live" {
		t.Errorf("headers = %v", got)
	}
	// Nothing of it goes to another host.
	if got := req("http://b.example/x"); got.Get("Cookie") != "" || got.Get("Authorization") != "" {
		t.Errorf("another host got %v", got)
	}
}

func TestWhatIsShownAndHidden(t *testing.T) {
	s := newShop()
	k, _ := keep(t, s.mux, nil)
	now := time.Now()
	if got := k.Hiding(now, now).Hide("right password, session-number-1"); got != "[hidden], [hidden]" {
		t.Errorf("hidden = %q", got)
	}
	s.lose()
	_ = k.ask(t, "GET", "/account", "")
	for raw, want := range map[string]string{
		k.url + "/a;sid=session-number-1/b?x=session-number-2&y=1": k.url + "/a;sid=[hidden]/b?x=[hidden]&y=1",
		k.url + "/account?p=right%20password":                      k.url + "/account?p=[hidden]",
		k.url + "/orders/1":                                        k.url + "/orders/1",
		// As attacks and other addresses have them.
		k.url + "/x?sid=session-number-1%27+AND+1%3D1":              k.url + "/x?sid=[hidden]%27+AND+1%3D1",
		k.url + "/x?to=%252Fcart%253Bsid%253Dsession-number-2%2526": k.url + "/x?to=%252Fcart%253Bsid%253D[hidden]%2526",
		k.url: k.url,
	} {
		if got := k.HideURL(raw); got != want {
			t.Errorf("HideURL(%q) = %q, want %q", raw, got, want)
		}
	}
	got := k.Show("GET /account HTTP/1.1\r\nhost: a\r\nuser-agent: scanner\r\nCookie: sid=x; theme=dark\r\n\r\n", k.url+"/account")
	if want := "GET /account HTTP/1.1\r\nhost: a\r\nUser-Agent: " + userAgent + "\r\nCookie: sid=[hidden]; theme=dark\r\n\r\n"; got != want {
		t.Errorf("request = %q, want %q", got, want)
	}
}

// A scanner repeats much later what it saw, and an application can renew its
// tokens by itself.
func TestOldValuesAreHidden(t *testing.T) {
	s := newShop()
	s.mux.HandleFunc("POST /refresh", func(w http.ResponseWriter, _ *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		write(w, `{"data":{"refresh_token":"a+new/refresh=token"},"name":"a-name-that-is-long"}`)
	})
	k, _ := keep(t, s.mux, nil)
	_ = k.ask(t, "POST", "/refresh", "")
	s.lose()
	_ = k.ask(t, "GET", "/account", "")
	later := time.Now().Add(time.Hour)
	got := k.Hiding(later, later).Hide(`{"sid":"session-number-1","now":"session-number-2","t":"a+new/refresh=token"} a%2Bnew%2Frefresh%3Dtoken a-name-that-is-long session-number`)
	if want := `{"sid":"[hidden]","now":"[hidden]","t":"[hidden]"} [hidden] a-name-that-is-long session-number`; got != want {
		t.Errorf("hidden = %s", got)
	}
}

func TestPast(t *testing.T) {
	p := newPast()
	for _, v := range []string{"short", "accepted", "abcdef-1", "abcdef-1-and-more", "s:tok/en+1"} {
		p.add(v)
	}
	for text, want := range map[string]string{
		"accepted short": "accepted short", "xabcdef-1-and-morex": "x[hidden]x", "abcdef-1abcdef-1-and": "[hidden][hidden]-and",
		"s%3Atok%2Fen%2B1 s%253Atok%252Fen%252B1": "[hidden] [hidden]", "abcde": "abcde", "": "", "ends abcdef-1": "ends [hidden]",
	} {
		if got := p.hide(text); got != want {
			t.Errorf("hide(%q) = %q, want %q", text, got, want)
		}
	}
	for i := range maxSeen {
		p.add(fmt.Sprint("value-", i))
	}
	if got := p.hide("anything"); got != hidden {
		t.Errorf("with too many = %q", got)
	}
}

func TestAttempts(t *testing.T) {
	u, _ := url.Parse("http://a.example/graphql")
	secret := func(s string) bool { return strings.Contains(s, "pa ss") || strings.Contains(s, "pa+ss") }
	a, ok := newAttempt("POST", u, []byte(`{"query":"mutation","variables":{"input":{"mail":"bob","secretWord":"pa ss"}}}`), secret)
	if !ok || a.field != "secretWord" {
		t.Fatalf("attempt = %+v, %v", a, ok)
	}
	if !a.same("POST", u, []byte(`{"variables":{"input":{"secretWord":"other"}}}`)) || a.same("POST", u, []byte(`{"query":"orders"}`)) || a.same("GET", u, nil) {
		t.Error("it is not told from other requests")
	}
	if a, ok := newAttempt("POST", u, []byte("mail=bob&word=pa+ss"), secret); !ok || a.field != "word" {
		t.Errorf("form = %+v, %v", a, ok)
	}
	// Names that are written in another way, in a request that an attack broke.
	a, ok = newAttempt("POST", u, []byte("user%5Bmail%5D=bob&user%5Bword%5D=pa+ss"), secret)
	if !ok || a.field != "user[word]" || !a.same("POST", u, []byte("user%5bword%5d=%27%zz&x=1")) || !a.same("POST", u, []byte("user[word]=x")) || a.same("POST", u, []byte("user%5Bmail%5D=x")) {
		t.Errorf("encoded = %+v, %v", a, ok)
	}
	if _, ok := newAttempt("POST", u, []byte("q=shoes"), secret); ok {
		t.Error("a request without credentials")
	}
}

func TestSecretsOfTheStorage(t *testing.T) {
	const token = "eyJhbGciOiJIUzI1NiJ9.eyJzdWIiOiIxIn0.c2lnbmF0dXJl"
	list := map[string]string{}
	for i := range 1000 {
		list[fmt.Sprint("product", i)] = fmt.Sprintf("https://a.example/products/%d", i)
	}
	products, _ := json.Marshal(list)
	s := &storage{Local: map[string]string{
		"cache": string(products), "state": `{"user":{"plan":"a-very-long-word-here"},"auth":{"value":"opaque-value-000001"}}`, "x": token, "theme": "dark",
	}, Session: map[string]string{"access_token": "opaque-value-000002"}}
	got := s.values()
	if slices.Sort(got); !slices.Equal(got, []string{token, "opaque-value-000001", "opaque-value-000002"}) {
		t.Errorf("secrets = %q", got)
	}
	if got := (&storage{Local: map[string]string{"tokens": string(products)}}).values(); len(got) != maxTokens {
		t.Errorf("%d secrets", len(got))
	}
}

// A code by SMS: the test user has no seed, so no step was expected for it.
func TestResultOfACodeWithoutSeed(t *testing.T) {
	r := Result{Status: Failed, Step: StepCode, Reason: ReasonPerson}
	if err := r.Verify([]Step{StepOpen, StepUsername, StepPassword, StepCheck}, &signin.Hider{}); err != nil {
		t.Error(err)
	}
	if r.Reason = ReasonCode; r.Verify([]Step{StepOpen, StepUsername, StepPassword, StepCheck}, &signin.Hider{}) == nil {
		t.Error("a code that nobody could write")
	}
}

func TestSessionOfAJobIsNotTrusted(t *testing.T) {
	now := time.Now()
	for _, bad := range []Session{{}, {State: "<b>"}, {State: SessionLost, Attempt: 9}, {State: SessionLost, Renewals: -1}, {State: SessionLost, LostSeconds: -1}} {
		if _, ok := bad.Verify(now); ok {
			t.Errorf("%+v is accepted", bad)
		}
	}
	s, ok := Session{State: SessionSigningIn, Checked: now.Add(time.Hour), Ends: now.AddDate(9000, 0, 0), Reason: "<b>"}.Verify(now)
	if !ok || !s.Checked.IsZero() || !s.Ends.IsZero() || s.Reason != "" {
		t.Errorf("session = %+v, %v", s, ok)
	}
	b, _ := json.Marshal(Session{State: SessionLost})
	if string(b) != `{"state":"lost","renewals":0}` {
		t.Errorf("JSON = %s", b)
	}
}
