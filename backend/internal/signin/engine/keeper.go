package engine

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/json"
	"errors"
	"io"
	"log/slog"
	"maps"
	"net"
	"net/http"
	"net/url"
	"regexp"
	"slices"
	"strings"
	"sync"
	"time"

	ntlmssp "github.com/Azure/go-ntlmssp"

	"github.com/jtravesi/whisker/backend/internal/gateway"
	"github.com/jtravesi/whisker/backend/internal/scope"
	"github.com/jtravesi/whisker/backend/internal/signin"
)

// Limits of a session that does not last (F-008).
const (
	maxTries  = 3
	maxLosses = 5
)

const (
	// maxAgain is how many times a request is sent in all, and maxBody how
	// long its body can be to send it again.
	maxAgain = 4
	maxBody  = 1 << 20
	// maxNormal bounds the pages that are known to answer as if there were no
	// session, and maxSeen the values that are remembered to hide them.
	maxNormal = 5000
	maxSeen   = 100_000
	// maxTokens is how many values of the browser's storage are taken for a
	// secret: a signin.Hider cannot have many.
	maxTokens = 50
	// maxWords is how much of a body is searched for words that sign out.
	maxWords = 64 << 10
	// ntlmConns is how many connections are signed in with NTLM.
	ntlmConns = 4
)

// Reasons of the keeper to answer by itself, in the header of the gateway.
const (
	// ReasonSignOut: it would end the session.
	ReasonSignOut gateway.Reason = "signs_out"
	// ReasonSignIn: it would be another attempt to sign in, or it is for a
	// sign-in host.
	ReasonSignIn gateway.Reason = "signs_in"
	// ReasonSession: there is no session any more.
	ReasonSession gateway.Reason = "session_lost"
	// ReasonStorage: the page that prepares the browser.
	ReasonStorage gateway.Reason = "prepares_browser"
)

// SessionState is whether a scan is signed in.
type SessionState string

// States of a session.
const (
	SessionSigningIn SessionState = "signing_in"
	SessionSignedIn  SessionState = "signed_in"
	SessionLost      SessionState = "lost"
)

// Session is how the session of a scan goes.
type Session struct {
	State SessionState `json:"state"`
	// Attempt is the number of this one to sign in again, from 1.
	Attempt int `json:"attempt,omitempty"`
	// Checked is when it was last seen to work.
	Checked  time.Time `json:"checked,omitzero"`
	Renewals int       `json:"renewals"`
	// Ends is when it ends, if it says so.
	Ends time.Time `json:"ends,omitzero"`
	// LostSeconds is for how long requests were answered without a session
	// that could not be sent again.
	LostSeconds int64 `json:"lost_seconds,omitempty"`
	// Reason says why the last attempt did not work.
	Reason Reason `json:"reason,omitempty"`
}

// Gap is a time without a session that was noticed late.
type Gap struct{ From, To time.Time }

// pace is how often things happen, which the tests change.
type pace struct {
	// busy and idle are the times between checks, with requests and without.
	busy, idle time.Duration
	// quick is how soon after signing in a loss counts towards maxLosses.
	quick time.Duration
	// pause is the time between attempts, and tick how often to look.
	pause, tick time.Duration
	// least is how long a session has to last to be renewed before its end:
	// the clock of the target may be wrong.
	least time.Duration
}

var usual = pace{busy: 15 * time.Second, idle: time.Minute, quick: time.Minute, pause: 10 * time.Second, tick: 500 * time.Millisecond, least: 3 * time.Second}

// Keeper is a proxy between the scanner and the gateway that puts the session
// of the test user in every request, and signs in again when it ends. The
// scanner never has the session.
type Keeper struct {
	cfg    Config
	creds  Credentials
	socket string
	log    *slog.Logger
	pace   pace
	opt    Options

	ctx    context.Context //nolint:containedctx // the life of the scan
	relay  *relay
	shared *http.Transport
	signed chan *http.Transport

	checking sync.Mutex
	// alone lets one request go without others, to know whether it is the one
	// that ends the session.
	alone sync.RWMutex

	mu   sync.Mutex
	turn *turn
	// wait is there while nobody can send anything.
	wait chan struct{}
	over chan struct{}
	// closed: over is closed.
	closed   bool
	state    Session
	losses   int
	lastCode int64
	// asked is when the last check started, and found what it said.
	asked time.Time
	found verdict
	// passed: something was answered since the last good check. doubt is when
	// something looked signed out and was passed on.
	passed bool
	doubt  time.Time
	gaps   []Gap
	// normal are the pages that look signed out with a session too, and
	// whether the cookies that they set are its new ones.
	normal map[string]bool
	// good is when each page last had an answer with a session, and enders
	// how many times something was found that ends it.
	good     map[string]time.Time
	enders   map[string]int
	attempts []attempt
	// browsing: a browser is crawling. ready has the sites that it has the
	// storage of, and since which turn.
	browsing bool
	ready    map[scope.Host]int
	seen     []seen
	known    map[string]int
	past     *past
	flooded  bool
}

// seen is a value of the session and when it was in use.
type seen struct {
	value    string
	from, to time.Time
}

// turn is the session between one time it signs in and the next.
type turn struct {
	n int
	e *engine
	s *session
	// proof is what shows that it works.
	proof *Proof
	out   *outcome
	// names are those of the cookies that carry it, and last their values.
	names map[string]bool
	last  map[place]string
	// csrf says which cookie a header copies.
	csrf  map[string]string
	agent string
	since time.Time
	site  scope.Host
	kept  *storage
	// changes counts how many times the target changed its cookies.
	changes int
}

type verdict int

const (
	unknown verdict = iota
	alive
	dead
)

var errOver = errors.New("there is no session any more")

// Options of a Keeper.
type Options struct {
	// Full: the gateway lets every method through.
	Full bool
	// Say is told how the session goes, and Code which one-time code is about
	// to be used. They cannot call the Keeper.
	Say  func(Session)
	Code func(int64) error
}

// Keep starts the proxy, which waits until Start.
func Keep(ctx context.Context, cfg Config, creds Credentials, socket string, opt Options, log *slog.Logger) (*Keeper, error) {
	k := &Keeper{
		cfg: cfg, creds: creds, socket: socket, log: log, pace: usual, opt: opt, ctx: ctx, lastCode: cfg.LastCode,
		shared: newTransport(socket), signed: make(chan *http.Transport, ntlmConns),
		wait: make(chan struct{}), over: make(chan struct{}), normal: map[string]bool{}, known: map[string]int{}, ready: map[scope.Host]int{},
		good: map[string]time.Time{}, enders: map[string]int{}, past: newPast(),
	}
	for range ntlmConns {
		t := newTransport(socket)
		t.MaxConnsPerHost = 1
		k.signed <- t
	}
	var err error
	k.relay, err = listen(ctx, k.serve)
	return k, err
}

// Addr is where the proxy listens.
func (k *Keeper) Addr() *net.TCPAddr { return k.relay.addr().(*net.TCPAddr) }

// Lost closes when there is no session, and there will be none.
func (k *Keeper) Lost() <-chan struct{} { return k.over }

// Start signs in for the first time, once. The result is only there if it
// could not.
func (k *Keeper) Start() (*Result, error) {
	k.mu.Lock()
	k.state = Session{State: SessionSigningIn}
	k.tell()
	k.mu.Unlock()
	t, result, err := k.signIn(1, nil)
	if t == nil {
		k.Stop()
		return result, err
	}
	k.begin(t)
	go k.watch()
	return nil, nil
}

// Stop ends the session: everything that is waiting is answered.
func (k *Keeper) Stop() {
	k.mu.Lock()
	defer k.mu.Unlock()
	k.end()
}

func (k *Keeper) end() {
	if k.closed {
		return
	}
	k.closed = true
	close(k.over)
}

// Browse says that a new browser is about to crawl, or that it has ended.
func (k *Keeper) Browse(on bool) {
	k.mu.Lock()
	defer k.mu.Unlock()
	k.browsing, k.ready = on, map[scope.Host]int{}
}

// Pauses is how many times the requests have waited for a new session.
func (k *Keeper) Pauses() int {
	k.mu.Lock()
	defer k.mu.Unlock()
	if k.turn != nil && k.wait != nil {
		return k.state.Renewals + 1
	}
	return k.state.Renewals
}

// tell reports a change. The caller has the lock.
func (k *Keeper) tell() {
	s := k.state
	var lost time.Duration
	for _, g := range k.gaps {
		lost += g.To.Sub(g.From)
	}
	if s.LostSeconds = int64(lost / time.Second); lost > 0 {
		s.LostSeconds = max(s.LostSeconds, 1)
	}
	if t := k.turn; t != nil && s.State == SessionSignedIn {
		s.Ends = t.e.ends(t.out, t.proof)
	}
	k.opt.Say(s)
}

func (k *Keeper) signIn(n int, first *url.URL) (*turn, *Result, error) {
	cfg := k.cfg
	k.mu.Lock()
	cfg.LastCode = k.lastCode
	k.mu.Unlock()
	single := newTransport(k.socket)
	e, err := newEngine(cfg, k.creds, k.shared, single, k.log)
	if err != nil {
		return nil, nil, err
	}
	e.first = first
	e.emit = func(l Line) error {
		if l.Code == 0 {
			return nil
		}
		k.mu.Lock()
		k.lastCode = max(k.lastCode, l.Code)
		k.mu.Unlock()
		return k.opt.Code(l.Code)
	}
	defer e.stop()
	out, result, err := e.signIn(k.ctx)
	if err != nil || out == nil {
		single.CloseIdleConnections()
		return nil, result, err
	}
	t := &turn{n: n, e: e, s: out.session, proof: &out.proof, out: out, names: map[string]bool{}, csrf: map[string]string{}, agent: userAgent}
	if e.watcher != nil {
		t.agent = e.watcher.name()
		ctx, cancel := context.WithTimeout(k.ctx, browserTimeout)
		t.site, t.kept = e.stored(ctx)
		cancel()
		e.attempts = e.watcher.tries()
	}
	t.read()
	k.mu.Lock()
	for _, a := range e.attempts {
		if !slices.Contains(k.attempts, a) {
			k.attempts = append(k.attempts, a)
		}
	}
	k.mu.Unlock()
	return t, nil, nil
}

// Names of cookies that carry a session, and of those that only protect its
// forms.
var (
	sessionNameRE = regexp.MustCompile(`(?i)sess|sid\b|auth|token|jwt|remember`)
	csrfRE        = regexp.MustCompile(`(?i)csrf|xsrf`)
)

// read finds out what carries the session.
func (t *turn) read() {
	for name, value := range t.s.jar.names() {
		old, before := t.out.before[name]
		if !before || old != value || slices.Contains(t.proof.Cookies, name) || sessionNameRE.MatchString(name) {
			t.names[name] = true
		}
	}
	for _, h := range t.s.headers {
		if h.cookie {
			t.names[h.name] = true
		} else if csrfRE.MatchString(h.name) {
			for name, value := range t.s.jar.names() {
				if plain, err := url.PathUnescape(value); value == h.value || err == nil && plain == h.value {
					t.csrf[h.name] = name
				}
			}
		}
	}
}

// begin lets the requests through with a new session.
func (k *Keeper) begin(t *turn) {
	now := time.Now()
	t.since = now
	k.mu.Lock()
	defer k.mu.Unlock()
	if old := k.turn; old != nil {
		old.e.single.CloseIdleConnections()
		k.state.Renewals++
	}
	for i := range k.seen {
		if k.seen[i].to.IsZero() {
			k.seen[i].to = now
		}
	}
	k.remember(now, t.s.jar.every("")...)
	t.last = t.s.jar.now()
	for _, h := range t.s.headers {
		k.remember(now, h.value)
	}
	k.remember(now, t.kept.values()...)
	k.turn, k.normal, k.good, k.passed, k.doubt = t, map[string]bool{}, map[string]time.Time{}, false, time.Time{}
	k.asked, k.found = now, alive
	k.state.State, k.state.Attempt, k.state.Reason, k.state.Checked = SessionSignedIn, 0, "", now
	k.tell()
	if k.wait != nil {
		close(k.wait)
		k.wait = nil
	}
}

// remember keeps values to hide them later. The caller has the lock.
func (k *Keeper) remember(now time.Time, values ...string) {
	for _, v := range values {
		for _, w := range written(v) {
			k.past.add(w)
			if i, ok := k.known[w]; ok {
				k.seen[i].to = time.Time{}
				continue
			}
			if len(k.seen) >= maxSeen {
				k.flooded = true
				return
			}
			k.known[w] = len(k.seen)
			k.seen = append(k.seen, seen{value: w, from: now})
		}
	}
}

// follow notes the cookies of the session that changed. The caller has the
// lock.
func (k *Keeper) follow(t *turn) {
	now := time.Now()
	for p, value := range t.s.jar.now() {
		old, before := t.last[p]
		if !t.names[p.name] || before && old == value {
			continue
		}
		t.last[p] = value
		t.changes++
		for _, w := range written(old) {
			if i, ok := k.known[w]; ok {
				k.seen[i].to = now
			}
		}
		k.remember(now, value)
	}
}

// watch renews the session before it ends, and checks it every so often.
func (k *Keeper) watch() {
	for {
		select {
		case <-k.ctx.Done():
			return
		case <-k.over:
			return
		case <-time.After(k.pace.tick):
		}
		k.mu.Lock()
		t, waiting, asked, passed := k.turn, k.wait != nil, k.asked, k.passed
		k.mu.Unlock()
		if waiting {
			continue
		}
		if k.cfg.Method != signin.MethodToken {
			if life := t.e.ends(t.out, t.proof).Sub(t.since); life > k.pace.least && time.Since(t.since) > 2*k.pace.tick {
				if margin := min(max(life/5, time.Second), time.Minute); life-time.Since(t.since) < margin {
					k.renew(t, early, time.Time{})
					continue
				}
			}
		}
		if since := time.Since(asked); since >= k.pace.idle || passed && since >= k.pace.busy {
			if k.check(t, time.Now()) == dead {
				k.renew(t, lost, time.Time{})
			}
		}
	}
}

// check asks for the page that shows the session, unless somebody has done it
// since then.
func (k *Keeper) check(t *turn, since time.Time) verdict {
	k.checking.Lock()
	defer k.checking.Unlock()
	k.mu.Lock()
	if k.turn != t || k.wait != nil {
		k.mu.Unlock()
		return dead
	}
	if k.asked.After(since) {
		defer k.mu.Unlock()
		return k.found
	}
	k.mu.Unlock()
	begin := time.Now()
	v := t.works(k.ctx)
	if v == dead {
		// A cookie that is good once may have been used meanwhile.
		v = t.works(k.ctx)
	}
	k.mu.Lock()
	defer k.mu.Unlock()
	if k.turn == t {
		k.follow(t)
	}
	k.asked, k.found = begin, v
	if v == alive {
		k.passed, k.doubt, k.state.Checked = false, time.Time{}, begin
		k.tell()
	}
	return v
}

// works says whether the session still does.
func (t *turn) works(ctx context.Context) verdict {
	e := t.e
	if check := e.cfg.Settings.Check; check != nil {
		u, err := parse(check.URL)
		if err != nil {
			return unknown
		}
		a, err := e.open(ctx, t.s, get(u))
		switch {
		case err != nil && !away(a, err), a.status >= 500, a.status == http.StatusTooManyRequests:
			return unknown
		case shows(a, *check):
			return alive
		}
		return dead
	}
	a, err := e.send(ctx, t.s, get(t.proof.page))
	switch {
	case err != nil, a.status >= 500, a.status == http.StatusTooManyRequests:
		return unknown
	case !a.ok():
		// Also when it is gone: signing in again finds another page.
		return dead
	}
	d := read(a)
	if t.proof.SignInForm && d.form {
		return dead
	}
	if s := t.proof.Without.Status; s >= 200 && s < 300 && !t.proof.SignInForm {
		user := strings.ToLower(e.cfg.Settings.Username)
		if e.leaves(d) == "" && (len(user) < 3 || !strings.Contains(strings.ToLower(d.text), user)) {
			return dead
		}
	}
	return alive
}

// cause is why the session is renewed.
type cause int

const (
	// early: it still works.
	early cause = iota
	// lost: it does not, and nobody knows why.
	lost
	// ended: a request of the scanner ended it, and will not be sent again.
	ended
)

// renew stops all requests and signs in again. worked is when the page that
// says that there is no session last had one, if it did.
func (k *Keeper) renew(t *turn, why cause, worked time.Time) {
	k.mu.Lock()
	defer k.mu.Unlock()
	if k.turn != t || k.wait != nil || k.closed {
		return
	}
	now := time.Now()
	if why == early {
		k.losses = 0
	} else {
		// What was answered since it last worked may have had no session.
		from := k.doubt
		if k.passed {
			from = k.state.Checked
			if worked.After(from) {
				from = worked
			}
			if !k.doubt.IsZero() && k.doubt.Before(from) {
				from = k.doubt
			}
		}
		if !from.IsZero() {
			k.gaps = append(k.gaps, Gap{From: from, To: now})
		}
		if k.losses++; now.Sub(t.since) >= k.pace.quick {
			k.losses = 0
		}
		if why == ended {
			// Neither this time nor the two before.
			k.losses = max(0, k.losses-3)
		}
	}
	k.wait = make(chan struct{})
	if k.cfg.Method == signin.MethodToken || k.losses >= maxLosses {
		k.lose()
		return
	}
	go k.again(t)
}

func (k *Keeper) again(old *turn) {
	for try := 1; try <= maxTries; try++ {
		k.mu.Lock()
		k.state.State, k.state.Attempt = SessionSigningIn, try
		k.tell()
		k.mu.Unlock()
		t, result, err := k.signIn(old.n+1, old.proof.page)
		if t != nil {
			k.begin(t)
			return
		}
		if k.ctx.Err() != nil {
			return
		}
		k.mu.Lock()
		if result != nil {
			k.state.Reason = result.Reason
		}
		k.log.Warn("could not sign in again", "attempt", try, "reason", k.state.Reason, "error", err)
		k.mu.Unlock()
		if try < maxTries && sleep(k.ctx, k.pace.pause) != nil {
			return
		}
	}
	k.mu.Lock()
	defer k.mu.Unlock()
	k.lose()
}

// lose gives up. The caller has the lock.
func (k *Keeper) lose() {
	k.state.State, k.state.Attempt = SessionLost, 0
	k.tell()
	k.end()
}

// current returns the session, once there is one.
func (k *Keeper) current(ctx context.Context) (*turn, error) {
	for {
		k.mu.Lock()
		t, wait, closed := k.turn, k.wait, k.closed
		k.mu.Unlock()
		switch {
		case closed:
			return nil, errOver
		case wait == nil:
			return t, nil
		}
		select {
		case <-wait:
		case <-k.over:
		case <-ctx.Done():
			return nil, ctx.Err()
		}
	}
}

// Addresses that end the session. Unlike outRE, which only chooses what to
// look at, it does not take "design-offers" for one of them.
var (
	endsRE = regexp.MustCompile(`(?:(?:^|[^A-Za-z])(?i:log|sign)|[a-z](?:Log|Sign))[\s_\-+.]*(?i:out|off)(?:[^a-z]|$)|(?i:end[_\-]?session|cerrar[_\-+]*sesi|desconectar|d[eé]connexion|abmelden|terminar[_\-+]*sess|/sair(?:[/?]|$))`)
	ownsRE = regexp.MustCompile(`(?i)/(?:sessions?|log[_\-]?in|sign[_\-]?in|tokens?)(?:/|$)`)
)

// refuses says why the scanner may not send a request, or nothing.
func (k *Keeper) refuses(r *http.Request, u *url.URL, body []byte) gateway.Reason {
	if slices.Contains(k.cfg.Scope.SignIn, hostOf(u)) {
		return ReasonSignIn
	}
	if endsRE.MatchString(u.Path) || endsRE.MatchString(u.RawQuery) || r.Method == http.MethodDelete && ownsRE.MatchString(u.Path) {
		return ReasonSignOut
	}
	// Some say it in what they send, such as a mutation of GraphQL.
	if words := body[:min(len(body), maxWords)]; r.Method != http.MethodGet && endsRE.MatchString(loose(words)) {
		return ReasonSignOut
	}
	k.mu.Lock()
	defer k.mu.Unlock()
	if page, exact := asks(r.Method, u, body); k.enders[page] >= maxEnders || k.enders[exact] >= maxEnders {
		return ReasonSignOut
	}
	if slices.ContainsFunc(k.attempts, func(a attempt) bool { return a.same(r.Method, u, body) }) {
		return ReasonSignIn
	}
	return ""
}

// maxEnders is how many requests to a page have to end the session to send
// none of them. Some applications have only one page for everything.
const maxEnders = 3

// asks are the names of a request: that of its page, and its own.
func asks(method string, u *url.URL, body []byte) (page, exact string) {
	sum := sha256.Sum256(body)
	return method + " " + pageOf(u), method + " " + u.Host + u.RequestURI() + " " + string(sum[:])
}

// blame remembers a request that ends the session.
func (k *Keeper) blame(method string, u *url.URL, body []byte) {
	page, exact := asks(method, u, body)
	k.log.Warn("a request ends the session, and will not be sent again", "method", method)
	k.mu.Lock()
	defer k.mu.Unlock()
	if len(k.enders) >= maxNormal {
		return
	}
	if k.enders[page]++; u.RawQuery == "" && len(body) == 0 {
		k.enders[page] = maxEnders
	}
	k.enders[exact] = maxEnders
}

func refuse(w http.ResponseWriter, status int, why gateway.Reason) {
	w.Header().Set(gateway.Header, string(why))
	http.Error(w, "whisker: "+string(why), status)
}

func (k *Keeper) serve(w http.ResponseWriter, r *http.Request, u *url.URL) {
	received := time.Now()
	// The start of the body, to send it again. If there is more, it cannot be.
	body, err := io.ReadAll(io.LimitReader(r.Body, maxBody+1))
	if err != nil {
		panic(http.ErrAbortHandler)
	}
	if why := k.refuses(r, u, body); why != "" {
		refuse(w, http.StatusForbidden, why)
		return
	}
	// deaths is how many times the session ended while this request was sent.
	// After two it may be why, so it is sent with no other at the same time.
	deaths := 0
	for try := 1; ; try++ {
		t, err := k.current(r.Context())
		if errors.Is(err, errOver) {
			refuse(w, http.StatusServiceUnavailable, ReasonSession)
			return
		} else if err != nil {
			panic(http.ErrAbortHandler)
		}
		if k.prepare(w, r, u, t) {
			return
		}
		solo, free := false, sync.OnceFunc(k.alone.RUnlock)
		if deaths < 2 {
			k.alone.RLock()
		} else {
			k.alone.Lock()
			free = sync.OnceFunc(k.alone.Unlock)
			solo = k.check(t, time.Now()) == alive
		}
		k.mu.Lock()
		changes := t.changes
		k.mu.Unlock()
		resp, err := k.send(r, u, t, body)
		if !solo {
			free()
		}
		if err != nil {
			free()
			if r.Context().Err() != nil {
				panic(http.ErrAbortHandler)
			}
			var blocked *blockedError
			if errors.As(err, &blocked) {
				refuse(w, http.StatusForbidden, blocked.reason)
			} else {
				refuse(w, http.StatusBadGateway, gateway.ReasonNoResponse)
			}
			return
		}
		if resp.Header.Get(gateway.Header) == "" {
			a, cut := peek(resp, u)
			v := alive
			if k.signedOut(t, a) {
				var again bool
				again, v = k.judge(t, r.Method, u, resp, changes, solo)
				switch {
				case solo && v == dead:
					k.blame(r.Method, u, body)
				case again && try < maxAgain && len(body) <= maxBody:
					// Also when another request noticed it first: this one may
					// be why all the same.
					if v != alive {
						deaths++
					}
					free()
					_ = resp.Body.Close()
					continue
				case again:
					k.miss(received)
				}
			} else {
				t.adopt(u, resp)
			}
			free()
			k.note(t, u, r.Method, v)
			k.learn(a)
			if k.write(w, resp); cut {
				panic(http.ErrAbortHandler)
			}
			return
		}
		free()
		k.write(w, resp)
		return
	}
}

// learn remembers the tokens that an answer gives, to hide them: an
// application can renew its own.
func (k *Keeper) learn(a *answer) {
	found := tokens(a.body)
	k.mu.Lock()
	defer k.mu.Unlock()
	for _, v := range found {
		k.past.add(v)
	}
}

// miss notes a request that was answered without a session and could not be
// sent again.
func (k *Keeper) miss(sent time.Time) {
	k.mu.Lock()
	defer k.mu.Unlock()
	k.gaps = append(k.gaps, Gap{From: sent, To: time.Now()})
}

func (k *Keeper) write(w http.ResponseWriter, resp *http.Response) {
	defer func() { _ = resp.Body.Close() }()
	why := resp.Header.Get(gateway.Header)
	for name, values := range resp.Header {
		w.Header()[name] = values
	}
	for _, name := range hop {
		w.Header().Del(name)
	}
	if why != "" {
		w.Header().Set(gateway.Header, why)
	}
	for _, name := range []string{"Date", "Content-Type"} {
		if _, ok := w.Header()[name]; !ok {
			w.Header()[name] = nil // or the server adds one, which the target did not send
		}
	}
	w.WriteHeader(resp.StatusCode)
	pass(w, resp.Body)
}

// peek reads the start of a page, and leaves it in the response too. cut: it
// ended before it should.
func peek(resp *http.Response, u *url.URL) (a *answer, cut bool) {
	a = &answer{url: u, status: resp.StatusCode, header: resp.Header}
	kind := resp.Header.Get("Content-Type")
	if !strings.Contains(kind, "html") && !strings.HasPrefix(kind, "application/json") {
		return a, false
	}
	body, err := io.ReadAll(io.LimitReader(resp.Body, maxPage))
	a.body = body
	resp.Body = &rest{Reader: io.MultiReader(bytes.NewReader(body), resp.Body), Closer: resp.Body}
	if err != nil {
		resp.Body = &rest{Reader: bytes.NewReader(body), Closer: resp.Body}
	}
	return a, err != nil
}

type rest struct {
	io.Reader
	io.Closer
}

// prepare answers the first page that the browser of the crawl asks for in a
// site with one that leaves there what the login left in its own.
func (k *Keeper) prepare(w http.ResponseWriter, r *http.Request, u *url.URL, t *turn) bool {
	h := hostOf(u)
	if t.kept == nil || t.site != h || !opens(r, u) || !t.e.allowed(u) {
		return false
	}
	k.mu.Lock()
	first := k.browsing && k.ready[h] != t.n
	if first {
		k.ready[h] = t.n
	}
	k.mu.Unlock()
	if !first {
		return false
	}
	w.Header().Set(gateway.Header, string(ReasonStorage))
	w.Header().Set("Content-Type", "text/html; charset=utf-8")
	w.Header().Set("Cache-Control", "no-store")
	_, _ = io.WriteString(w, t.kept.page())
	return true
}

// signedOut says whether an answer looks like one without a session.
func (k *Keeper) signedOut(t *turn, a *answer) bool {
	if t.e.asks(a) {
		return true
	}
	for _, c := range setCookies(a.header) {
		if t.names[c.Name] && erases(c) {
			return true
		}
	}
	if check := k.cfg.Settings.Check; check != nil && check.SignedOut && bytes.Contains(a.body, []byte(check.Text)) {
		return true
	}
	return t.proof.SignInForm && a.ok() && bytes.Contains(a.body, []byte("password")) && read(a).form
}

func erases(c *http.Cookie) bool {
	return c.Value == "" || c.MaxAge < 0 || !c.Expires.IsZero() && c.Expires.Before(time.Now())
}

// judge finds out whether an answer that looks signed out is, and says
// whether to send the request again. solo: no other request was sent
// meanwhile.
func (k *Keeper) judge(t *turn, method string, u *url.URL, resp *http.Response, changes int, solo bool) (again bool, v verdict) {
	got := time.Now()
	name := method + " " + pageOf(u)
	page := name + " " + resp.Status
	k.mu.Lock()
	stale, worked := k.turn != t || k.wait != nil, k.good[name]
	renews, normal := k.normal[page]
	used := t.changes != changes // it went with a cookie that was good once
	k.mu.Unlock()
	if stale {
		return true, unknown
	}
	if normal {
		if renews {
			t.adopt(u, resp)
		}
		return false, unknown
	}
	// An application that changes the session in each answer does it here too.
	back := t.adopt(u, resp)
	v = k.check(t, got)
	if v == dead && back != nil {
		// Or it was the one of a visitor.
		back()
		back = nil
		v = k.check(t, time.Now())
	}
	if v == dead {
		why := lost
		if solo {
			why = ended
		}
		k.renew(t, why, worked)
		return true, v
	}
	k.mu.Lock()
	defer k.mu.Unlock()
	if used {
		return true, v
	}
	if v == alive && len(k.normal) < maxNormal {
		k.normal[page] = back != nil
	}
	return false, v
}

// adopt keeps the cookies of the session that an answer changes, and returns
// how to undo it, if it changed any.
func (t *turn) adopt(u *url.URL, resp *http.Response) (back func()) {
	now := t.s.jar.values(u)
	var old []*http.Cookie
	for _, c := range setCookies(resp.Header) {
		if !t.names[c.Name] || erases(c) {
			continue
		}
		t.s.jar.SetCookies(u, []*http.Cookie{c}) // also for when it ends
		if v, ok := now[c.Name]; ok && v != c.Value {
			before := *c //nolint:gosec // G124: for a jar, not for an answer
			before.Value = v
			old = append(old, &before)
		}
	}
	if old == nil {
		return nil
	}
	return func() { t.s.jar.SetCookies(u, old) }
}

// note keeps what an answer says of the session.
func (k *Keeper) note(t *turn, u *url.URL, method string, v verdict) {
	k.mu.Lock()
	defer k.mu.Unlock()
	if k.turn != t {
		return
	}
	k.passed = true
	if v != alive {
		if k.doubt.IsZero() {
			k.doubt = time.Now()
		}
		k.follow(t)
		return
	}
	if len(k.good) < maxNormal {
		k.good[method+" "+pageOf(u)] = time.Now()
	}
	k.follow(t)
}

// send sends a request of the scanner with the session.
func (k *Keeper) send(r *http.Request, u *url.URL, t *turn, body []byte) (*http.Response, error) {
	build := func() *http.Request {
		out := (&http.Request{Method: r.Method, URL: k.cover(r, u), Host: r.Host, Header: r.Header.Clone(), Body: http.NoBody}).WithContext(r.Context())
		if len(body) > 0 {
			out.Body, out.ContentLength = io.NopCloser(bytes.NewReader(body)), int64(len(body))
		}
		if len(body) > maxBody {
			out.Body, out.ContentLength = io.NopCloser(io.MultiReader(bytes.NewReader(body), r.Body)), r.ContentLength
		}
		for _, name := range hop {
			out.Header.Del(name)
		}
		// To read the answers.
		out.Header.Del("Accept-Encoding")
		if t.agent != "" {
			out.Header.Set("User-Agent", t.agent)
		}
		t.wear(out)
		return out
	}
	out := build()
	a := t.s.auth
	switch {
	case a == nil || !a.goes(u):
	case a.scheme == signin.SchemeNTLM:
		return k.negotiate(out)
	case a.scheme == signin.SchemeDigest:
		resp, err := k.shared.RoundTrip(out)
		if err != nil || resp.StatusCode != http.StatusUnauthorized || len(body) > maxBody {
			return resp, err
		}
		authorization, ok := a.answer(resp.Header.Values("WWW-Authenticate"), r.Method, u)
		if !ok {
			return resp, nil
		}
		_ = resp.Body.Close()
		out = build()
		out.Header.Set("Authorization", authorization)
	}
	return k.shared.RoundTrip(out)
}

// negotiate sends a request on a connection that is signed in with NTLM.
func (k *Keeper) negotiate(out *http.Request) (*http.Response, error) {
	var t *http.Transport
	select {
	case t = <-k.signed:
	case <-out.Context().Done():
		return nil, out.Context().Err()
	}
	back := sync.OnceFunc(func() { k.signed <- t })
	resp, err := ntlmssp.Negotiator{RoundTripper: whole{t}}.RoundTrip(out)
	if err != nil {
		back()
		return nil, err
	}
	resp.Body = &returned{ReadCloser: resp.Body, back: back}
	return resp, nil
}

type returned struct {
	io.ReadCloser
	back func()
}

func (r *returned) Close() error {
	defer r.back()
	return r.ReadCloser.Close()
}

// wear puts the session in a request, in the place of what the scanner has.
// Its other cookies stay: they go with its forms.
func (t *turn) wear(out *http.Request) {
	var own []string
	theirs := map[string]string{}
	for _, c := range sentCookies(out.Header) {
		if theirs[c.Name] = c.Value; !t.names[c.Name] {
			own = append(own, c.Name+"="+c.Value)
		}
	}
	csrf := map[string]string{}
	for name, values := range out.Header {
		if csrfRE.MatchString(name) && len(values) == 1 {
			csrf[name] = values[0]
		}
	}
	out.Header.Del("Cookie")
	t.s.dress(out)
	now := map[string]string{}
	var cookies []string
	for _, c := range sentCookies(out.Header) {
		now[c.Name] = c.Value
		if _, ok := theirs[c.Name]; !ok || t.names[c.Name] {
			cookies = append(cookies, c.Name+"="+c.Value)
		}
	}
	if cookies = append(cookies, own...); len(cookies) > 0 {
		out.Header.Set("Cookie", strings.Join(cookies, "; "))
	}
	// A header that copies a cookie follows it.
	for name, cookie := range t.csrf {
		if v, ok := now[cookie]; ok && out.Header.Get(name) != "" {
			out.Header.Set(name, like(v, t.s.header(name)))
		}
	}
	for name, value := range csrf {
		out.Header.Set(name, value)
		for cookie, old := range theirs {
			plain, err := url.PathUnescape(old)
			if next, ok := now[cookie]; ok && value != "" && (value == old || err == nil && value == plain) {
				if value != old {
					next = unescaped(next)
				}
				out.Header.Set(name, next)
			}
		}
	}
}

// like writes the value of a cookie as the header had it before.
func like(cookie, header string) string {
	if strings.Contains(header, "%") {
		return cookie
	}
	return unescaped(cookie)
}

func unescaped(v string) string {
	if plain, err := url.PathUnescape(v); err == nil {
		return plain
	}
	return v
}

// cover hides the session in the path of a request that the gateway is going
// to block, because it records it.
func (k *Keeper) cover(r *http.Request, u *url.URL) *url.URL {
	harmless := r.Method == http.MethodGet || r.Method == http.MethodHead || r.Method == http.MethodOptions
	if (harmless || k.opt.Full) && k.cfg.Scope.Check(hostOf(u), u.EscapedPath()) == nil {
		return u
	}
	now := time.Now()
	path := k.Hiding(now, now).Hide(u.Path)
	if path == u.Path {
		return u
	}
	out := *u
	out.Path, out.RawPath = path, ""
	return &out
}

// Hiding hides the credentials and the session in a text of some time. The
// values that it had then are found in any way that they can be written, and
// the others only in the usual ones.
func (k *Keeper) Hiding(from, to time.Time) Hiding {
	const around = 2 * time.Second
	h := &signin.Hider{}
	k.creds.HideIn(h)
	k.mu.Lock()
	defer k.mu.Unlock()
	if k.flooded {
		h.HideAll()
	}
	for _, s := range k.seen {
		if s.from.Before(to.Add(around)) && (s.to.IsZero() || s.to.After(from.Add(-around))) {
			h.AddSession(s.value)
		}
	}
	return Hiding{h, k}
}

// HideURL hides the credentials and the session in a URL that may be of any
// moment of the scan.
func (k *Keeper) HideURL(raw string) string {
	h := &signin.Hider{}
	k.creds.HideIn(h)
	raw = h.Hide(raw)
	origin := 0
	if i := strings.Index(raw, "://"); i >= 0 {
		if origin = i + 3 + strings.IndexAny(raw[i+3:], "/?#"); origin < i+3 {
			return raw
		}
	}
	k.mu.Lock()
	defer k.mu.Unlock()
	if k.past.full {
		return raw[:origin] + "/" + hidden
	}
	return raw[:origin] + k.past.hide(raw[origin:])
}

const hidden = "[hidden]"

// Show adds to the headers of a request of the scanner the names of what the
// keeper put in it, which the scanner never saw.
func (k *Keeper) Show(head, raw string) string {
	k.mu.Lock()
	t := k.turn
	k.mu.Unlock()
	u, err := url.Parse(raw)
	if t == nil || err != nil {
		return head
	}
	cookies, headers := t.s.carries(u)
	cookies = slices.DeleteFunc(cookies, func(name string) bool { return !t.names[name] })
	replaced := map[string]string{"User-Agent": t.agent}
	for _, name := range headers {
		kind := ""
		if scheme, _, ok := strings.Cut(t.s.header(name), " "); ok && strings.EqualFold(name, "Authorization") {
			kind = scheme + " "
		}
		replaced[name] = kind + hidden
	}
	if a := t.s.auth; a != nil && a.goes(u) {
		replaced["Authorization"] = map[signin.Scheme]string{signin.SchemeBasic: "Basic ", signin.SchemeDigest: "Digest ", signin.SchemeNTLM: "NTLM "}[a.scheme] + hidden
	}
	var out, sent []string
	for i, line := range strings.Split(strings.TrimRight(head, "\r\n"), "\r\n") {
		name, value, _ := strings.Cut(line, ":")
		name = http.CanonicalHeaderKey(strings.TrimSpace(name))
		if v, ok := replaced[name]; ok && i > 0 {
			out = append(out, name+": "+v)
			delete(replaced, name)
			continue
		}
		if name == "Cookie" && i > 0 {
			for pair := range strings.SplitSeq(value, ";") {
				if name, _, _ := strings.Cut(strings.TrimSpace(pair), "="); !slices.Contains(cookies, name) {
					sent = append(sent, strings.TrimSpace(pair))
				}
			}
			continue
		}
		out = append(out, line)
	}
	delete(replaced, "User-Agent")
	for i, name := range cookies {
		cookies[i] = name + "=" + hidden
	}
	if all := slices.Concat(cookies, sent); len(all) > 0 {
		out = append(out, "Cookie: "+strings.Join(all, "; "))
	}
	for _, name := range slices.Sorted(maps.Keys(replaced)) {
		out = append(out, name+": "+replaced[name])
	}
	return strings.Join(out, "\r\n") + "\r\n\r\n"
}

// Unsure says whether a request sent then may have been answered without a
// session.
func (k *Keeper) Unsure(sent time.Time) bool {
	k.mu.Lock()
	defer k.mu.Unlock()
	return slices.ContainsFunc(k.gaps, func(g Gap) bool { return sent.After(g.From.Add(-time.Second)) && sent.Before(g.To) })
}

// written returns a value of the session as it can be seen, too.
func written(v string) []string {
	out := []string{v}
	add := func(s string) {
		if s != "" && !slices.Contains(out, s) {
			out = append(out, s)
		}
	}
	add(strings.Trim(v, `"`)) // the page can show what is inside
	add(unescaped(v))
	if _, token, ok := strings.Cut(v, " "); ok {
		add(token)
	}
	return out
}

// values are those of the storage that may be a secret.
func (s *storage) values() []string {
	if s == nil {
		return nil
	}
	// Other things there, such as a list of products, are not secret.
	var out []string
	for _, all := range []map[string]string{s.Local, s.Session} {
		for _, name := range slices.Sorted(maps.Keys(all)) {
			named := secretNameRE.MatchString(name)
			var v any
			if json.Unmarshal([]byte(all[name]), &v) == nil {
				out = secrets(v, named, secretNameRE, out)
			}
			out = secrets(all[name], named, secretNameRE, out)
		}
	}
	return out
}

var (
	secretNameRE = regexp.MustCompile(`(?i)sess|sid\b|auth|token|jwt|secret|key|passw|credential|ticket|bearer|oidc|csrf|xsrf`)
	// tokenRE is a JWT.
	tokenRE = regexp.MustCompile(`^eyJ[\w-]+\.[\w-]+\.[\w-]*$`)
)
