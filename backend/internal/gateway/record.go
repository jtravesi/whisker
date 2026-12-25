package gateway

import (
	"cmp"
	"maps"
	"net/http"
	"net/netip"
	"net/url"
	"regexp"
	"slices"
	"strings"
	"sync"

	"github.com/jtravesi/whisker/backend/internal/scope"
)

const (
	maxGroups      = 1000
	maxRecordedURL = 2048
	maxMethod      = 32
	// maxNotApproved bounds the addresses kept for one host: a name can
	// give a new one every time.
	maxNotApproved = 64
	// maxStart bounds the URLs that the start URL redirects to.
	maxStart = 10
	// maxValues bounds the values of a session that are remembered, and
	// minValue and minWord say which ones are long enough to be one: with
	// only letters, it can be a common word.
	maxValues = 300
	minValue  = 8
	minWord   = 16
)

type group struct {
	method, url string
	reason      Reason
}

type problem struct {
	host   scope.Host
	reason Reason
}

// record keeps what happened in a scan. What it holds is bounded, because
// the scanned application influences it.
type record struct {
	mu       sync.Mutex
	sent     int64
	total    int64
	groups   map[group]int64
	order    []group
	problems map[problem][]netip.Addr
	answered map[scope.Host]bool
	alerts   map[scope.Host]string
	needed   []Request
	// session has what may be the session of a login test, and full says
	// that there was more.
	session map[string]bool
	full    bool
	// pages are those asked for, and whether they gave a response.
	pages map[string]bool
	// start has the start URL and those it redirects to. watch: there is one.
	start      map[string]bool
	watch      bool
	startError int
	startWell  bool
}

func newRecord(pages []string, start string) *record {
	r := &record{
		start: map[string]bool{}, session: map[string]bool{},
		groups: map[group]int64{}, problems: map[problem][]netip.Addr{}, answered: map[scope.Host]bool{},
		alerts: map[scope.Host]string{}, pages: make(map[string]bool, len(pages)),
	}
	for _, p := range pages {
		r.pages[p] = false
	}
	if u, err := url.Parse(start); err == nil && start != "" {
		r.start[urlKey(u)], r.watch = true, true
	}
	return r
}

// cut copies what it keeps, or the whole text would stay in memory.
func cut(s string, n int) string { return strings.Clone(s[:min(len(s), n)]) }

func (r *record) block(method, url string, why Reason) {
	// What the tool hid before asking (F-008).
	url = strings.ReplaceAll(url, "%5Bhidden%5D", hidden)
	g := group{cut(method, maxMethod), cut(url, maxRecordedURL), why}
	r.mu.Lock()
	defer r.mu.Unlock()
	r.total++
	if _, ok := r.groups[g]; !ok {
		if len(r.groups) == maxGroups {
			return
		}
		r.order = append(r.order, g)
	}
	r.groups[g]++
}

// problem records why a host of the scope cannot be used. There are few
// hosts and reasons, so they need no limit.
func (r *record) problem(h scope.Host, why Reason, addrs ...netip.Addr) {
	r.mu.Lock()
	defer r.mu.Unlock()
	k := problem{h, why}
	known := r.problems[k]
	for _, a := range addrs {
		if len(known) < maxNotApproved && !slices.Contains(known, a) {
			known = append(known, a)
		}
	}
	r.problems[k] = known
}

// refusedCertificate records that a host did not take the client certificate.
func (r *record) refusedCertificate(h scope.Host, alert string) {
	r.problem(h, ReasonClientCertificate)
	r.mu.Lock()
	defer r.mu.Unlock()
	r.alerts[h] = alert
}

// parameters of a path: some applications write the session there
// (";jsessionid=…").
var parameters = regexp.MustCompile(`;[^/]*`)

// carries remembers the values of a session that a request sends, or that an
// answer sets, to hide them in the paths.
func (r *record) carries(sent http.Header, set []*http.Cookie) {
	cookies := (&http.Request{Header: sent}).Cookies()
	values := make([]string, 0, len(cookies)+len(set)+2)
	for _, c := range slices.Concat(cookies, set) {
		values = append(values, c.Value)
	}
	for _, a := range sent.Values("Authorization") {
		_, token, _ := strings.Cut(a, " ")
		values = append(values, a, token)
	}
	r.mu.Lock()
	defer r.mu.Unlock()
	for _, v := range values {
		word := !strings.ContainsFunc(v, func(c rune) bool { return (c < 'a' || c > 'z') && (c < 'A' || c > 'Z') })
		if len(v) < minValue || (word && len(v) < minWord) || len(v) > maxRecordedURL || r.session[v] {
			continue
		}
		if len(r.session) == maxValues {
			r.full = true
			return
		}
		r.session[strings.Clone(v)] = true
	}
}

// withoutSession returns the requests that were needed, without the values
// of the session. With too many to remember, it returns no path.
func (r *record) withoutSession() []Request {
	values := slices.SortedFunc(maps.Keys(r.session), func(a, b string) int {
		return cmp.Or(cmp.Compare(len(b), len(a)), strings.Compare(a, b))
	})
	var out []Request
	for _, n := range r.needed {
		scheme, rest, _ := strings.Cut(n.URL, "://")
		host, path, _ := strings.Cut(rest, "/")
		if r.full {
			path = hidden
		}
		for _, v := range values {
			for _, written := range []string{v, url.PathEscape(v), url.QueryEscape(v)} {
				path = strings.ReplaceAll(path, written, hidden)
			}
		}
		n.URL = scheme + "://" + host + "/" + path
		if !slices.Contains(out, n) {
			out = append(out, n)
		}
	}
	return out
}

// need records a request that signing in needed.
func (r *record) need(method string, u url.URL) {
	u.RawQuery, u.ForceQuery = "", false
	whole := parameters.ReplaceAllString(u.String(), "")
	n := Request{Method: cut(method, maxMethod), URL: cut(whole, maxRecordedURL)}
	if len(n.URL) < len(whole) {
		// Without the piece of a name that is left, which could be one of a
		// session.
		n.URL = n.URL[:strings.LastIndexByte(n.URL, '/')+1]
	}
	r.mu.Lock()
	defer r.mu.Unlock()
	if len(r.needed) < maxNeeded && !slices.Contains(r.needed, n) {
		r.needed = append(r.needed, n)
	}
}

func (r *record) request() {
	r.mu.Lock()
	defer r.mu.Unlock()
	r.sent++
}

// refused says whether a status code tells nothing about the page: the target
// did not let the scan see it, or failed. What was there can still be there,
// which is not so for a page that does not exist.
func refused(status int) bool {
	switch status {
	case http.StatusUnauthorized, http.StatusForbidden, http.StatusNotAcceptable, http.StatusProxyAuthRequired,
		http.StatusRequestTimeout, http.StatusTooManyRequests, http.StatusUnavailableForLegalReasons:
		return true
	}
	return status >= http.StatusInternalServerError
}

// urlKey names a URL to compare it, or is empty if it is not one of a site or
// is too long to keep.
func urlKey(u *url.URL) string {
	l, ok := scope.Locate(u.String())
	if !ok || len(l.Escaped)+len(u.RawQuery) > scope.MaxURLBytes {
		return ""
	}
	return l.HostPort() + l.Escaped + "?" + u.RawQuery
}

func (r *record) answer(h scope.Host, u url.URL, method string, resp *http.Response) {
	page := ""
	// What these answer can be right when the page itself is refused, as with
	// the questions that a browser asks before a request to another site.
	if len(r.pages) > 0 && method != http.MethodOptions && method != http.MethodHead && !refused(resp.StatusCode) {
		page = scope.Location{Host: h, Path: cmp.Or(u.Path, "/")}.PageID()
	}
	asked, next := "", ""
	if r.watch && method == http.MethodGet {
		asked = urlKey(&u)
		if to := resp.Header.Get("Location"); to != "" && resp.StatusCode >= 300 && resp.StatusCode < 400 {
			if ref, err := u.Parse(to); err == nil {
				next = urlKey(ref)
			}
		}
	}
	r.mu.Lock()
	defer r.mu.Unlock()
	r.answered[h] = true
	if _, ok := r.pages[page]; ok {
		r.pages[page] = true
	}
	if asked == "" || !r.start[asked] {
		return
	}
	switch {
	case next != "":
		if len(r.start) < maxStart {
			r.start[next] = true
		}
	case resp.StatusCode < http.StatusBadRequest:
		r.startWell = true
	case r.startError == 0:
		r.startError = resp.StatusCode
	}
}

// state returns what is recorded, with the blocked requests and the pages
// only when it is the final one. hosts gives the order.
func (r *record) state(hosts []scope.Host, final bool) State {
	r.mu.Lock()
	defer r.mu.Unlock()
	out := State{Sent: r.sent, BlockedTotal: r.total, Problems: []Problem{}, Answered: []scope.Host{}}
	for _, h := range hosts {
		if r.answered[h] {
			out.Answered = append(out.Answered, h)
		}
		for _, why := range []Reason{
			ReasonAddress, ReasonAddressNotApproved, ReasonUnresolved, ReasonUnreachable, ReasonCertificate,
			ReasonClientCertificate, ReasonNoResponse, ReasonGateway,
		} {
			if addrs, ok := r.problems[problem{h, why}]; ok {
				p := Problem{Host: h, Reason: why, Addresses: slices.Clone(addrs)}
				if why == ReasonClientCertificate {
					p.Alert = r.alerts[h]
				}
				out.Problems = append(out.Problems, p)
			}
		}
	}
	if !r.startWell {
		out.StartError = r.startError
	}
	if final {
		for _, g := range r.order {
			out.Blocked = append(out.Blocked, Blocked{Method: g.method, URL: g.url, Reason: g.reason, Count: r.groups[g]})
		}
		for p, ok := range r.pages {
			if ok {
				out.Pages = append(out.Pages, p)
			}
		}
		slices.Sort(out.Pages)
		out.Needed = r.withoutSession()
	}
	return out
}
