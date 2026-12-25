package gateway

import (
	"cmp"
	"net/http"
	"net/netip"
	"net/url"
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
		start:  map[string]bool{},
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

// need records a request that signing in needed.
func (r *record) need(method string, u url.URL) {
	u.RawQuery, u.ForceQuery = "", false
	n := Request{Method: cut(method, maxMethod), URL: cut(u.String(), maxRecordedURL)}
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
		out.Needed = slices.Clone(r.needed)
	}
	return out
}
