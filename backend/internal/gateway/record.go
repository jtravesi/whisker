package gateway

import (
	"net/netip"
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
}

func newRecord() *record {
	return &record{groups: map[group]int64{}, problems: map[problem][]netip.Addr{}, answered: map[scope.Host]bool{}}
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

func (r *record) request() {
	r.mu.Lock()
	defer r.mu.Unlock()
	r.sent++
}

func (r *record) answer(h scope.Host) {
	r.mu.Lock()
	defer r.mu.Unlock()
	r.answered[h] = true
}

// state returns what is recorded, with the blocked requests only if asked.
// hosts gives the order.
func (r *record) state(hosts []scope.Host, blocked bool) State {
	r.mu.Lock()
	defer r.mu.Unlock()
	out := State{Sent: r.sent, BlockedTotal: r.total, Problems: []Problem{}, Answered: []scope.Host{}}
	for _, h := range hosts {
		if r.answered[h] {
			out.Answered = append(out.Answered, h)
		}
		for _, why := range []Reason{
			ReasonAddress, ReasonAddressNotApproved, ReasonUnresolved, ReasonUnreachable, ReasonCertificate, ReasonNoResponse, ReasonGateway,
		} {
			if addrs, ok := r.problems[problem{h, why}]; ok {
				out.Problems = append(out.Problems, Problem{Host: h, Reason: why, Addresses: slices.Clone(addrs)})
			}
		}
	}
	if blocked {
		for _, g := range r.order {
			out.Blocked = append(out.Blocked, Blocked{Method: g.method, URL: g.url, Reason: g.reason, Count: r.groups[g]})
		}
	}
	return out
}
