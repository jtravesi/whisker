package httpapi

import (
	"net/netip"
	"sync"
	"time"

	"golang.org/x/time/rate"
)

// Sign-in attempts per client (SEC-22), on top of the per-account lockout:
// a burst of 10, then one every 6 seconds (10 per minute).
const (
	loginBurst      = 10
	loginInterval   = 6 * time.Second
	limiterIdleTTL  = 15 * time.Minute
	limiterMaxPeers = 10000
)

// ipLimiter rate-limits by client address. IPv6 clients are grouped by /64,
// since a single host usually controls a whole /64.
type ipLimiter struct {
	mu      sync.Mutex
	every   rate.Limit
	burst   int
	entries map[netip.Prefix]*limiterEntry
}

type limiterEntry struct {
	lim  *rate.Limiter
	seen time.Time
}

func newIPLimiter(interval time.Duration, burst int) *ipLimiter {
	return &ipLimiter{every: rate.Every(interval), burst: burst, entries: map[netip.Prefix]*limiterEntry{}}
}

func limiterKey(ip netip.Addr) netip.Prefix {
	bits := 32
	if ip.Is6() {
		bits = 64
	}
	p, _ := ip.Prefix(bits)
	return p
}

// Allow reports whether a request from ip may proceed now.
func (l *ipLimiter) Allow(ip *netip.Addr, now time.Time) bool {
	if ip == nil {
		return true
	}
	key := limiterKey(*ip)
	l.mu.Lock()
	defer l.mu.Unlock()
	if len(l.entries) >= limiterMaxPeers {
		l.evict(now)
	}
	e, ok := l.entries[key]
	if !ok {
		e = &limiterEntry{lim: rate.NewLimiter(l.every, l.burst)}
		l.entries[key] = e
	}
	e.seen = now
	return e.lim.AllowN(now, 1)
}

// evict drops idle entries; if the table is still full (many distinct
// clients), it starts over rather than grow without bound.
func (l *ipLimiter) evict(now time.Time) {
	for k, e := range l.entries {
		if now.Sub(e.seen) > limiterIdleTTL {
			delete(l.entries, k)
		}
	}
	if len(l.entries) >= limiterMaxPeers {
		l.entries = map[netip.Prefix]*limiterEntry{}
	}
}
