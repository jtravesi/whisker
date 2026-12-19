package httpapi

import (
	"net/netip"
	"testing"
	"time"
)

func TestIPLimiter(t *testing.T) {
	l := newIPLimiter(6*time.Second, 3)
	now := time.Date(2026, 12, 19, 12, 0, 0, 0, time.UTC)
	a := netip.MustParseAddr("192.0.2.1")
	b := netip.MustParseAddr("192.0.2.2")

	for i := range 3 {
		if !l.Allow(&a, now) {
			t.Fatalf("request %d within burst refused", i+1)
		}
	}
	if l.Allow(&a, now) {
		t.Fatal("request over burst allowed")
	}
	if !l.Allow(&b, now) {
		t.Fatal("another client was limited")
	}
	if !l.Allow(&a, now.Add(6*time.Second)) {
		t.Fatal("token not refilled after the interval")
	}
}

func TestIPLimiterGroupsIPv6By64(t *testing.T) {
	l := newIPLimiter(time.Minute, 1)
	now := time.Now()
	x := netip.MustParseAddr("2001:db8:1:2::1")
	y := netip.MustParseAddr("2001:db8:1:2::ffff")
	z := netip.MustParseAddr("2001:db8:1:3::1")
	if !l.Allow(&x, now) {
		t.Fatal("first request refused")
	}
	if l.Allow(&y, now) {
		t.Fatal("same /64 not grouped")
	}
	if !l.Allow(&z, now) {
		t.Fatal("different /64 limited")
	}
}

func TestIPLimiterBoundedTable(t *testing.T) {
	l := newIPLimiter(time.Minute, 1)
	now := time.Now()
	for i := range limiterMaxPeers + 10 {
		ip := netip.AddrFrom4([4]byte{10, byte(i >> 16), byte(i >> 8), byte(i)})
		l.Allow(&ip, now)
	}
	if len(l.entries) > limiterMaxPeers {
		t.Fatalf("limiter table grew to %d entries", len(l.entries))
	}
}
