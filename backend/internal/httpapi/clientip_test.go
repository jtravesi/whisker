package httpapi

import (
	"context"
	"net/http"
	"net/http/httptest"
	"net/netip"
	"testing"
)

func TestClientIP(t *testing.T) {
	trusted := []netip.Prefix{netip.MustParsePrefix("10.0.0.0/8"), netip.MustParsePrefix("2001:db8:ffff::/48")}
	cases := []struct {
		name   string
		xff    []string
		remote string
		want   string
	}{
		{"no header uses peer", nil, "172.18.0.5:41234", "172.18.0.5"},
		{"nginx appended entry", []string{"203.0.113.9"}, "172.18.0.5:1", "203.0.113.9"},
		{"spoofed left entries ignored", []string{"1.2.3.4, 203.0.113.9"}, "172.18.0.5:1", "203.0.113.9"},
		{"operator proxy skipped", []string{"198.51.100.7, 10.1.2.3"}, "172.18.0.5:1", "198.51.100.7"},
		{"spoof behind trusted proxy", []string{"1.2.3.4, 198.51.100.7, 10.1.2.3"}, "172.18.0.5:1", "198.51.100.7"},
		{"multiple headers", []string{"1.2.3.4", "198.51.100.7, 10.1.2.3"}, "172.18.0.5:1", "198.51.100.7"},
		{"garbage resets the left side", []string{"198.51.100.7, garbage, 10.1.2.3"}, "172.18.0.5:1", "10.1.2.3"},
		{"ipv6 trusted chain", []string{"2001:db8:1::7, 2001:db8:ffff::1"}, "[fd00::5]:1", "2001:db8:1::7"},
		{"ipv4-mapped ipv6", []string{"::ffff:203.0.113.9"}, "172.18.0.5:1", "203.0.113.9"},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			req := httptest.NewRequestWithContext(context.Background(), http.MethodGet, "/", nil)
			req.RemoteAddr = c.remote
			for _, v := range c.xff {
				req.Header.Add("X-Forwarded-For", v)
			}
			got := clientIP(req, trusted)
			if got == nil || got.String() != c.want {
				t.Errorf("clientIP = %v, want %s", got, c.want)
			}
		})
	}
}
