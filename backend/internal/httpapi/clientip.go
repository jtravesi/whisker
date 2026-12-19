package httpapi

import (
	"net"
	"net/http"
	"net/netip"
	"strings"
)

// clientIP returns the client address recorded in the audit log.
//
// The api is only reachable through the web container (nginx), which appends
// the address it saw to X-Forwarded-For. The chain is walked from the right:
// the rightmost entry is nginx's peer; entries that belong to the operator's
// reverse proxies (trusted) are skipped. Each proxy appends the peer it
// received the request from, so the first untrusted entry from the right is
// the address the nearest trusted proxy saw: the client. Values a client
// puts in the header sit further left and are never reached. This relies on
// trusted proxies appending to X-Forwarded-For, as nginx, Caddy and Traefik do.
func clientIP(r *http.Request, trusted []netip.Prefix) *netip.Addr {
	var chain []netip.Addr
	for _, header := range r.Header.Values("X-Forwarded-For") {
		for _, part := range strings.Split(header, ",") {
			addr, err := netip.ParseAddr(strings.TrimSpace(part))
			if err != nil {
				// Anything left of an unparseable entry is not trustworthy.
				chain = chain[:0]
				continue
			}
			chain = append(chain, addr.Unmap())
		}
	}
	if len(chain) == 0 {
		return remoteAddr(r)
	}
	for i := len(chain) - 1; i > 0; i-- {
		if !isTrusted(chain[i], trusted) {
			return &chain[i]
		}
	}
	return &chain[0]
}

func remoteAddr(r *http.Request) *netip.Addr {
	host, _, err := net.SplitHostPort(r.RemoteAddr)
	if err != nil {
		host = r.RemoteAddr
	}
	addr, err := netip.ParseAddr(host)
	if err != nil {
		return nil
	}
	addr = addr.Unmap()
	return &addr
}

func isTrusted(addr netip.Addr, trusted []netip.Prefix) bool {
	for _, p := range trusted {
		if p.Contains(addr) {
			return true
		}
	}
	return false
}
