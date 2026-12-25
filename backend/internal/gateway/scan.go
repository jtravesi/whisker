package gateway

import (
	"errors"
	"fmt"
	"net/netip"
	"regexp"
	"slices"

	"github.com/jtravesi/whisker/backend/internal/scope"
)

// Mode is what a scan may send.
type Mode string

// Modes (F-007).
const (
	// Passive only sends GET, HEAD and OPTIONS.
	Passive Mode = "passive"
	// Full sends any method.
	Full Mode = "full"
)

// MaxRequestsPerSecond is the highest speed of a target (F-002).
const MaxRequestsPerSecond = 50

// Scan is what one scan may reach. Everything else is denied.
type Scan struct {
	Mode  Mode        `json:"mode"`
	Scope scope.Scope `json:"scope"`
	// RequestsPerSecond counts every request of the scan together.
	RequestsPerSecond int `json:"requests_per_second"`
	// AcceptInvalidCertificates is the option of the target.
	AcceptInvalidCertificates bool `json:"accept_invalid_certificates"`
	// Approved are the private addresses that an admin approved.
	Approved []Approval `json:"approved"`
	// Pages, as scope.Location.PageID names them, are those that the worker
	// wants to know about: whether each one can be seen (F-011).
	Pages []string `json:"pages,omitempty"`
	// Start is the start URL, to know whether it only gives errors.
	Start string `json:"start,omitempty"`
}

// MaxPages bounds Scan.Pages.
const MaxPages = 10000

var pageID = regexp.MustCompile(`^[0-9a-f]{32}$`)

// Approval lets a scan reach one private address, for one host and port.
type Approval struct {
	scope.Host
	Address netip.Addr `json:"address"`
}

// validate refuses what is not written as whisker stores it: comparing it
// with a request could go wrong.
func (s Scan) validate() error {
	if s.Mode != Passive && s.Mode != Full {
		return errors.New("unknown mode")
	}
	if s.RequestsPerSecond < 1 || s.RequestsPerSecond > MaxRequestsPerSecond {
		return errors.New("requests per second out of range")
	}
	if n := len(s.Scope.Hosts); n == 0 || n > scope.MaxHosts {
		return fmt.Errorf("%d hosts", n)
	}
	for _, h := range s.Scope.Hosts {
		if same, err := scope.ParseHost(h.Name, h.Port); err != nil || same != h {
			return errors.New("invalid host")
		}
	}
	for _, paths := range [][]string{s.Scope.Allowed, s.Scope.Excluded} {
		if len(paths) > scope.MaxPaths {
			return errors.New("too many paths")
		}
		for _, p := range paths {
			if same, err := scope.ParsePath(p); err != nil || same != p {
				return errors.New("invalid path")
			}
		}
	}
	if len(s.Pages) > MaxPages || slices.ContainsFunc(s.Pages, func(p string) bool { return !pageID.MatchString(p) }) {
		return errors.New("invalid pages")
	}
	if _, ok := scope.Locate(s.Start); !ok && s.Start != "" {
		return errors.New("invalid start URL")
	}
	for _, a := range s.Approved {
		if !slices.Contains(s.Scope.Hosts, a.Host) || !a.Address.IsValid() || a.Address != a.Address.Unmap() {
			return errors.New("invalid approval")
		}
	}
	return nil
}

// Reason says why a request did not get through.
type Reason string

// Reasons of blocked requests.
const (
	ReasonHost          Reason = "host_not_allowed"
	ReasonPath          Reason = "path_not_allowed"
	ReasonPathAmbiguous Reason = "path_ambiguous"
	ReasonMethod        Reason = "method_not_allowed"
	// ReasonHostMismatch: inside HTTPS, a request for a host that is not the
	// one of the connection.
	ReasonHostMismatch Reason = "host_mismatch"
	// ReasonProtocol: WebSocket, or anything that is not HTTP or HTTPS.
	ReasonProtocol Reason = "protocol_not_allowed"
	// ReasonMalformed: not a valid request to a proxy.
	ReasonMalformed Reason = "malformed"
	ReasonTooLarge  Reason = "too_large"
	// ReasonAddress: the host has an address that nobody can approve.
	ReasonAddress Reason = "address_not_allowed"
	// ReasonAddressNotApproved: the host has a private address that no admin
	// has approved for it.
	ReasonAddressNotApproved Reason = "address_not_approved"
)

// Reasons why an allowed request got no response. They are not blocked
// requests.
const (
	ReasonUnresolved  Reason = "unresolved"
	ReasonUnreachable Reason = "unreachable"
	ReasonCertificate Reason = "invalid_certificate"
	ReasonNoResponse  Reason = "no_response"
	// ReasonGateway: the gateway does not know which networks are whisker's,
	// so it connects to nothing.
	ReasonGateway Reason = "gateway_not_ready"
)

// Blocked is a group of equal requests that were blocked.
type Blocked struct {
	Method string `json:"method"`
	// URL without credentials or query string.
	URL    string `json:"url"`
	Reason Reason `json:"reason"`
	Count  int64  `json:"count"`
}

// Problem is a host of the scope that the scan could not use.
type Problem struct {
	scope.Host
	Reason Reason `json:"reason"`
	// Addresses without approval, for ReasonAddressNotApproved.
	Addresses []netip.Addr `json:"addresses,omitempty"`
}

// State is what happened in a scan so far.
type State struct {
	// Sent counts the requests that reached a target.
	Sent int64 `json:"sent"`
	// BlockedTotal is exact, also when there are too many groups to keep.
	BlockedTotal int64 `json:"blocked_total"`
	// Blocked is only in the answer to closing a scan.
	Blocked  []Blocked `json:"blocked,omitempty"`
	Problems []Problem `json:"problems"`
	// Answered are the hosts that gave at least one response.
	Answered []scope.Host `json:"answered"`
	// Pages are those of Scan.Pages that gave a response, without counting
	// those that say nothing about the page (refused). Only in the answer to
	// closing a scan.
	Pages []string `json:"pages,omitempty"`
	// StartError is the first status code of 400 or more that the start URL,
	// or where it redirects, answered a GET with. 0 if one was answered well.
	StartError int `json:"start_error,omitempty"`
}
