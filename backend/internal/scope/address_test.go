package scope

import (
	"net/netip"
	"testing"
)

func TestThisComputer(t *testing.T) {
	for _, s := range []string{"localhost", "LocalHost.", "app.localhost", "127.0.0.1", "::1", "[::1]", "::ffff:127.0.0.1", "0:0:0:0:0:0:0:1"} {
		if h, err := ParseHost(s, 80); err != nil || !ThisComputer(h.Name) {
			t.Errorf("%s = %+v, %v", s, h, err)
		}
	}
	for _, s := range []string{"127.0.0.2", "0.0.0.0", "::", "localhost.example.com", "notlocalhost", "host.docker.internal", "192.168.77.10"} {
		if h, err := ParseHost(s, 80); err != nil || ThisComputer(h.Name) {
			t.Errorf("%s = %+v, %v", s, h, err)
		}
	}
}

func TestClassify(t *testing.T) {
	own := prefixes("172.20.0.0/16", "fd12:3456::/64")
	for class, addrs := range map[Class][]string{
		Public: {"1.1.1.1", "100.63.255.255", "100.128.0.1", "172.15.0.1", "172.32.0.1", "192.167.1.1", "2606:4700::1111",
			"::ffff:1.1.1.1", "64:ff9b::101:101", "2002:101:101::1"},
		Private: {"10.20.4.15", "172.16.0.1", "172.31.255.255", "192.168.77.10", "100.64.0.1", "fd00::1", "fc00::1",
			"::ffff:10.0.0.1", "64:ff9b::a00:1", "2002:c0a8:101::1"},
		Never: {"0.0.0.0", "127.0.0.1", "127.8.8.8", "169.254.169.254", "224.0.0.1", "240.0.0.1", "255.255.255.255", "192.0.0.192",
			"192.0.2.1", "198.18.0.1", "198.51.100.7", "203.0.113.9", "100.100.100.200", "168.63.129.16", "fd00:ec2::254",
			"fd00:100::100:200", "fd20:ce::254", "fd00:c1::a9fe:a9fe", "fd00:42::42",
			"::", "::1", "::127.0.0.1", "fe80::1", "fec0::1", "ff02::1", "2001::1", "2001:db8::1", "3fff::1", "64:ff9b:1::1", "4000::1",
			"::ffff:127.0.0.1", "::ffff:169.254.169.254", "64:ff9b::7f00:1", "64:ff9b::a9fe:a9fe", "2002:7f00:1::", "2002:a9fe:a9fe::1",
			"172.20.0.1", "::ffff:172.20.3.4", "64:ff9b::ac14:1", "2002:ac14:1::", "fd12:3456::9"},
	} {
		for _, s := range addrs {
			if got := Classify(netip.MustParseAddr(s), own); got != class {
				t.Errorf("%s = %d, want %d", s, got, class)
			}
		}
	}
	if Classify(netip.Addr{}, nil) != Never || Classify(netip.MustParseAddr("fe80::1%eth0"), nil) != Never {
		t.Error("an invalid address or one with a zone is not Never")
	}
}
