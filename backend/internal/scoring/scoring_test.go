package scoring

import (
	"strings"
	"testing"
)

func rating(s float64) string {
	switch {
	case s >= 9:
		return "CRITICAL"
	case s >= 7:
		return "HIGH"
	case s >= 4:
		return "MEDIUM"
	case s > 0:
		return "LOW"
	}
	return "NONE"
}

func TestV31(t *testing.T) {
	want := Score{"CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H", 9.8}
	for _, v := range []string{
		want.Vector,
		"CVSS:3.0/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H",
		want.Vector + "/E:U/RL:O/RC:C", // temporal metrics are left out
	} {
		if got, err := V31(v); err != nil || got != want {
			t.Errorf("%s: %+v, %v", v, got, err)
		}
	}
	for _, v := range []string{"", "AV:N/AC:M/Au:N/C:N/I:P/A:P", "CVSS:3.1/AV:N", "CVSS:4.0/AV:N", want.Vector + strings.Repeat("/", 600)} {
		if _, err := V31(v); err == nil {
			t.Errorf("%.40q accepted", v)
		}
	}
}

func TestV40(t *testing.T) {
	want := Score{"CVSS:4.0/AV:N/AC:L/AT:N/PR:N/UI:N/VC:H/VI:H/VA:H/SC:N/SI:N/SA:N", 9.3}
	for _, v := range []string{want.Vector, want.Vector + "/E:U", want.Vector + "/CR:L/IR:L/AR:L/MAV:P"} {
		if got, err := V40(v); err != nil || got != want {
			t.Errorf("%s: %+v, %v", v, got, err)
		}
	}
	if _, err := V40("CVSS:4.0/AV:N"); err == nil {
		t.Error("incomplete vector accepted")
	}
}

func TestDerived(t *testing.T) {
	for _, tc := range []struct{ v31, v40 string }{
		// The example in the design: 4.0 estimated from 3.1.
		{"AV:N/AC:H/PR:N/UI:N/S:U/C:H/I:H/A:H", "AV:N/AC:H/AT:N/PR:N/UI:N/VC:H/VI:H/VA:H/SC:N/SI:N/SA:N"},
		{"AV:N/AC:L/PR:N/UI:R/S:C/C:L/I:L/A:N", "AV:N/AC:L/AT:N/PR:N/UI:P/VC:L/VI:L/VA:N/SC:L/SI:L/SA:N"},
		{"AV:L/AC:L/PR:H/UI:N/S:C/C:H/I:N/A:H", "AV:L/AC:L/AT:N/PR:H/UI:N/VC:H/VI:N/VA:H/SC:L/SI:N/SA:L"},
	} {
		s31, err := V31(prefix31 + tc.v31)
		if err != nil {
			t.Fatal(err)
		}
		s40, err := To40(s31)
		if err != nil || s40.Vector != prefix40+tc.v40 {
			t.Errorf("To40(%s) = %s, %v", tc.v31, s40.Vector, err)
		}
		// What 4.0 keeps apart is enough to go back.
		if back, err := To31(s40); err != nil || back != s31 {
			t.Errorf("To31(%s) = %+v, %v", tc.v40, back, err)
		}
	}
	for v40, v31 := range map[string]string{
		// Attack requirements count as complexity; active interaction as any.
		"AV:N/AC:L/AT:P/PR:L/UI:A/VC:L/VI:N/VA:N/SC:N/SI:N/SA:N": "AV:N/AC:H/PR:L/UI:R/S:U/C:L/I:N/A:N",
		// Impact only on other systems is not lost.
		"AV:A/AC:L/AT:N/PR:N/UI:N/VC:N/VI:N/VA:N/SC:H/SI:L/SA:N": "AV:A/AC:L/PR:N/UI:N/S:C/C:H/I:L/A:N",
	} {
		s, err := V40(prefix40 + v40)
		if err != nil {
			t.Fatal(err)
		}
		if got, err := To31(s); err != nil || got.Vector != prefix31+v31 {
			t.Errorf("To31(%s) = %s, %v", v40, got.Vector, err)
		}
	}
}

func TestPublished(t *testing.T) {
	const a31, b31 = "CVSS:3.1/AV:N/AC:H/PR:N/UI:N/S:U/C:H/I:H/A:H", "CVSS:3.1/AV:L/AC:H/PR:N/UI:N/S:U/C:L/I:N/A:N"
	const a40 = "CVSS:4.0/AV:P/AC:L/AT:N/PR:N/UI:N/VC:L/VI:N/VA:N/SC:N/SI:N/SA:N"
	for name, tc := range map[string]struct {
		v31, v40   []string
		want31     string
		est31, e40 bool
	}{
		"both":          {[]string{a31, b31}, []string{a40}, a31, false, false},
		"invalid first": {[]string{"", "CVSS:3.1/nonsense", b31}, []string{a40}, b31, false, false},
		"only 3.1":      {[]string{a31}, []string{""}, a31, false, true},
		"only 4.0":      {nil, []string{a40}, "CVSS:3.1/AV:P/AC:L/PR:N/UI:N/S:U/C:L/I:N/A:N", true, false},
	} {
		p, err := Published(tc.v31, tc.v40, "LOW")
		if err != nil || p.V31.Vector != tc.want31 || p.V31Estimated != tc.est31 || p.V40Estimated != tc.e40 || p.V40.Vector == "" {
			t.Errorf("%s: %+v, %v", name, p, err)
		}
	}
	for severity, want := range map[string]string{
		"CRITICAL": "CRITICAL", "HIGH": "HIGH", "MEDIUM": "MEDIUM", "LOW": "LOW", "UNKNOWN": "MEDIUM", "": "MEDIUM",
	} {
		p, err := Published(nil, nil, severity)
		if err != nil || !p.V31Estimated || !p.V40Estimated || rating(p.V31.Score) != want || rating(p.V40.Score) != want {
			t.Errorf("%q: %+v, %v", severity, p, err)
		}
	}
}

func TestBase(t *testing.T) {
	const v31, v40 = "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H", "CVSS:4.0/AV:N/AC:L/AT:N/PR:N/UI:N/VC:H/VI:H/VA:H/SC:N/SI:N/SA:N"
	for in, want := range map[string]struct {
		version string
		score   Score
	}{
		v31: {"3.1", Score{v31, 9.8}}, v40: {"4.0", Score{v40, 9.3}},
		// CVSS 3.1 does not fix the order of the metrics.
		"CVSS:3.1/AC:L/AV:N/PR:N/UI:N/S:U/C:H/I:H/A:H": {"3.1", Score{v31, 9.8}},
	} {
		if version, s, err := Base(in); err != nil || version != want.version || s != want.score {
			t.Errorf("%s: %s %+v %v", in, version, s, err)
		}
	}
	for _, in := range []string{
		"", "CVSS:3.1/", "CVSS:3.0" + v31[8:], v31 + "/E:X", v31 + "/AV:N", v31 + "/", v31 + "/MAV:L", v31[:len(v31)-4],
		v40 + "/E:A", v40 + "/", v40[:len(v40)-5], " " + v40, "CVSS:4.0" + v31[8:], "CVSS:2.0" + v31[8:],
	} {
		if version, s, err := Base(in); err == nil {
			t.Errorf("%q is accepted: %s %+v", in, version, s)
		}
	}
}
