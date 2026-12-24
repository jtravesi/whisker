package vulns

import (
	"bytes"
	"encoding/hex"
	"strings"
	"testing"
)

func code(file string, line int, snippet string) Item {
	return Item{Category: "sast", RuleID: "js-eval", File: file, Line: line, Col: 1, Snippet: snippet}
}

func dep(pkg, version, file, id string) Item {
	return Item{Category: "sca", RuleID: id, File: file, Ecosystem: "npm", Package: pkg, InstalledVersion: version}
}

func secret(kind, file string, line int) Item {
	return Item{Category: "secrets", RuleID: "r", SecretType: kind, File: file, Line: line}
}

func page(passive bool, method, host, path, param string) Item {
	return Item{Category: "dast", RuleID: "40012", Target: "t1", Host: host, Method: method, Path: path, Param: param, Passive: passive}
}

func TestSameVulnerability(t *testing.T) {
	one := func(root string, it Item) []byte { return Fingerprints(root, []Item{it})[0] }
	base := code("src/a.js", 10, "eval(x)\n")
	lodash := dep("lodash", "4.17.15", "package-lock.json", "CVE-2020-8203")
	key := secret("AWS key", "a.env", 3)
	xss := page(false, "GET", "a.example:80", "/orders/1", "q")
	header := page(true, "GET", "a.example:80", "/", "csp")
	other := xss
	other.Target = "t2"
	for name, tc := range map[string]struct {
		rootA, rootB string
		a, b         Item
		same         bool
	}{
		"moved code":                 {"", "", base, code("src/a.js", 99, "eval(x)\n"), true},
		"reindented code":            {"", "", base, code("src/a.js", 10, "\t  eval( x )\r\n"), true},
		"edited code":                {"", "", base, code("src/a.js", 10, "eval(y)\n"), false},
		"another file":               {"", "", base, code("src/b.js", 10, "eval(x)\n"), false},
		"another rule":               {"", "", base, Item{Category: "sast", RuleID: "js-other", File: "src/a.js", Line: 10, Col: 1, Snippet: "eval(x)\n"}, false},
		"other top-level folder":     {"shop-main", "shop-1.2", code("shop-main/src/a.js", 10, "eval(x)"), code("shop-1.2/src/a.js", 10, "eval(x)"), true},
		"no top-level folder":        {"", "shop", base, code("shop/src/a.js", 10, "eval(x)"), true},
		"folder with its prefix":     {"shop", "", code("shop2/a.js", 1, "x"), code("a.js", 1, "x"), false},
		"another CVE":                {"", "", lodash, dep("lodash", "4.17.15", "package-lock.json", "CVE-2021-23337"), true},
		"another version":            {"", "", lodash, dep("lodash", "4.17.20", "package-lock.json", "CVE-2020-8203"), false},
		"another manifest":           {"", "", lodash, dep("lodash", "4.17.15", "api/package-lock.json", "CVE-2020-8203"), false},
		"fields do not run on":       {"", "", dep("ab", "c", "f", "x"), dep("a", "bc", "f", "x"), false},
		"moved secret":               {"", "", key, secret("AWS key", "a.env", 30), true},
		"another kind of secret":     {"", "", key, secret("npm token", "a.env", 3), false},
		"another number in the path": {"", "", xss, page(false, "GET", "a.example:80", "/orders/22", "q"), true},
		"another path":               {"", "", xss, page(false, "GET", "a.example:80", "/orders/new", "q"), false},
		"another method":             {"", "", xss, page(false, "POST", "a.example:80", "/orders/1", "q"), false},
		"another parameter":          {"", "", xss, page(false, "GET", "a.example:80", "/orders/1", "r"), false},
		"another port":               {"", "", xss, page(false, "GET", "a.example:81", "/orders/1", "q"), false},
		"another target":             {"", "", xss, other, false},
		"passive, another page":      {"", "", header, page(true, "POST", "a.example:80", "/about", "csp"), true},
		"passive, another header":    {"", "", header, page(true, "GET", "a.example:80", "/", "hsts"), false},
		"passive, another host":      {"", "", header, page(true, "GET", "b.example:80", "/", "csp"), false},
	} {
		if got := bytes.Equal(one(tc.rootA, tc.a), one(tc.rootB, tc.b)); got != tc.same {
			t.Errorf("%s: same = %v", name, got)
		}
	}
}

func TestReindentedLongMatch(t *testing.T) {
	line := strings.Repeat("x", 120) + "\n"
	cut := func(s string) string { return s[:2048] }
	a := code("a.js", 1, cut(strings.Repeat(line, 20)))
	b := code("a.js", 1, cut(strings.Repeat("        "+line, 20)))
	if !bytes.Equal(Fingerprints("", []Item{a})[0], Fingerprints("", []Item{b})[0]) {
		t.Error("indentation changed the fingerprint of a cut snippet")
	}
}

func TestIdenticalMatchesByPosition(t *testing.T) {
	a := Fingerprints("", []Item{code("a.js", 5, "eval(x)"), code("a.js", 50, "eval(x)"), code("a.js", 7, "other(x)")})
	// The same matches, reported in another order and further down.
	b := Fingerprints("", []Item{code("a.js", 60, "eval(x)"), code("a.js", 9, "other(x)"), code("a.js", 8, "eval(x)")})
	if bytes.Equal(a[0], a[1]) {
		t.Error("identical matches share a fingerprint")
	}
	if !bytes.Equal(a[0], b[2]) || !bytes.Equal(a[1], b[0]) || !bytes.Equal(a[2], b[1]) {
		t.Error("identical matches are not told apart by position")
	}
}

// A stored fingerprint must keep its value: changing the method needs a new
// FingerprintVersion and a migration.
func TestFingerprintIsStable(t *testing.T) {
	for want, it := range map[string]Item{
		"c195fd6fd31efd324309fdd7b08c95aa725a390643103f4384272f9750ebb86c": code("src/a.js", 10, "eval(x)"),
		"3d0efddbace91e35c7874aec43c84fc9d719d3657939b8c0cb28ce18a639c242": dep("lodash", "4.17.15", "package-lock.json", "CVE-2020-8203"),
		"27bde9f12d74c163a75ddda83e9ccb83770c9fc631127e5e720413669fe0186e": secret("AWS key", "a.env", 3),
		"82a2e8a8c4b24c8ec55773f698dd1777ca7c3f3ad0c479a14676444c222fc379": page(false, "GET", "a.example:80", "/orders/1", "q"),
		"959fd5373d4babda0fc665fe4a8fd746778c262359f2fa2574af753f5c135265": page(true, "GET", "a.example:80", "/", "csp"),
	} {
		if got := hex.EncodeToString(Fingerprints("", []Item{it})[0]); got != want {
			t.Errorf("%s: %s, want %s", it.Category, got, want)
		}
	}
}
