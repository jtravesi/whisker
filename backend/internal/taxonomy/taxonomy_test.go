package taxonomy

import (
	"strings"
	"testing"
)

func TestOWASP2025(t *testing.T) {
	o := OWASP2025()
	if len(o.Categories) != 10 {
		t.Fatalf("%d categories", len(o.Categories))
	}
	// Spot checks against MITRE's CWE view 1450.
	cases := map[int]string{
		22: "A01:2025", 601: "A01:2025", 918: "A01:2025",
		611: "A02:2025", 614: "A02:2025", 1004: "A02:2025",
		327: "A04:2025", 328: "A04:2025", 338: "A04:2025",
		78: "A05:2025", 79: "A05:2025", 89: "A05:2025", 94: "A05:2025", 95: "A05:2025",
		295: "A07:2025", 798: "A07:2025",
		502: "A08:2025",
		117: "A09:2025",
		209: "A10:2025",
	}
	for cwe, want := range cases {
		got, ok := o.CategoryOf(cwe)
		if !ok || got != want {
			t.Errorf("CWE-%d: got %q, want %q", cwe, got, want)
		}
	}
	if _, ok := o.CategoryOf(1333); ok {
		t.Error("CWE-1333 is not in view 1450")
	}
	c, ok := o.Category("A05:2025")
	if !ok || c.Name != "Injection" {
		t.Fatalf("A05: %+v", c)
	}
	if c, _ := o.Category("A09:2025"); c.Name != "Logging & Alerting Failures" {
		t.Fatalf("A09 name %q", c.Name)
	}
	if _, ok := o.Category("A05:2021"); ok {
		t.Fatal("2021 category found")
	}
	if ids := o.CategoryIDs(); len(ids) != 10 || ids[0] != "A01:2025" || ids[9] != "A10:2025" {
		t.Fatalf("ids %v", ids)
	}
}

func TestParseOWASPRejects(t *testing.T) {
	cases := map[string]string{
		"not json":      `nope`,
		"unknown field": `{"source":"x","categories":[],"extra":1}`,
		"too few":       `{"source":"x","categories":[{"id":"A01:2025","name":"a","cwe":[1]}]}`,
		"no source":     `{"categories":[]}`,
	}
	for name, data := range cases {
		if _, err := ParseOWASP([]byte(data)); err == nil {
			t.Errorf("%s: accepted", name)
		}
	}
	// A CWE in two categories.
	var b strings.Builder
	b.WriteString(`{"source":"x","categories":[`)
	for i := 1; i <= 10; i++ {
		if i > 1 {
			b.WriteString(",")
		}
		id := "A0" + string(rune('0'+i)) + ":2025"
		if i == 10 {
			id = "A10:2025"
		}
		b.WriteString(`{"id":"` + id + `","name":"n","cwe":[7]}`)
	}
	b.WriteString(`]}`)
	if _, err := ParseOWASP([]byte(b.String())); err == nil || !strings.Contains(err.Error(), "CWE-7") {
		t.Errorf("duplicate CWE: %v", err)
	}
}

func TestParseCWE(t *testing.T) {
	for in, want := range map[string]int{"CWE-89": 89, "CWE-1004": 1004} {
		if got, ok := ParseCWE(in); !ok || got != want {
			t.Errorf("%s: %d %v", in, got, ok)
		}
	}
	for _, in := range []string{"89", "CWE-0", "CWE-089", "cwe-89", "CWE-89 ", "CWE-1234567"} {
		if _, ok := ParseCWE(in); ok {
			t.Errorf("%q accepted", in)
		}
	}
}
