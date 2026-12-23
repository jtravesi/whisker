package taxonomy

import (
	"slices"
	"testing"
)

func ids(ps []AttackPattern) []int {
	out := make([]int, len(ps))
	for i, p := range ps {
		out[i] = p.ID
	}
	return out
}

func TestCWEPatterns(t *testing.T) {
	c := CWE()
	if got := c.Name(1333); got != "Inefficient Regular Expression Complexity" {
		t.Errorf("name %q", got)
	}
	// A category, which some CVEs name, and an ID that does not exist.
	if c.Name(16) != "Configuration" || c.Name(999999) != "" {
		t.Errorf("names %q, %q", c.Name(16), c.Name(999999))
	}
	for _, x := range []struct {
		name          string
		first, others []int
		want          []int
	}{
		{"standard before detailed", []int{89}, nil, []int{66, 7, 108, 109, 110, 470}},
		{"meta last", []int{94}, nil, []int{77, 35, 242}},
		{"the first CWEs before the rest, once each", []int{1333}, []int{1333, 1321, 400}, []int{492, 1, 77, 180, 147, 227}},
		{"no pattern", []int{338, 1004}, nil, nil},
		{"unknown", []int{999999}, nil, nil},
		{"none", nil, nil, nil},
	} {
		if got := ids(c.Patterns(x.first, x.others)); !slices.Equal(got, x.want) {
			t.Errorf("%s: %v, want %v", x.name, got, x.want)
		}
	}
	// Every CWE of the OWASP table has a name here.
	for _, cat := range OWASP2025().Categories {
		for _, id := range cat.CWE {
			if c.Name(id) == "" {
				t.Errorf("CWE-%d has no name", id)
			}
		}
	}
}

func TestParseWeaknessesRejects(t *testing.T) {
	for name, data := range map[string]string{
		"not json":         `nope`,
		"unknown field":    `{"source":"x","cwe":[{"id":1,"name":"a"}],"capec":[],"extra":1}`,
		"no source":        `{"cwe":[{"id":1,"name":"a"}],"capec":[]}`,
		"empty":            `{"source":"x","cwe":[],"capec":[]}`,
		"repeated CWE":     `{"source":"x","cwe":[{"id":1,"name":"a"},{"id":1,"name":"b"}],"capec":[]}`,
		"no CWE name":      `{"source":"x","cwe":[{"id":1,"name":""}],"capec":[]}`,
		"unknown pattern":  `{"source":"x","cwe":[{"id":1,"name":"a","capec":[2]}],"capec":[]}`,
		"unknown level":    `{"source":"x","cwe":[{"id":1,"name":"a"}],"capec":[{"id":2,"name":"b","level":"High"}]}`,
		"repeated pattern": `{"source":"x","cwe":[{"id":1,"name":"a"}],"capec":[{"id":2,"name":"b","level":"Meta"},{"id":2,"name":"b","level":"Meta"}]}`,
	} {
		if _, err := ParseWeaknesses([]byte(data)); err == nil {
			t.Errorf("%s: accepted", name)
		}
	}
}
