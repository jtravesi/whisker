// Package taxonomy holds the mapping data of F-013: OWASP Top 10:2025
// categories derived from CWE through MITRE's CWE view 1450. The data is
// a versioned file under taxonomy/ at the repository root, copied here by
// `make gen` and embedded.
package taxonomy

import (
	"bytes"
	_ "embed"
	"encoding/json"
	"errors"
	"fmt"
	"regexp"
	"slices"
)

//go:generate cp ../../../taxonomy/owasp-top10-2025.json owasp-top10-2025.gen.json

//go:embed owasp-top10-2025.gen.json
var owaspData []byte

// Category is an OWASP Top 10:2025 category.
type Category struct {
	// ID is e.g. "A05:2025".
	ID   string `json:"id"`
	Name string `json:"name"`
	// CWE lists the CWE IDs that view 1450 maps to the category.
	CWE []int `json:"cwe"`
}

// OWASP is the OWASP Top 10:2025 table.
type OWASP struct {
	Source     string     `json:"source"`
	Categories []Category `json:"categories"`
	byID       map[string]int
	byCWE      map[int]string
}

var (
	categoryID = regexp.MustCompile(`^A(0[1-9]|10):2025$`)
	cweID      = regexp.MustCompile(`^CWE-([1-9][0-9]{0,5})$`)
)

// ParseOWASP decodes and checks an OWASP table: ten categories A01 to A10,
// each CWE in exactly one of them.
func ParseOWASP(data []byte) (*OWASP, error) {
	dec := json.NewDecoder(bytes.NewReader(data))
	dec.DisallowUnknownFields()
	var t OWASP
	if err := dec.Decode(&t); err != nil {
		return nil, fmt.Errorf("owasp table: %w", err)
	}
	if t.Source == "" || len(t.Categories) != 10 {
		return nil, errors.New("owasp table: needs a source and ten categories")
	}
	t.byID = make(map[string]int, len(t.Categories))
	t.byCWE = map[int]string{}
	for i, c := range t.Categories {
		if !categoryID.MatchString(c.ID) || c.Name == "" {
			return nil, fmt.Errorf("owasp table: bad category %q", c.ID)
		}
		if _, dup := t.byID[c.ID]; dup {
			return nil, fmt.Errorf("owasp table: category %s twice", c.ID)
		}
		t.byID[c.ID] = i
		for _, w := range c.CWE {
			if w <= 0 {
				return nil, fmt.Errorf("owasp table: bad CWE %d in %s", w, c.ID)
			}
			if other, dup := t.byCWE[w]; dup {
				return nil, fmt.Errorf("owasp table: CWE-%d in %s and %s", w, other, c.ID)
			}
			t.byCWE[w] = c.ID
		}
	}
	return &t, nil
}

// Category returns the category with the given ID.
func (t *OWASP) Category(id string) (Category, bool) {
	i, ok := t.byID[id]
	if !ok {
		return Category{}, false
	}
	return t.Categories[i], true
}

// CategoryOf returns the ID of the category view 1450 maps cwe to.
func (t *OWASP) CategoryOf(cwe int) (string, bool) {
	id, ok := t.byCWE[cwe]
	return id, ok
}

// ParseCWE turns "CWE-89" into 89.
func ParseCWE(s string) (int, bool) {
	m := cweID.FindStringSubmatch(s)
	if m == nil {
		return 0, false
	}
	n := 0
	for _, r := range m[1] {
		n = n*10 + int(r-'0')
	}
	return n, true
}

var owasp = func() *OWASP {
	t, err := ParseOWASP(owaspData)
	if err != nil {
		panic(err)
	}
	return t
}()

// OWASP2025 returns the embedded OWASP Top 10:2025 table.
func OWASP2025() *OWASP { return owasp }

// CategoryIDs lists the categories' IDs in order.
func (t *OWASP) CategoryIDs() []string {
	ids := make([]string, 0, len(t.Categories))
	for _, c := range t.Categories {
		ids = append(ids, c.ID)
	}
	slices.Sort(ids)
	return ids
}
