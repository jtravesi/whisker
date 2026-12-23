package taxonomy

import (
	"bytes"
	_ "embed"
	"encoding/json"
	"errors"
	"fmt"
	"slices"
)

//go:generate cp ../../../taxonomy/cwe-capec.json cwe-capec.gen.json

//go:embed cwe-capec.gen.json
var weaknessData []byte

// Levels are the abstraction levels of CAPEC, in the order patterns are
// shown (F-013).
var Levels = []string{"Standard", "Detailed", "Meta"}

// Weakness is a CWE entry.
type Weakness struct {
	ID   int    `json:"id"`
	Name string `json:"name"`
	// CAPEC lists the attack patterns MITRE relates to it, not to broader
	// or narrower entries.
	CAPEC []int `json:"capec,omitempty"`
}

// AttackPattern is a CAPEC entry.
type AttackPattern struct {
	ID    int    `json:"id"`
	Name  string `json:"name"`
	Level string `json:"level"`
}

// Weaknesses is the table of CWE names and their CAPEC attack patterns.
type Weaknesses struct {
	Source   string          `json:"source"`
	CWE      []Weakness      `json:"cwe"`
	CAPEC    []AttackPattern `json:"capec"`
	byCWE    map[int]Weakness
	patterns map[int]AttackPattern
}

// ParseWeaknesses decodes and checks a table: entries are unique, and every
// related pattern is in it.
func ParseWeaknesses(data []byte) (*Weaknesses, error) {
	dec := json.NewDecoder(bytes.NewReader(data))
	dec.DisallowUnknownFields()
	var t Weaknesses
	if err := dec.Decode(&t); err != nil {
		return nil, fmt.Errorf("weakness table: %w", err)
	}
	if t.Source == "" || len(t.CWE) == 0 {
		return nil, errors.New("weakness table: needs a source and entries")
	}
	t.byCWE, t.patterns = make(map[int]Weakness, len(t.CWE)), make(map[int]AttackPattern, len(t.CAPEC))
	for _, p := range t.CAPEC {
		if _, dup := t.patterns[p.ID]; dup || p.ID <= 0 || p.Name == "" || !slices.Contains(Levels, p.Level) {
			return nil, fmt.Errorf("weakness table: bad or repeated CAPEC-%d", p.ID)
		}
		t.patterns[p.ID] = p
	}
	for _, w := range t.CWE {
		if _, dup := t.byCWE[w.ID]; dup || w.ID <= 0 || w.Name == "" {
			return nil, fmt.Errorf("weakness table: bad or repeated CWE-%d", w.ID)
		}
		for _, id := range w.CAPEC {
			if _, ok := t.patterns[id]; !ok {
				return nil, fmt.Errorf("weakness table: CWE-%d has the unknown CAPEC-%d", w.ID, id)
			}
		}
		t.byCWE[w.ID] = w
	}
	return &t, nil
}

// Name returns the name of a CWE, or "" when the table does not have it.
func (t *Weaknesses) Name(cwe int) string { return t.byCWE[cwe].Name }

// Patterns returns the attack patterns related to any of the CWEs, once
// each: those of the first list and then the others, by level and number.
func (t *Weaknesses) Patterns(first, others []int) []AttackPattern {
	var out []AttackPattern
	for _, cwes := range [][]int{first, others} {
		var group []AttackPattern
		for _, cwe := range cwes {
			for _, id := range t.byCWE[cwe].CAPEC {
				if p := t.patterns[id]; !slices.Contains(out, p) && !slices.Contains(group, p) {
					group = append(group, p)
				}
			}
		}
		slices.SortFunc(group, func(a, b AttackPattern) int {
			if d := slices.Index(Levels, a.Level) - slices.Index(Levels, b.Level); d != 0 {
				return d
			}
			return a.ID - b.ID
		})
		out = append(out, group...)
	}
	return out
}

var weaknesses = func() *Weaknesses {
	t, err := ParseWeaknesses(weaknessData)
	if err != nil {
		panic(err)
	}
	return t
}()

// CWE returns the embedded table of CWE names and CAPEC patterns.
func CWE() *Weaknesses { return weaknesses }
