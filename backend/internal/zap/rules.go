package zap

import (
	"bytes"
	_ "embed"
	"encoding/json"
	"errors"
	"fmt"
	"maps"
	"slices"

	"github.com/jtravesi/whisker/backend/internal/scans"
	"github.com/jtravesi/whisker/backend/internal/scoring"
	"github.com/jtravesi/whisker/backend/internal/taxonomy"
)

//go:generate cp ../../../taxonomy/zap-rules.json rules.gen.json

// rulesData says which of ZAP's rules run and what each one means. A rule
// that is not in it never runs, and `make check` fails if the image has one.
//
//go:embed rules.gen.json
var rulesData []byte

type rule struct {
	ID          int    `json:"id"`
	CWE         int    `json:"cwe"`
	Impact      string `json:"impact"`
	Title       string `json:"title"`
	Description string `json:"description"`

	passive  bool
	owasp    string
	v31, v40 scoring.Score
}

// ruleSet is the table of rules.
type ruleSet struct {
	// byID are the rules whose results are findings.
	byID map[int]rule
	// passive, active and helpers are the rules to run, in order.
	passive, active, helpers []int
	// leftOut never run.
	leftOut []int
}

// reasons to leave a rule out (taxonomy/README.md).
var reasons = []string{"denial-of-service", "external-server", "outside-scope", "informative"}

func loadRules() (ruleSet, error) { return parseRules(rulesData) }

func parseRules(data []byte) (ruleSet, error) {
	type other struct {
		ID     int    `json:"id"`
		Name   string `json:"name"`
		Reason string `json:"reason"`
	}
	var doc struct {
		Source  string `json:"source"`
		Impacts map[string]struct {
			CVSS31 string `json:"cvss_v3_1"`
			CVSS40 string `json:"cvss_v4_0"`
		} `json:"impacts"`
		Passive []rule  `json:"passive"`
		Active  []rule  `json:"active"`
		Helpers []other `json:"helpers"`
		LeftOut []other `json:"left_out"`
	}
	dec := json.NewDecoder(bytes.NewReader(data))
	dec.DisallowUnknownFields()
	if err := dec.Decode(&doc); err != nil {
		return ruleSet{}, fmt.Errorf("zap rules: %w", err)
	}
	set := ruleSet{byID: map[int]rule{}}
	seen := map[int]bool{}
	add := func(id int) error {
		if id < 0 || seen[id] {
			return fmt.Errorf("zap rules: bad or repeated rule %d", id)
		}
		seen[id] = true
		return nil
	}
	for _, list := range []struct {
		rules   []rule
		passive bool
		ids     *[]int
	}{{doc.Passive, true, &set.passive}, {doc.Active, false, &set.active}} {
		for _, r := range list.rules {
			if err := add(r.ID); err != nil {
				return ruleSet{}, err
			}
			impact, known := doc.Impacts[r.Impact]
			owasp, mapped := taxonomy.OWASP2025().CategoryOf(r.CWE)
			if !known || !mapped || r.Title == "" || len(r.Title) > scans.MaxTitle || r.Description == "" || len(r.Description) > scans.MaxDescription {
				return ruleSet{}, fmt.Errorf("zap rules: rule %d is not complete", r.ID)
			}
			r.passive, r.owasp = list.passive, owasp
			var err31, err40 error
			r.v31, err31 = scoring.V31(impact.CVSS31)
			r.v40, err40 = scoring.V40(impact.CVSS40)
			if err := errors.Join(err31, err40); err != nil {
				return ruleSet{}, fmt.Errorf("zap rules: impact %s: %w", r.Impact, err)
			}
			set.byID[r.ID] = r
			*list.ids = append(*list.ids, r.ID)
		}
	}
	for _, o := range doc.Helpers {
		if err := add(o.ID); err != nil {
			return ruleSet{}, err
		}
		set.helpers = append(set.helpers, o.ID)
	}
	for _, o := range doc.LeftOut {
		if err := add(o.ID); err != nil {
			return ruleSet{}, err
		}
		if !slices.Contains(reasons, o.Reason) {
			return ruleSet{}, fmt.Errorf("zap rules: rule %d is left out without a known reason", o.ID)
		}
		set.leftOut = append(set.leftOut, o.ID)
	}
	if len(set.passive) == 0 || len(set.active) == 0 {
		return ruleSet{}, errors.New("zap rules: none")
	}
	return set, nil
}

// CheckRules compares the table with the rules that an image has.
func CheckRules(image []int) error {
	set, err := loadRules()
	if err != nil {
		return err
	}
	missing := map[int]bool{}
	for _, id := range slices.Concat(set.passive, set.active, set.helpers, set.leftOut) {
		missing[id] = true
	}
	var unknown []int
	for _, id := range image {
		if !missing[id] {
			unknown = append(unknown, id)
		}
		delete(missing, id)
	}
	if len(unknown) > 0 || len(missing) > 0 {
		return fmt.Errorf("taxonomy/zap-rules.json does not match the image: %v are not in the table, and the image does not have %v",
			unknown, slices.Sorted(maps.Keys(missing)))
	}
	return nil
}
