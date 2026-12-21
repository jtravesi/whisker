package opengrep

import (
	"bytes"
	_ "embed"
	"encoding/json"
	"fmt"

	"github.com/jtravesi/whisker/backend/internal/opengrep/rulepack"
)

//go:generate go run ./rulesgen -rules ../../../rules -owasp ../../../taxonomy/owasp-top10-2025.json -out rules.gen.json

// rulesData is the metadata of the rules baked into the Opengrep image,
// checked by rulesgen at `make gen` time. Findings take their title,
// description, CWE, OWASP category, confidence and CVSS from here, never
// from Opengrep's output (SEC-15).
//
//go:embed rules.gen.json
var rulesData []byte

// Rule is one rule of the project's packs.
type Rule = rulepack.Rule

// Rules maps rule IDs to their metadata.
type Rules map[string]Rule

// LoadRules returns the embedded rules.
func LoadRules() (Rules, error) {
	return parseRules(rulesData)
}

func parseRules(data []byte) (Rules, error) {
	var doc struct {
		Rules []Rule `json:"rules"`
	}
	dec := json.NewDecoder(bytes.NewReader(data))
	dec.DisallowUnknownFields()
	if err := dec.Decode(&doc); err != nil {
		return nil, fmt.Errorf("rules metadata: %w", err)
	}
	out := make(Rules, len(doc.Rules))
	for _, r := range doc.Rules {
		if _, dup := out[r.ID]; dup {
			return nil, fmt.Errorf("rules metadata: %s twice", r.ID)
		}
		out[r.ID] = r
	}
	if len(out) == 0 {
		return nil, fmt.Errorf("rules metadata: no rules")
	}
	return out, nil
}
