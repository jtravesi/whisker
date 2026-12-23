// Package scoring parses and scores CVSS 3.1 and 4.0 vectors, and fills in
// the version a finding's source does not give (F-013). Vectors may come
// from tool output, which is untrusted (SEC-15): scores are always
// calculated here, never copied.
package scoring

import (
	"errors"
	"fmt"
	"math"
	"strings"

	gocvss31 "github.com/pandatix/go-cvss/31"
	gocvss40 "github.com/pandatix/go-cvss/40"
)

// Score is a CVSS base vector and its score.
type Score struct {
	Vector string  `json:"vector"`
	Score  float64 `json:"score"`
}

// Pair is a finding's score in both versions. A version its source did not
// publish is estimated.
type Pair struct {
	V31, V40                   Score
	V31Estimated, V40Estimated bool
}

const (
	prefix30 = "CVSS:3.0/"
	prefix31 = "CVSS:3.1/"
	prefix40 = "CVSS:4.0/"
	// maxVector bounds a vector before it is parsed.
	maxVector = 512
)

var (
	metrics31 = []string{"AV", "AC", "PR", "UI", "S", "C", "I", "A"}
	metrics40 = []string{"AV", "AC", "AT", "PR", "UI", "VC", "VI", "VA", "SC", "SI", "SA"}
)

func round1(x float64) float64 { return math.Round(x*10) / 10 }

type getter interface {
	Get(metric string) (string, error)
}

// base writes the base metrics of a parsed vector, in their usual order.
func base(prefix string, metrics []string, v getter) (string, error) {
	parts := make([]string, len(metrics))
	for i, m := range metrics {
		val, err := v.Get(m)
		if err != nil {
			return "", err
		}
		parts[i] = m + ":" + val
	}
	return prefix + strings.Join(parts, "/"), nil
}

// Versions of CVSS, as projects name them.
const (
	Version31 = "3.1"
	Version40 = "4.0"
)

// Base parses the vector a person gives and says its version. Unlike V31 and
// V40, it refuses any metric that is not a base one, and CVSS 3.0.
func Base(vector string) (version string, s Score, err error) {
	var metrics []string
	switch {
	case strings.HasPrefix(vector, prefix31):
		version, metrics = Version31, metrics31
		s, err = V31(vector)
	case strings.HasPrefix(vector, prefix40):
		version, metrics = Version40, metrics40
		s, err = V40(vector)
	default:
		return "", Score{}, errors.New("not a CVSS 3.1 or 4.0 vector")
	}
	if err != nil {
		return "", Score{}, err
	}
	// It has every base metric, or it would not have parsed.
	if strings.Count(vector, "/") != len(metrics) {
		return "", Score{}, errors.New("the vector has metrics that are not base metrics")
	}
	return version, s, nil
}

// V31 parses a CVSS 3.1 vector and scores its base metrics; any others are
// left out. A 3.0 vector is read as 3.1: the base metrics are the same.
func V31(vector string) (Score, error) {
	if len(vector) > maxVector {
		return Score{}, errors.New("CVSS 3.1 vector too long")
	}
	if rest, ok := strings.CutPrefix(vector, prefix30); ok {
		vector = prefix31 + rest
	}
	v, err := gocvss31.ParseVector(vector)
	if err != nil {
		return Score{}, fmt.Errorf("invalid CVSS 3.1 vector %q: %w", vector, err)
	}
	b, err := base(prefix31, metrics31, v)
	if err != nil {
		return Score{}, err
	}
	return Score{Vector: b, Score: round1(v.BaseScore())}, nil
}

// V40 parses a CVSS 4.0 vector and scores its base metrics; any others are
// left out.
func V40(vector string) (Score, error) {
	if len(vector) > maxVector {
		return Score{}, errors.New("CVSS 4.0 vector too long")
	}
	v, err := gocvss40.ParseVector(vector)
	if err != nil {
		return Score{}, fmt.Errorf("invalid CVSS 4.0 vector %q: %w", vector, err)
	}
	b, err := base(prefix40, metrics40, v)
	if err != nil {
		return Score{}, err
	}
	// Threat and environmental metrics change a 4.0 score: score the base
	// metrics alone.
	if v, err = gocvss40.ParseVector(b); err != nil {
		return Score{}, err
	}
	return Score{Vector: b, Score: round1(v.Score())}, nil
}

// values splits a base vector into its metrics.
func values(vector string) map[string]string {
	out := map[string]string{}
	for _, part := range strings.Split(vector, "/")[1:] {
		k, v, _ := strings.Cut(part, ":")
		out[k] = v
	}
	return out
}

// To40 estimates the CVSS 4.0 score of a 3.1 one (taxonomy/README.md).
func To40(s Score) (Score, error) {
	m := values(s.Vector)
	ui := m["UI"]
	if ui == "R" {
		ui = "P"
	}
	// A changed scope reaches other systems, which 3.1 does not measure
	// apart: at most a low impact there.
	after := func(impact string) string {
		if m["S"] == "C" && impact != "N" {
			return "L"
		}
		return "N"
	}
	return V40(fmt.Sprintf("%sAV:%s/AC:%s/AT:N/PR:%s/UI:%s/VC:%s/VI:%s/VA:%s/SC:%s/SI:%s/SA:%s", prefix40,
		m["AV"], m["AC"], m["PR"], ui, m["C"], m["I"], m["A"], after(m["C"]), after(m["I"]), after(m["A"])))
}

// To31 estimates the CVSS 3.1 score of a 4.0 one (taxonomy/README.md).
func To31(s Score) (Score, error) {
	m := values(s.Vector)
	ac, ui, scope := m["AC"], m["UI"], "U"
	if m["AT"] == "P" {
		ac = "H"
	}
	if ui != "N" {
		ui = "R"
	}
	if m["SC"] != "N" || m["SI"] != "N" || m["SA"] != "N" {
		scope = "C"
	}
	return V31(fmt.Sprintf("%sAV:%s/AC:%s/PR:%s/UI:%s/S:%s/C:%s/I:%s/A:%s", prefix31,
		m["AV"], ac, m["PR"], ui, scope, worst(m["VC"], m["SC"]), worst(m["VI"], m["SI"]), worst(m["VA"], m["SA"])))
}

// worst returns the higher of two impacts.
func worst(a, b string) string {
	const order = "NLH"
	if strings.Index(order, b) > strings.Index(order, a) {
		return b
	}
	return a
}

// severityDefaults are the 3.1 vectors of a vulnerability published with a
// severity but no vector. Their 4.0 estimate has the same rating.
var severityDefaults = map[string]string{
	"CRITICAL": prefix31 + "AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H",
	"HIGH":     prefix31 + "AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:N/A:N",
	"MEDIUM":   prefix31 + "AV:N/AC:L/PR:N/UI:N/S:U/C:L/I:N/A:N",
	"LOW":      prefix31 + "AV:L/AC:H/PR:L/UI:N/S:U/C:L/I:N/A:N",
}

// Published returns the scores of a vulnerability from the vectors its
// sources publish, in order of preference: the first valid one of each
// version. A missing version is estimated from the other; when there is
// none, both are estimated from severity (medium when unknown).
func Published(v31, v40 []string, severity string) (Pair, error) {
	var p Pair
	has31, has40 := first(v31, V31, &p.V31), first(v40, V40, &p.V40)
	var err error
	if !has31 && !has40 {
		vector, ok := severityDefaults[severity]
		if !ok {
			vector = severityDefaults["MEDIUM"]
		}
		if p.V31, err = V31(vector); err != nil {
			return Pair{}, err
		}
		p.V31Estimated = true
	}
	if !has40 {
		p.V40Estimated = true
		if p.V40, err = To40(p.V31); err != nil {
			return Pair{}, err
		}
	} else if !has31 {
		p.V31Estimated = true
		if p.V31, err = To31(p.V40); err != nil {
			return Pair{}, err
		}
	}
	return p, nil
}

func first(vectors []string, parse func(string) (Score, error), out *Score) bool {
	for _, v := range vectors {
		if s, err := parse(v); err == nil {
			*out = s
			return true
		}
	}
	return false
}
