package findings_test

import (
	"encoding/json"
	"errors"
	"fmt"
	"strings"
	"sync"
	"testing"

	"github.com/google/uuid"
	"github.com/jackc/pgx/v5"

	"github.com/jtravesi/whisker/backend/internal/auth"
	"github.com/jtravesi/whisker/backend/internal/db/sqlc"
	"github.com/jtravesi/whisker/backend/internal/findings"
	"github.com/jtravesi/whisker/backend/internal/projects"
	"github.com/jtravesi/whisker/backend/internal/triage"
)

// The fixtures' own vectors, and some to adjust them to.
const (
	seen40 = "CVSS:4.0/AV:N"
	seen31 = "CVSS:3.1/AV:N"
	high40 = "CVSS:4.0/AV:N/AC:L/AT:N/PR:N/UI:N/VC:H/VI:H/VA:H/SC:N/SI:N/SA:N" // 9.3
	low40  = "CVSS:4.0/AV:P/AC:H/AT:P/PR:H/UI:A/VC:L/VI:N/VA:N/SC:N/SI:N/SA:N" // low
	zero40 = "CVSS:4.0/AV:N/AC:L/AT:N/PR:N/UI:N/VC:N/VI:N/VA:N/SC:N/SI:N/SA:N" // 0
	high31 = "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H"                    // 9.8
	zero31 = "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:N/I:N/A:N"                    // 0
)

func adjust(seen, vector string) triage.ScoreChange {
	return triage.ScoreChange{Version: seen[len("CVSS:"):len("CVSS:4.0")], Seen: seen, Vector: &vector, Justification: "Because"}
}

func restore(seen string) triage.ScoreChange {
	return triage.ScoreChange{Version: seen[len("CVSS:"):len("CVSS:4.0")], Seen: seen}
}

func (f *fixture) saveScore(p auth.Principal, rule string, c triage.ScoreChange) error {
	f.t.Helper()
	return triage.NewService(f.pool).SaveScore(f.ctx, p, f.project, f.ids[rule], c, testMeta)
}

func (f *fixture) mustSaveScore(rule string, c triage.ScoreChange) {
	f.t.Helper()
	if err := f.saveScore(f.analyst, rule, c); err != nil {
		f.t.Fatal(err)
	}
}

// scores is "3.1 score[ (original) by who] 4.0 score[...] severity".
func scores(v findings.Vulnerability) string {
	one := func(s findings.Score) string {
		out := fmt.Sprint(s.Score)
		if a := s.Adjusted; a != nil && !a.At.IsZero() {
			out += fmt.Sprintf(" (%v) by %s", a.Original.Score, a.By.Username)
		}
		return out
	}
	return fmt.Sprintf("3.1 %s, 4.0 %s, %s", one(v.CVSS31), one(v.CVSS40), v.Severity)
}

// scoreHistory is "kind version from>to[ "justification"] by who".
func scoreHistory(d findings.Detail) string {
	var out []string
	for _, h := range d.History {
		c := h.Score
		if c == nil {
			continue
		}
		s := fmt.Sprintf("%s %s %v>%v", strings.TrimPrefix(h.Kind, "score_"), c.Version, c.From.Score, c.To.Score)
		if c.Justification != nil {
			s += fmt.Sprintf(" %q", *c.Justification)
		}
		if h.User != nil {
			s += " by " + h.User.Username
		}
		if h.Scan != nil {
			s += fmt.Sprintf(" by #%d", h.Scan.Number)
		}
		out = append(out, s)
	}
	return strings.Join(out, "; ")
}

func (f *fixture) wantScore(when, rule, want, history string) {
	f.t.Helper()
	d := f.get(rule)
	if got := scores(d.Vulnerability); got != want {
		f.t.Errorf("%s: scores\n got %s\nwant %s", when, got, want)
	}
	if got := scoreHistory(d); got != history {
		f.t.Errorf("%s: history\n got %s\nwant %s", when, got, history)
	}
}

func TestScoreIsAdjustedAndRestored(t *testing.T) {
	f := newFixture(t)
	f.wantScore("before", "tls", "3.1 6.8, 4.0 7.6, high", "")
	c := adjust(seen40, high40)
	c.Justification = "  No login.\n<b>Public</b> "
	f.mustSaveScore("tls", c)
	first := `adjusted 4.0 7.6>9.3 "No login.\n<b>Public</b>" by analyst`
	f.wantScore("adjusted", "tls", "3.1 6.8, 4.0 9.3 (7.6) by analyst, critical", first)
	if err := f.saveScore(f.manager, "tls", adjust(high40, zero40)); err != nil {
		t.Fatal(err)
	}
	second := `adjusted 4.0 9.3>0 "Because" by manager; ` + first
	f.wantScore("adjusted to 0", "tls", "3.1 6.8, 4.0 0 (7.6) by manager, none", second)
	d := f.get("tls")
	if h := d.History[0].Score; h.From.Vector != high40 || h.To.Vector != zero40 || d.CVSS40.Adjusted.Original.Vector != seen40 || d.CVSS40.Vector != zero40 {
		t.Errorf("vectors: %+v, %+v", h, d.CVSS40)
	}
	// The justification is not the comment that reports include.
	if d.StatusComment != nil || d.History[0].Comment != nil {
		t.Errorf("status comment: %+v", d.StatusComment)
	}

	// The other version keeps its own score, and is adjusted on its own.
	f.displayCVSS31()
	f.wantScore("3.1", "tls", "3.1 6.8, 4.0 0 (7.6) by manager, medium", second)
	f.mustSaveScore("tls", adjust(seen31, high31))
	third := `adjusted 3.1 6.8>9.8 "Because" by analyst; ` + second
	f.wantScore("both", "tls", "3.1 9.8 (6.8) by analyst, 4.0 0 (7.6) by manager, critical", third)
	f.mustSaveScore("tls", restore(high31))
	third = `restored 3.1 9.8>6.8 by analyst; ` + third
	f.wantScore("restored", "tls", "3.1 6.8, 4.0 0 (7.6) by manager, medium", third)
	// There is nothing left to restore.
	f.mustSaveScore("tls", restore(seen31))
	f.wantScore("restored again", "tls", "3.1 6.8, 4.0 0 (7.6) by manager, medium", third)
}

func TestAdjustedScoreIsNotEstimated(t *testing.T) {
	f := newFixture(t)
	if _, err := f.pool.Exec(f.ctx, `UPDATE findings SET cvss40_estimated = true`); err != nil {
		t.Fatal(err)
	}
	f.mustSaveScore("tls", adjust(seen40, high40))
	if s := f.get("tls").CVSS40; s.Estimated || !s.Adjusted.Original.Estimated || s.Adjusted.Original.FromSeverity {
		t.Errorf("%+v", s)
	}
	// Adjusting one version does not change what the other was derived from.
	if _, err := f.pool.Exec(f.ctx, `UPDATE findings SET cvss31_estimated = true`); err != nil {
		t.Fatal(err)
	}
	if v := f.get("tls"); !v.CVSS31.Estimated || !v.CVSS31.FromSeverity || !v.CVSS40.Adjusted.Original.FromSeverity {
		t.Errorf("%+v, %+v", v.CVSS31, v.CVSS40)
	}
}

func TestAdjustedScoreInListsFiltersAndCounts(t *testing.T) {
	f := newFixture(t)
	f.mustSaveScore("sqli", adjust(seen40, low40))
	f.mustSaveScore("cookie", adjust(seen40, high40))
	f.mustSaveScore("tls", adjust(seen40, zero40))
	check := func(name string, filter findings.Filter, want string) {
		t.Helper()
		filter.Limit = 50
		one, err := f.svc.List(f.ctx, f.viewer, f.project, filter)
		if err != nil {
			t.Fatal(err)
		}
		all, err := f.svc.ListAll(f.ctx, f.viewer, nil, filter)
		if err != nil {
			t.Fatal(err)
		}
		for _, page := range []findings.Page{one, all} {
			if got := rules(page.Vulnerabilities); got != want || page.Total != int64(len(page.Vulnerabilities)) {
				t.Errorf("%s: %s (%d), want %s", name, got, page.Total, want)
			}
			if n := page.Severities; name == "all" && (n["critical"] != 1 || n["high"] != 1 || n["medium"] != 0 || n["low"] != 1 || n["none"] != 1) {
				t.Errorf("%s: %v", name, n)
			}
			for _, v := range page.Vulnerabilities {
				if v.Severity != findings.Rating(v.CVSS40.Score) || (v.CVSS40.Adjusted != nil) != (v.Lead.RuleID != "hash") {
					t.Errorf("%s: %s %+v %s", name, v.Lead.RuleID, v.CVSS40, v.Severity)
				}
			}
		}
	}
	check("all", findings.Filter{}, "cookie,hash,sqli,tls")
	check("critical", findings.Filter{Severities: []findings.Severity{"critical"}}, "cookie")
	check("none", findings.Filter{Severities: []findings.Severity{"none"}}, "tls")
	check("range", findings.Filter{CVSS: &findings.Range{Min: 0.1, Max: 3.9}}, "sqli")

	counts := func() projects.OpenFindings {
		t.Helper()
		v, err := projects.NewService(f.pool).Get(f.ctx, f.viewer, f.project)
		if err != nil || v.OpenFindings == nil {
			t.Fatal(v.OpenFindings, err)
		}
		return *v.OpenFindings
	}
	if got := counts(); got != (projects.OpenFindings{Critical: 1, High: 1, Low: 1}) {
		t.Errorf("project: %+v", got)
	}
	// 3.1 has no adjustment.
	f.displayCVSS31()
	if got := rules(f.list(f.project, nil)); got != "sqli,tls,hash,cookie" {
		t.Errorf("3.1: %s", got)
	}
	if got := counts(); got != (projects.OpenFindings{Critical: 1, Medium: 2, Low: 1}) {
		t.Errorf("project in 3.1: %+v", got)
	}
}

// The advisories keep their scores, and the title its finding.
func TestAdjustedDependency(t *testing.T) {
	f := newFixture(t)
	f.scanWith(f.project, f.analyst,
		row{rule: "CVE-1", score31: 7, score40: 6, file: "package-lock.json", fixed: "4.17.19"},
		row{rule: "CVE-2", score31: 5, score40: 8, file: "package-lock.json", fixed: "none"})
	f.mustSaveScore("CVE-2", adjust(seen40, zero40))
	d := f.get("CVE-2")
	if d.Title != "Title CVE-2" || d.Severity != "none" || len(d.Advisories) != 2 || d.Advisories[0].CVSS40.Score != 8 || d.Advisories[0].Severity != "high" ||
		d.Advisories[0].CVSS40.Adjusted != nil || d.Advisories[1].CVSS40.Score != 6 {
		t.Errorf("%s %s %+v", d.Title, d.Severity, d.Advisories)
	}
}

func TestAdjustmentsAcrossScans(t *testing.T) {
	f := newFixture(t)
	one := row{rule: "CVE-1", score31: 7, score40: 6, file: "package-lock.json", fixed: "none"}
	two := row{rule: "CVE-2", score31: 5, score40: 8, file: "package-lock.json", fixed: "none"}
	f.scanWith(f.project, f.analyst, one, two, row{rule: "sqli", score31: 9.8, score40: 9.3, file: "b.py", line: 1})
	id := f.ids["CVE-2"]
	f.mustSaveScore("sqli", adjust(seen40, low40))
	f.mustSaveScore("CVE-2", adjust(seen40, zero40))
	f.displayCVSS31()
	f.mustSaveScore("CVE-2", adjust(seen31, zero31))
	if _, err := f.pool.Exec(f.ctx, `UPDATE projects SET cvss_version = '4.0'`); err != nil {
		t.Fatal(err)
	}
	low := f.get("sqli").CVSS40.Score

	// Gone, back, and with a CVE that was already known: it stays, over the
	// newest original.
	f.scanWith(f.project, f.analyst, one)
	f.scanWith(f.project, f.analyst)
	one.score40, two.score40 = 6.5, 7.7
	f.scanWith(f.project, f.analyst, one, two, row{rule: "sqli", score31: 9.8, score40: 8.8, file: "b.py", line: 9})
	kept := `adjusted 3.1 7>0 "Because" by analyst; adjusted 4.0 8>0 "Because" by analyst`
	f.wantScore("known", "CVE-2", "3.1 0 (7) by analyst, 4.0 0 (7.7) by analyst, none", kept)
	f.wantScore("code", "sqli", fmt.Sprintf("3.1 9.8, 4.0 %v (8.8) by analyst, low", low), fmt.Sprintf(`adjusted 4.0 9.3>%v "Because" by analyst`, low))

	// A new one ends the adjustments of both versions, but not the others.
	three := row{rule: "CVE-3", score31: 9, score40: 3, file: "package-lock.json", fixed: "none"}
	f.scanWith(f.project, f.analyst, one, two, three, row{rule: "sqli", score31: 9.8, score40: 9.3, file: "b.py", line: 1})
	if f.ids["CVE-2"] != id {
		t.Fatal("another vulnerability")
	}
	ended := "ended 4.0 0>7.7 by #6; ended 3.1 0>9 by #6; " + kept
	f.wantScore("new CVE", "CVE-2", "3.1 5, 4.0 7.7, high", ended)
	if s := f.get("sqli").CVSS40; s.Adjusted == nil {
		t.Error("the adjustment of the code finding ended")
	}
	f.mustSaveScore("CVE-2", adjust(seen40, zero40))
	f.scanWith(f.project, f.analyst, one, two, three)
	f.wantScore("adjusted again", "CVE-2", "3.1 5, 4.0 0 (7.7) by analyst, none", `adjusted 4.0 7.7>0 "Because" by analyst; `+ended)
}

func TestNewCVEEndsAnAdjustmentInAnyStatus(t *testing.T) {
	for _, status := range findings.Statuses {
		f := newFixture(t)
		one := row{rule: "CVE-1", score31: 7, score40: 6, file: "package-lock.json", fixed: "none"}
		f.scanWith(f.project, f.analyst, one)
		f.mustSaveScore("CVE-1", adjust(seen40, zero40))
		if status != findings.StatusOpen {
			f.mustSave("CVE-1", "open", status, "")
		}
		f.scanWith(f.project, f.analyst, one, row{rule: "CVE-0", score31: 1, score40: 1, file: "package-lock.json", fixed: "none"})
		d := f.get("CVE-1")
		if d.CVSS40.Adjusted != nil || d.CVSS40.Score != 6 || !strings.HasPrefix(scoreHistory(d), "ended 4.0 0>6 by #3") {
			t.Errorf("%s: %s, %s", status, scores(d.Vulnerability), scoreHistory(d))
		}
	}
}

func TestScoreRefusesWhatIsNotValid(t *testing.T) {
	f := newFixture(t)
	why := func(s string) triage.ScoreChange {
		c := adjust(seen40, high40)
		c.Justification = s
		return c
	}
	restoreWhy := restore(seen40)
	restoreWhy.Justification = "x"
	for name, c := range map[string]struct {
		change triage.ScoreChange
		want   error
	}{
		"no justification":    {why(" \n "), triage.ErrInvalid},
		"long":                {why(strings.Repeat("é", triage.MaxJustification+1)), triage.ErrInvalid},
		"NUL":                 {why("a\x00b"), triage.ErrInvalid},
		"not UTF-8":           {why("a\xffb"), triage.ErrInvalid},
		"restore with one":    {restoreWhy, triage.ErrInvalid},
		"no vector":           {adjust(seen40, ""), triage.ErrInvalid},
		"metrics missing":     {adjust(seen40, "CVSS:4.0/AV:N"), triage.ErrInvalid},
		"threat metric":       {adjust(seen40, high40+"/E:A"), triage.ErrInvalid},
		"undefined metric":    {adjust(seen40, high40+"/E:X"), triage.ErrInvalid},
		"other version":       {adjust(seen40, high31), triage.ErrInvalid},
		"3.0":                 {adjust(seen31, strings.Replace(high31, "3.1", "3.0", 1)), triage.ErrInvalid},
		"version not shown":   {adjust(seen31, high31), triage.ErrVersionChanged},
		"restore not shown":   {restore(seen31), triage.ErrVersionChanged},
		"another vector seen": {adjust(low40, high40), triage.ErrVectorChanged},
		"restore, another":    {restore(high40), triage.ErrVectorChanged},
	} {
		if err := f.saveScore(f.analyst, "sqli", c.change); !errors.Is(err, c.want) {
			t.Errorf("%s: %v", name, err)
		}
	}
	f.wantScore("refused", "sqli", "3.1 9.8, 4.0 9.3, critical", "")

	if _, err := f.pool.Exec(f.ctx, `UPDATE findings SET cvss40_vector = $1`, high40); err != nil {
		t.Fatal(err)
	}
	if err := f.saveScore(f.analyst, "sqli", adjust(high40, high40)); !errors.Is(err, triage.ErrSameVector) {
		t.Errorf("the original: %v", err)
	}
	f.mustSaveScore("sqli", adjust(high40, low40))
	for name, vector := range map[string]string{"back to the original": high40, "the same again": low40} {
		if err := f.saveScore(f.analyst, "sqli", adjust(low40, vector)); !errors.Is(err, triage.ErrSameVector) {
			t.Errorf("%s: %v", name, err)
		}
	}
	c := adjust(low40, zero40)
	c.Justification = strings.Repeat("é", triage.MaxJustification)
	f.mustSaveScore("sqli", c)
}

func TestScoreRolesAndIDOR(t *testing.T) {
	f := newFixture(t)
	f.scanWith(f.other, f.outsider, row{rule: "foreign", score31: 9.0, score40: 9.0, file: "x.py", line: 1})
	seen := seen40
	for i, p := range []auth.Principal{f.analyst, f.manager, f.admin} {
		next := []string{high40, low40, zero40}[i]
		if err := f.saveScore(p, "sqli", adjust(seen, next)); err != nil {
			t.Errorf("%s: %v", p.Username, err)
		}
		seen = next
	}
	for name, c := range map[string]struct {
		p       auth.Principal
		project uuid.UUID
		id      uuid.UUID
		want    error
	}{
		"viewer":                    {f.viewer, f.project, f.ids["sqli"], projects.ErrForbidden},
		"outsider":                  {f.outsider, f.project, f.ids["sqli"], projects.ErrNotFound},
		"through own project":       {f.outsider, f.other, f.ids["sqli"], findings.ErrNotFound},
		"foreign vulnerability":     {f.analyst, f.project, f.ids["foreign"], findings.ErrNotFound},
		"foreign project":           {f.analyst, f.other, f.ids["foreign"], projects.ErrNotFound},
		"admin, mismatched project": {f.admin, f.project, f.ids["foreign"], findings.ErrNotFound},
		"unknown":                   {f.analyst, f.project, uuid.New(), findings.ErrNotFound},
	} {
		for _, change := range []triage.ScoreChange{adjust(zero40, high40), restore(zero40)} {
			err := triage.NewService(f.pool).SaveScore(f.ctx, c.p, c.project, c.id, change, testMeta)
			if !errors.Is(err, c.want) {
				t.Errorf("%s: %v", name, err)
			}
		}
	}
	f.archive(f.project)
	for _, p := range []auth.Principal{f.manager, f.admin} {
		for _, change := range []triage.ScoreChange{adjust(zero40, high40), restore(zero40)} {
			if err := f.saveScore(p, "sqli", change); !errors.Is(err, projects.ErrArchived) {
				t.Errorf("archived, %s: %v", p.Username, err)
			}
		}
	}
	if got := scores(f.get("sqli").Vulnerability); got != "3.1 9.8, 4.0 0 (9.3) by admin, none" {
		t.Error(got)
	}
}

func TestScoreIsAuditedWithoutTheJustification(t *testing.T) {
	f := newFixture(t)
	c := adjust(seen40, high40)
	c.Justification = "s3cret words"
	f.mustSaveScore("tls", c)
	f.mustSaveScore("tls", restore(high40))
	f.mustSaveScore("tls", restore(seen40))
	all, err := f.q.ListAuditEvents(f.ctx)
	if err != nil {
		t.Fatal(err)
	}
	got := map[string]int{}
	for _, e := range all {
		if strings.Contains(string(e.Details), "s3cret") {
			t.Errorf("the justification is in the audit log: %s", e.Details)
		}
		if !strings.HasPrefix(e.Action, "vulnerability_") {
			continue
		}
		var d map[string]any
		if err := json.Unmarshal(e.Details, &d); err != nil {
			t.Fatal(err)
		}
		if d["vulnerability_id"] != f.ids["tls"].String() || d["project_name"] != "webshop" || *e.ProjectID != f.project || *e.ActorUserID != f.analyst.UserID {
			t.Errorf("event: %+v %v", e, d)
		}
		got[fmt.Sprint(e.Action, " ", d["cvss_version"], " ", d["from"], ">", d["to"])]++
	}
	if len(got) != 2 || got["vulnerability_score_adjusted 4.0 7.6>9.3"] != 1 || got["vulnerability_score_restored 4.0 9.3>7.6"] != 1 {
		t.Errorf("events: %v", got)
	}
}

func TestScoresAtTheSameTime(t *testing.T) {
	f := newFixture(t)
	errs := make([]error, 8)
	var wg sync.WaitGroup
	for i := range errs {
		wg.Go(func() { errs[i] = f.saveScore(f.analyst, "tls", adjust(seen40, []string{high40, low40}[i%2])) })
	}
	wg.Wait()
	saved := 0
	for _, err := range errs {
		if err == nil {
			saved++
		} else if !errors.Is(err, triage.ErrVectorChanged) {
			t.Error(err)
		}
	}
	if d := f.get("tls"); saved != 1 || d.HistoryTotal != 2 {
		t.Errorf("%d saved: %s", saved, scoreHistory(d))
	}
}

// A person who adjusts while a scan is being stored sees that it changed.
func TestScoreWaitsForAScan(t *testing.T) {
	f := newFixture(t)
	done := make(chan error, 1)
	err := pgx.BeginFunc(f.ctx, f.pool, func(tx pgx.Tx) error {
		if err := sqlc.New(tx).LockToolVulnerabilities(f.ctx, sqlc.LockToolVulnerabilitiesParams{ProjectID: f.project, Tool: "opengrep"}); err != nil {
			return err
		}
		go func() { done <- f.saveScore(f.analyst, "tls", adjust(seen40, low40)) }()
		_, err := tx.Exec(f.ctx, `UPDATE findings SET cvss40_vector = $1`, high40)
		return err
	})
	if err != nil {
		t.Fatal(err)
	}
	if err := <-done; !errors.Is(err, triage.ErrVectorChanged) {
		t.Errorf("%v", err)
	}
}
