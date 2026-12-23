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

// save triages a vulnerability by the rule of its lead.
func (f *fixture) save(p auth.Principal, rule, seen, status, comment string) error {
	f.t.Helper()
	return triage.NewService(f.pool).Save(f.ctx, p, f.project, f.ids[rule], triage.Change{Seen: seen, Status: status, Comment: comment}, testMeta)
}

func (f *fixture) mustSave(rule, seen, status, comment string) {
	f.t.Helper()
	if err := f.save(f.analyst, rule, seen, status, comment); err != nil {
		f.t.Fatal(err)
	}
}

// history is "kind[ from>to][ "comment"] by who" of each entry.
func history(d findings.Detail) string {
	out := make([]string, len(d.History))
	for i, h := range d.History {
		s := h.Kind
		if h.From != nil && h.To != nil {
			s += " " + *h.From + ">" + *h.To
		}
		if h.Comment != nil {
			s += fmt.Sprintf(" %q", *h.Comment)
		}
		switch {
		case h.User != nil && h.Scan == nil:
			s += " by " + h.User.Username
		case h.Scan != nil && h.User == nil:
			s += fmt.Sprintf(" by #%d", h.Scan.Number)
		}
		out[i] = s
	}
	return strings.Join(out, "; ")
}

func TestTriageChangesStatusAndKeepsTheHistory(t *testing.T) {
	f := newFixture(t)
	d := f.get("sqli")
	if history(d) != "found by #1" || d.HistoryTotal != 1 || d.StatusComment != nil {
		t.Fatalf("untouched: %s, %+v", history(d), d.StatusComment)
	}
	f.mustSave("sqli", "open", "confirmed", "  Reproduced.\n<b>Fix</b> in 2.3 ")
	d = f.get("sqli")
	if c := d.StatusComment; d.Status != "confirmed" || c == nil || c.Text != "Reproduced.\n<b>Fix</b> in 2.3" || c.User.ID != f.analyst.UserID || c.At.IsZero() {
		t.Fatalf("confirmed: %+v", d)
	}
	f.mustSave("sqli", "confirmed", "confirmed", "Still there")
	if d = f.get("sqli"); d.StatusComment.Text != "Still there" || d.Status != "confirmed" {
		t.Fatalf("commented: %+v", d.StatusComment)
	}
	// A new status without a comment does not keep the old reason.
	f.mustSave("sqli", "confirmed", "accepted-risk", "")
	if d = f.get("sqli"); d.StatusComment != nil {
		t.Fatalf("stale comment: %+v", d.StatusComment)
	}
	const want = `status confirmed>accepted-risk by analyst; comment "Still there" by analyst; ` +
		`status open>confirmed "Reproduced.\n<b>Fix</b> in 2.3" by analyst; found by #1`
	if history(d) != want || d.HistoryTotal != 4 {
		t.Fatalf("history of %d:\n%s", d.HistoryTotal, history(d))
	}
	// Disabling the user keeps their name.
	if _, err := f.pool.Exec(f.ctx, `UPDATE users SET disabled_at = now() WHERE id = $1`, f.analyst.UserID); err != nil {
		t.Fatal(err)
	}
	if got := history(f.get("sqli")); got != want {
		t.Errorf("after disabling the user:\n%s", got)
	}
}

func TestTriageAnyStatusToAnyOther(t *testing.T) {
	f := newFixture(t)
	now := "open"
	for _, a := range findings.Statuses {
		for _, b := range findings.Statuses {
			for _, next := range []string{a, b} {
				if next != now {
					f.mustSave("tls", now, next, "")
					now = next
				}
			}
		}
	}
}

func TestTriageHistoryIsBounded(t *testing.T) {
	f := newFixture(t)
	if _, err := f.pool.Exec(f.ctx, `INSERT INTO vulnerability_events (vulnerability_id, kind, user_id, comment, created_at)
		SELECT $1, 'comment', $2, 'n ' || g, now() FROM generate_series(1, 100) g`, f.ids["sqli"], f.analyst.UserID); err != nil {
		t.Fatal(err)
	}
	d := f.get("sqli")
	if len(d.History) != findings.MaxHistory || d.HistoryTotal != 101 || *d.History[0].Comment != "n 100" || d.History[99].Kind != "comment" {
		t.Fatalf("%d of %d", len(d.History), d.HistoryTotal)
	}
}

func TestTriageRefusesWhatIsNotValid(t *testing.T) {
	f := newFixture(t)
	for name, c := range map[string]struct {
		seen, status, comment string
		want                  error
	}{
		"nothing to save":  {"open", "open", " \n ", triage.ErrInvalid},
		"unknown status":   {"open", "wontfix", "", triage.ErrInvalid},
		"group of status":  {"open", "active", "", triage.ErrInvalid},
		"long comment":     {"open", "fixed", strings.Repeat("é", triage.MaxComment+1), triage.ErrInvalid},
		"NUL":              {"open", "fixed", "a\x00b", triage.ErrInvalid},
		"not UTF-8":        {"open", "fixed", "\xff", triage.ErrInvalid},
		"stale":            {"confirmed", "fixed", "", triage.ErrStatusChanged},
		"stale, same goal": {"confirmed", "open", "", triage.ErrStatusChanged},
	} {
		if err := f.save(f.analyst, "sqli", c.seen, c.status, c.comment); !errors.Is(err, c.want) {
			t.Errorf("%s: %v", name, err)
		}
	}
	if d := f.get("sqli"); d.Status != "open" || d.HistoryTotal != 1 {
		t.Errorf("something was saved: %s", history(d))
	}
	f.mustSave("sqli", "open", "fixed", strings.Repeat("é", triage.MaxComment))
}

func TestTriageRolesAndIDOR(t *testing.T) {
	f := newFixture(t)
	f.scanWith(f.other, f.outsider, row{rule: "foreign", score31: 9.0, score40: 9.0, file: "x.py", line: 1})
	for _, p := range []auth.Principal{f.analyst, f.manager, f.admin} {
		if err := f.save(p, "sqli", "open", "open", "by "+p.Username); err != nil {
			t.Errorf("%s: %v", p.Username, err)
		}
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
		err := triage.NewService(f.pool).Save(f.ctx, c.p, c.project, c.id, triage.Change{Seen: "open", Status: "fixed"}, testMeta)
		if !errors.Is(err, c.want) {
			t.Errorf("%s: %v", name, err)
		}
	}
	f.archive(f.project)
	for _, p := range []auth.Principal{f.manager, f.admin} {
		if err := f.save(p, "sqli", "open", "fixed", ""); !errors.Is(err, projects.ErrArchived) {
			t.Errorf("archived, %s: %v", p.Username, err)
		}
	}
	if d := f.get("sqli"); d.Status != "open" || d.HistoryTotal != 4 {
		t.Errorf("%s", history(d))
	}
}

func TestTriageIsAuditedWithoutTheComment(t *testing.T) {
	f := newFixture(t)
	f.mustSave("sqli", "open", "false-positive", "s3cret words")
	f.mustSave("sqli", "false-positive", "false-positive", "s3cret words")
	all, err := f.q.ListAuditEvents(f.ctx)
	if err != nil {
		t.Fatal(err)
	}
	var got []string
	for _, e := range all {
		if strings.Contains(string(e.Details), "s3cret") {
			t.Errorf("the comment is in the audit log: %s", e.Details)
		}
		if !strings.HasPrefix(e.Action, "vulnerability_") {
			continue
		}
		var d map[string]any
		if err := json.Unmarshal(e.Details, &d); err != nil {
			t.Fatal(err)
		}
		if d["vulnerability_id"] != f.ids["sqli"].String() || d["project_name"] != "webshop" || *e.ProjectID != f.project || *e.ActorUserID != f.analyst.UserID {
			t.Errorf("event: %+v %v", e, d)
		}
		got = append(got, fmt.Sprint(e.Action, " ", d["from"], " ", d["to"]))
	}
	if s := strings.Join(got, "; "); s != "vulnerability_commented <nil> <nil>; vulnerability_status_changed open false-positive; vulnerability_commented <nil> <nil>" {
		t.Errorf("events: %s", s)
	}
}

func TestTriageAtTheSameTime(t *testing.T) {
	f := newFixture(t)
	errs := make([]error, 8)
	var wg sync.WaitGroup
	for i := range errs {
		wg.Go(func() { errs[i] = f.save(f.analyst, "sqli", "open", "confirmed", "me") })
	}
	wg.Wait()
	saved := 0
	for _, err := range errs {
		if err == nil {
			saved++
		} else if !errors.Is(err, triage.ErrStatusChanged) {
			t.Error(err)
		}
	}
	if d := f.get("sqli"); saved != 1 || d.HistoryTotal != 2 {
		t.Errorf("%d saved: %s", saved, history(d))
	}
}

// A person who decides while a scan is being stored sees that it changed.
func TestTriageWaitsForAScan(t *testing.T) {
	f := newFixture(t)
	done := make(chan error, 1)
	err := pgx.BeginFunc(f.ctx, f.pool, func(tx pgx.Tx) error {
		q := sqlc.New(tx)
		if err := q.LockToolVulnerabilities(f.ctx, sqlc.LockToolVulnerabilitiesParams{ProjectID: f.project, Tool: "opengrep"}); err != nil {
			return err
		}
		go func() { done <- f.save(f.analyst, "sqli", "open", "confirmed", "") }()
		_, err := tx.Exec(f.ctx, `UPDATE vulnerabilities SET status = 'fixed' WHERE id = $1`, f.ids["sqli"])
		return err
	})
	if err != nil {
		t.Fatal(err)
	}
	if err := <-done; !errors.Is(err, triage.ErrStatusChanged) {
		t.Errorf("save: %v", err)
	}
}

func TestStatusFilters(t *testing.T) {
	f := newFixture(t) // sqli, hash, tls, cookie
	f.mustSave("hash", "open", "confirmed", "")
	f.mustSave("tls", "open", "false-positive", "")
	f.mustSave("cookie", "open", "accepted-risk", "")
	for status, want := range map[string]string{
		"": "sqli,hash", "open,confirmed": "sqli,hash", "open": "sqli", "confirmed": "hash", "false-positive": "tls", "accepted-risk": "cookie",
		"fixed": "", "confirmed,accepted-risk": "hash,cookie", strings.Join(findings.Statuses, ","): "sqli,hash,tls,cookie",
	} {
		filter := findings.Filter{Limit: 10}
		if status != "" {
			filter.Statuses = strings.Split(status, ",")
		}
		page, err := f.svc.List(f.ctx, f.viewer, f.project, filter)
		if err != nil || rules(page.Vulnerabilities) != want {
			t.Errorf("%q: %s, %v", status, rules(page.Vulnerabilities), err)
		}
	}
	page, err := f.svc.List(f.ctx, f.viewer, f.project, findings.Filter{Statuses: []string{"open", "confirmed"}, ScanID: &f.scan, Limit: 10})
	if err != nil || rules(page.Vulnerabilities) != "sqli,hash" {
		t.Errorf("active in a scan: %s, %v", rules(page.Vulnerabilities), err)
	}
	v, err := projects.NewService(f.pool).Get(f.ctx, f.viewer, f.project)
	if err != nil || v.OpenFindings == nil || *v.OpenFindings != (projects.OpenFindings{Critical: 1, High: 1}) {
		t.Errorf("project counts: %+v, %v", v.OpenFindings, err)
	}
}
