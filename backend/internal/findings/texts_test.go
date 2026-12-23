package findings_test

import (
	"encoding/json"
	"errors"
	"fmt"
	"strings"
	"sync"
	"testing"

	"github.com/google/uuid"

	"github.com/jtravesi/whisker/backend/internal/auth"
	"github.com/jtravesi/whisker/backend/internal/findings"
	"github.com/jtravesi/whisker/backend/internal/projects"
	"github.com/jtravesi/whisker/backend/internal/triage"
)

type texts = map[string]*string

func (f *fixture) saveTexts(p auth.Principal, rule string, version int32, t texts) error {
	f.t.Helper()
	return triage.NewService(f.pool).SaveTexts(f.ctx, p, f.project, f.ids[rule], triage.TextChange{Version: version, Texts: t}, testMeta)
}

func (f *fixture) mustSaveTexts(rule string, t texts) {
	f.t.Helper()
	if err := f.saveTexts(f.analyst, rule, f.get(rule).TextsVersion, t); err != nil {
		f.t.Fatal(err)
	}
}

// shown is "field=text[ (original) by who]" of the texts that are not empty.
func shown(d findings.Detail) string {
	var out []string
	for _, field := range findings.TextFields {
		t := d.Texts[field]
		s := field + "=" + t.Text
		if t.By != nil && t.At != nil {
			s += fmt.Sprintf(" (%s) by %s", t.Original, t.By.Username)
		}
		if t.Text != "" || t.By != nil {
			out = append(out, s)
		}
	}
	return fmt.Sprintf("v%d %s", d.TextsVersion, strings.Join(out, "; "))
}

func textHistory(d findings.Detail) string {
	var out []string
	for _, h := range d.History {
		if h.Text != nil {
			out = append(out, h.Kind+" "+*h.Text+" by "+h.User.Username)
		}
	}
	return strings.Join(out, "; ")
}

func TestTextsAreEditedAndRestored(t *testing.T) {
	f := newFixture(t)
	want := func(when, texts, history string) {
		t.Helper()
		d := f.get("sqli")
		if got := shown(d); got != texts {
			t.Errorf("%s: texts\n got %s\nwant %s", when, got, texts)
		}
		if got := textHistory(d); got != history {
			t.Errorf("%s: history\n got %s\nwant %s", when, got, history)
		}
		if d.Title != d.Texts["title"].Text || d.Description != d.Texts["description"].Text {
			t.Errorf("%s: %q %q", when, d.Title, d.Description)
		}
	}
	want("before", "v0 title=Title sqli; description=Desc", "")
	f.mustSaveTexts("sqli", texts{"title": new("  Orders leak  "), "remediation": new("One\r\n\r\nTwo\n")})
	want("edited", "v1 title=Orders leak (Title sqli) by analyst; description=Desc; remediation=One\n\nTwo () by analyst",
		"edited remediation by analyst; edited title by analyst")
	if err := f.saveTexts(f.manager, "sqli", 1, texts{"title": new("Orders leak"), "remediation": new("Three")}); err != nil {
		t.Fatal(err)
	}
	history := "edited remediation by manager; edited remediation by analyst; edited title by analyst"
	want("edited again", "v2 title=Orders leak (Title sqli) by analyst; description=Desc; remediation=Three () by manager", history)
	f.mustSaveTexts("sqli", texts{"title": new("Orders leak"), "impact": nil, "reproduction": new(" "), "description": new("Desc")})
	want("nothing new", "v2 title=Orders leak (Title sqli) by analyst; description=Desc; remediation=Three () by manager", history)
	// The tool's own text is not an edit, and neither is an empty one it does not give.
	f.mustSaveTexts("sqli", texts{"title": nil, "remediation": new(""), "description": new("")})
	want("restored", "v3 title=Title sqli; description= (Desc) by analyst", "restored remediation by analyst; edited description by analyst; restored title by analyst; "+history)
	f.mustSaveTexts("sqli", texts{"description": new("Desc")})
	if d := f.get("sqli"); shown(d) != "v4 title=Title sqli; description=Desc" || d.HistoryTotal != 8 || d.StatusComment != nil {
		t.Errorf("%s, %d entries", shown(d), d.HistoryTotal)
	}

	// What was replaced stays in the data.
	var replaced string
	if err := f.pool.QueryRow(f.ctx, `SELECT string_agg(text_field || '=' || text_replaced, ';' ORDER BY seq) FROM vulnerability_events`).Scan(&replaced); err != nil {
		t.Fatal(err)
	}
	if want := "title=Title sqli;remediation=;remediation=One\n\nTwo;title=Orders leak;description=Desc;remediation=Three;description="; replaced != want {
		t.Errorf("replaced\n got %q\nwant %q", replaced, want)
	}
}

func TestTextsInListsAndSearch(t *testing.T) {
	f := newFixture(t)
	f.mustSaveTexts("sqli", texts{"title": new("Orders 100% leak"), "description": new("Mine"), "impact": new("zebra")})
	found := func(q string) string {
		t.Helper()
		var out []string
		for _, all := range []bool{false, true} {
			filter, list := findings.Filter{Query: q, Limit: 50}, ""
			page, err := f.svc.List(f.ctx, f.viewer, f.project, filter)
			if all {
				page, err = f.svc.ListAll(f.ctx, f.viewer, nil, filter)
			}
			if err != nil {
				t.Fatal(err)
			}
			for _, v := range page.Vulnerabilities {
				list += v.Title + "/" + v.Description + ","
			}
			out = append(out, list)
		}
		if out[0] != out[1] {
			t.Errorf("%q: %v", q, out)
		}
		return out[0]
	}
	for q, want := range map[string]string{
		"100% LEAK": "Orders 100% leak/Mine,", "title sqli": "Orders 100% leak/Mine,", "title tls": "Title tls/Desc,", "zebra": "", "mine": "",
		"": "Orders 100% leak/Mine,Title hash/Desc,Title tls/Desc,Title cookie/Desc,",
	} {
		if got := found(q); got != want {
			t.Errorf("%q: %s", q, got)
		}
	}
}

// An edited text stays after a scan; the others follow the tool.
func TestTextsAfterAScan(t *testing.T) {
	f := newFixture(t)
	f.mustSaveTexts("sqli", texts{"title": new("Mine")})
	scan := f.scanWith(f.project, f.analyst, row{rule: "sqli", score31: 9.8, score40: 9.3, file: "b.py", line: 1})
	if _, err := f.pool.Exec(f.ctx, `UPDATE findings SET title = 'New title', description = 'New desc' WHERE scan_id = $1`, scan); err != nil {
		t.Fatal(err)
	}
	if got := shown(f.get("sqli")); got != "v1 title=Mine (New title) by analyst; description=New desc" {
		t.Error(got)
	}
	f.mustSaveTexts("sqli", texts{"title": nil})
	if got := shown(f.get("sqli")); got != "v2 title=New title; description=New desc" {
		t.Error(got)
	}
}

func TestTextsRefuseWhatIsNotValid(t *testing.T) {
	f := newFixture(t)
	long := strings.Repeat("ñ", triage.MaxText)
	for name, c := range map[string]texts{
		"nothing": {}, "unknown": {"notes": new("x")}, "unknown, restored": {"notes": nil}, "one of two": {"impact": new("x"), "body": new("x")},
		"empty title": {"title": new(" ")}, "two lines": {"title": new("a\nb")}, "tab": {"title": new("a\tb")}, "separator": {"title": new("a\u2028b")},
		"long title": {"title": new(long[:2*triage.MaxTitle+2])}, "long text": {"impact": new(long + "ñ")},
		"NUL": {"impact": new("a\x00b")}, "not UTF-8": {"impact": new("a\xffb")},
	} {
		if err := f.saveTexts(f.analyst, "sqli", 0, c); !errors.Is(err, triage.ErrInvalid) {
			t.Errorf("%s: %v", name, err)
		}
	}
	if d := f.get("sqli"); d.TextsVersion != 0 || d.HistoryTotal != 1 {
		t.Errorf("%s", shown(d))
	}
	f.mustSaveTexts("sqli", texts{"title": new(long[:2*triage.MaxTitle]), "impact": &long})
}

func TestTextsRolesAndIDOR(t *testing.T) {
	f := newFixture(t)
	f.scanWith(f.other, f.outsider, row{rule: "foreign", score31: 9.0, score40: 9.0, file: "x.py", line: 1})
	for i, p := range []auth.Principal{f.analyst, f.manager, f.admin} {
		if err := f.saveTexts(p, "sqli", int32(i), texts{"title": new("by " + p.Username)}); err != nil {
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
		err := triage.NewService(f.pool).SaveTexts(f.ctx, c.p, c.project, c.id, triage.TextChange{Version: 3, Texts: texts{"title": new("x")}}, testMeta)
		if !errors.Is(err, c.want) {
			t.Errorf("%s: %v", name, err)
		}
	}
	f.archive(f.project)
	for _, p := range []auth.Principal{f.manager, f.admin} {
		if err := f.saveTexts(p, "sqli", 3, texts{"title": nil}); !errors.Is(err, projects.ErrArchived) {
			t.Errorf("archived, %s: %v", p.Username, err)
		}
	}
	if got := shown(f.get("sqli")); got != "v3 title=by admin (Title sqli) by admin; description=Desc" {
		t.Error(got)
	}
}

func TestTextsAreAuditedWithoutTheirContent(t *testing.T) {
	f := newFixture(t)
	f.mustSaveTexts("sqli", texts{"title": new("s3cret title"), "impact": new("s3cret impact")})
	f.mustSaveTexts("sqli", texts{"title": nil, "description": new("s3cret")})
	f.mustSaveTexts("sqli", texts{"title": nil})
	all, err := f.q.ListAuditEvents(f.ctx)
	if err != nil {
		t.Fatal(err)
	}
	var got []string
	for _, e := range all {
		if strings.Contains(string(e.Details), "s3cret") {
			t.Errorf("a text is in the audit log: %s", e.Details)
		}
		if !strings.HasPrefix(e.Action, "vulnerability_") {
			continue
		}
		var d map[string]any
		if err := json.Unmarshal(e.Details, &d); err != nil {
			t.Fatal(err)
		}
		if d["vulnerability_id"] != f.ids["sqli"].String() || *e.ProjectID != f.project || *e.ActorUserID != f.analyst.UserID {
			t.Errorf("event: %+v %v", e, d)
		}
		got = append(got, fmt.Sprint(e.Action, d["texts"]))
	}
	const edited, restored = "vulnerability_texts_edited", "vulnerability_texts_restored"
	if s := strings.Join(got, "; "); strings.Count(s, edited) != 2 || !strings.Contains(s, edited+"[title impact]") || !strings.Contains(s, edited+"[description]") ||
		strings.Count(s, restored) != 1 || !strings.Contains(s, restored+"[title]") {
		t.Errorf("events: %s", s)
	}
}

func TestTextsAtTheSameTime(t *testing.T) {
	f := newFixture(t)
	errs := make([]error, 8)
	var wg sync.WaitGroup
	for i := range errs {
		wg.Go(func() { errs[i] = f.saveTexts(f.analyst, "sqli", 0, texts{"impact": new(fmt.Sprint(i))}) })
	}
	wg.Wait()
	saved := 0
	for _, err := range errs {
		if err == nil {
			saved++
		} else if !errors.Is(err, triage.ErrTextsChanged) {
			t.Error(err)
		}
	}
	if d := f.get("sqli"); saved != 1 || d.TextsVersion != 1 || d.HistoryTotal != 2 {
		t.Errorf("%d saved: %s", saved, shown(d))
	}
	// A new status is not a change of the texts.
	f.mustSave("sqli", "open", "confirmed", "")
	if err := f.saveTexts(f.analyst, "sqli", 1, texts{"impact": nil}); err != nil {
		t.Error(err)
	}
}
