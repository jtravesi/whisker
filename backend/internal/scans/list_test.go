package scans

import (
	"fmt"
	"strings"
	"testing"
	"time"

	"github.com/google/uuid"

	"github.com/jtravesi/whisker/backend/internal/auth"
	"github.com/jtravesi/whisker/backend/internal/projects"
)

func (f *fixture) scans(p auth.Principal, project *uuid.UUID, filter Filter) Page {
	f.t.Helper()
	if filter.Limit == 0 {
		filter.Limit = 50
	}
	page, err := f.svc.ListAll(f.ctx, p, project, filter)
	if err != nil {
		f.t.Fatal(err)
	}
	return page
}

// listed is "project#number,...; total in projects; launchers".
func listed(p Page) string {
	var scans, people []string
	for _, s := range p.Scans {
		scans = append(scans, fmt.Sprintf("%s#%d", s.ProjectName, s.Number))
	}
	for _, u := range p.Launchers {
		people = append(people, u.Username)
	}
	return fmt.Sprintf("%s; %d in %d; %s", strings.Join(scans, ","), p.Total, p.Projects, strings.Join(people, ","))
}

// launchAs launches a scan a minute after the previous one.
func (f *fixture) launchAs(p auth.Principal, project uuid.UUID) Scan {
	f.t.Helper()
	f.clock = f.clock.Add(time.Minute)
	s, err := f.svc.Launch(f.ctx, p, project, Launch{Mode: ModeSAST, UploadID: new(f.upload(project, "ready")), Tools: []string{"opengrep"}}, testMeta)
	if err != nil {
		f.t.Fatal(err)
	}
	return s
}

func TestListAllScans(t *testing.T) {
	f := newFixture(t)
	f.launchAs(f.analyst, f.project)
	f.launchAs(f.outsider, f.other)
	second := f.launchAs(f.manager, f.project)
	f.launchAs(f.outsider, f.other)
	if _, err := f.svc.Cancel(f.ctx, f.manager, f.project, second.ID, testMeta); err != nil {
		t.Fatal(err)
	}
	newcomer := f.user("newcomer", auth.RoleUser)

	const own = "webshop#2,webshop#1; 2 in 1; analyst,manager"
	const everything = "other#2,webshop#2,other#1,webshop#1; 4 in 2; analyst,manager,outsider"
	for _, c := range []struct {
		name    string
		p       auth.Principal
		project *uuid.UUID
		filter  Filter
		want    string
	}{
		{"viewer", f.viewer, nil, Filter{}, own},
		{"analyst", f.analyst, nil, Filter{}, own},
		{"manager", f.manager, nil, Filter{}, own},
		{"outsider", f.outsider, nil, Filter{}, "other#2,other#1; 2 in 1; outsider"},
		{"no projects", newcomer, nil, Filter{}, "; 0 in 0; "},
		{"admin", f.admin, nil, Filter{}, everything},
		{"admin, one project", f.admin, &f.other, Filter{}, "other#2,other#1; 2 in 1; outsider"},
		{"page", f.admin, nil, Filter{Limit: 2, Offset: 1}, "webshop#2,other#1; 4 in 2; analyst,manager,outsider"},
		{"after the last page", f.admin, nil, Filter{Offset: 50}, "; 4 in 2; analyst,manager,outsider"},
		{"status", f.admin, nil, Filter{Statuses: []Status{StatusCancelled}}, "webshop#2; 1 in 1; analyst,manager,outsider"},
		{"any of the statuses", f.viewer, nil, Filter{Statuses: []Status{StatusCancelled, StatusQueued}}, own},
		{"no match", f.viewer, nil, Filter{Statuses: []Status{StatusDone}}, "; 0 in 0; analyst,manager"},
		{"launched by", f.admin, nil, Filter{LaunchedBy: &f.manager.UserID}, "webshop#2; 1 in 1; analyst,manager,outsider"},
		{"both filters", f.viewer, nil, Filter{LaunchedBy: &f.analyst.UserID, Statuses: []Status{StatusCancelled}}, "; 0 in 0; analyst,manager"},
		// Someone the caller cannot see looks the same as nobody.
		{"launched by a stranger", f.viewer, nil, Filter{LaunchedBy: &f.outsider.UserID}, "; 0 in 0; analyst,manager"},
		{"launched by nobody", f.viewer, nil, Filter{LaunchedBy: new(uuid.New())}, "; 0 in 0; analyst,manager"},
	} {
		if got := listed(f.scans(c.p, c.project, c.filter)); got != c.want {
			t.Errorf("%s: %q, want %q", c.name, got, c.want)
		}
	}
	page := f.scans(f.viewer, nil, Filter{})
	if s := page.Scans[0]; s.ProjectID != f.project || len(s.Jobs) != 1 || s.LaunchedByUsername != "manager" || s.UploadFileName != "app.zip" {
		t.Errorf("scan: %+v", s)
	}

	// Projects by ID (SEC-32), through both lists.
	for name, project := range map[string]uuid.UUID{"foreign": f.other, "unknown": uuid.New()} {
		_, err := f.svc.ListAll(f.ctx, f.viewer, &project, Filter{Limit: 10})
		wantErr(t, name+" project, all", err, projects.ErrNotFound)
		_, err = f.svc.List(f.ctx, f.viewer, project, Filter{Limit: 10})
		wantErr(t, name+" project", err, projects.ErrNotFound)
	}
	_, err := f.svc.ListAll(f.ctx, f.admin, new(uuid.New()), Filter{Limit: 10})
	wantErr(t, "unknown project, as admin", err, projects.ErrNotFound)

	// Archived projects are only listed when named.
	if _, err := f.projects.SetArchived(f.ctx, f.manager, f.project, true, testMeta); err != nil {
		t.Fatal(err)
	}
	if got := listed(f.scans(f.admin, nil, Filter{})); got != "other#2,other#1; 2 in 1; outsider" {
		t.Errorf("archived, admin: %q", got)
	}
	if got := listed(f.scans(f.viewer, nil, Filter{})); got != "; 0 in 0; " {
		t.Errorf("archived, viewer: %q", got)
	}
	if got := listed(f.scans(f.viewer, &f.project, Filter{})); got != own {
		t.Errorf("archived, named: %q", got)
	}

	// Leaving a project hides its scans and people at once.
	if _, err := f.pool.Exec(f.ctx, `DELETE FROM project_members WHERE user_id = $1`, f.outsider.UserID); err != nil {
		t.Fatal(err)
	}
	if got := listed(f.scans(f.outsider, nil, Filter{})); got != "; 0 in 0; " {
		t.Errorf("after leaving: %q", got)
	}
}
