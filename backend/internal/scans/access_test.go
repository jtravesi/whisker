package scans

import (
	"log/slog"
	"slices"
	"strings"
	"testing"

	"github.com/google/uuid"

	"github.com/jtravesi/whisker/backend/internal/db"
	"github.com/jtravesi/whisker/backend/internal/targets"
)

// testUser adds a test user to the target. Its method does not matter here.
func (f *targetFixture) testUser(tg targets.Target, slot int, name string) uuid.UUID {
	f.t.Helper()
	id := uuid.New()
	f.exec(`INSERT INTO target_test_users (id, target_id, slot, name, method, settings, created_by, created_at, updated_at)
		VALUES ($1, $2, $3, $4, 'token', '{}', $5, now(), now())`, id, tg.ID, slot, name, f.manager.UserID)
	return id
}

func (f *targetFixture) exec(sql string, args ...any) {
	f.t.Helper()
	if tag, err := f.pool.Exec(f.ctx, sql, args...); err != nil || tag.RowsAffected() == 0 {
		f.t.Fatalf("%s: %d rows, %v", sql, tag.RowsAffected(), err)
	}
}

// who checks who found each vulnerability: "-" is without signing in, with the
// first and the last scan of each.
func (f *targetFixture) who(step string, tg targets.Target, want ...string) {
	f.t.Helper()
	rows, err := f.pool.Query(f.ctx, `
		SELECT format('%s %s:', f.rule_id, v.status) || string_agg(format(' %s@%s-%s%s', COALESCE(b.test_user_name, '-'), a.number, b.number,
			CASE WHEN x.gone THEN ' gone' END), '' ORDER BY b.test_user_name NULLS FIRST)
		FROM vulnerabilities v JOIN findings f ON f.id = v.cvss40_finding_id JOIN vulnerability_access x ON x.vulnerability_id = v.id
		JOIN scans a ON a.id = x.first_scan_id JOIN scans b ON b.id = x.last_scan_id
		WHERE v.target_id = $1 GROUP BY f.rule_id, v.status ORDER BY 1`, tg.ID)
	if err != nil {
		f.t.Fatal(err)
	}
	defer rows.Close()
	var got []string
	for rows.Next() {
		var s string
		if err := rows.Scan(&s); err != nil {
			f.t.Fatal(err)
		}
		got = append(got, s)
	}
	if err := rows.Err(); err != nil {
		f.t.Fatal(err)
	}
	if !slices.Equal(got, want) {
		f.t.Fatalf("%s:\n got %q\nwant %q", step, got, want)
	}
}

func TestWhoFindsTheVulnerabilitiesOfATarget(t *testing.T) {
	f := newTargetFixture(t)
	tg := f.authorised("shop")
	const home, account = "https://shop.example.com/", "https://shop.example.com/account"
	header, headerInside, xss := at("10020", true, home), at("10020", true, account), at("40012", false, account)
	const both = "10020 40012"
	all := []string{home, account}
	customer, admin := f.testUser(tg, 1, "Customer"), f.testUser(tg, 2, "Admin")
	scan := func(as *uuid.UUID, fs ...Finding) {
		t.Helper()
		f.as = as
		f.scan(tg, false, both, all, fs...)
	}

	scan(nil, header)
	scan(&customer, headerInside, xss)
	f.who("the same vulnerability", tg, "10020 open: -@1-1 Customer@2-2", "40012 open: Customer@2-2")
	scan(nil)
	// It asked about its own page only.
	if pages := f.access.opened[len(f.access.opened)-1].Pages; len(pages) != 1 {
		t.Errorf("pages asked for: %q", pages)
	}
	f.who("a visitor no longer finds one", tg, "10020 open: -@1-1 gone Customer@2-2", "40012 open: Customer@2-2")
	scan(&admin, xss)
	scan(&customer)
	f.who("nobody finds the first one", tg, "10020 fixed: -@1-1 gone Customer@2-2 gone", "40012 open: Admin@4-4 Customer@2-2 gone")
	scan(&customer, header)
	f.who("back for one", tg, "10020 open: -@1-1 gone Customer@2-6", "40012 open: Admin@4-4 Customer@2-2 gone")

	// Scans that cannot tell, of the access that finds it.
	f.scan(tg, true, both, all)
	f.scan(tg, false, "40012", all)
	f.scan(tg, false, both, []string{account})
	f.who("nothing to tell", tg, "10020 open: -@1-1 gone Customer@2-6", "40012 open: Admin@4-4 Customer@2-2 gone")

	// Nobody can say that a deleted test user no longer finds something.
	f.exec(`DELETE FROM target_test_users WHERE id = $1`, admin)
	scan(nil)
	scan(&customer)
	f.who("a deleted test user", tg, "10020 fixed: -@1-1 gone Customer@2-6 gone", "40012 open: Admin@4-4 Customer@2-2 gone")
	f.exec(`UPDATE vulnerabilities SET status = 'fixed' WHERE target_id = $1`, tg.ID)

	// Someone opens it again: the next scan that can tell settles it.
	f.exec(`UPDATE vulnerabilities SET status = 'open' WHERE fingerprint IN (SELECT fingerprint FROM findings WHERE rule_id = '10020')`)
	scan(nil)
	f.who("opened by a person", tg, "10020 fixed: -@1-1 gone Customer@2-6 gone", "40012 fixed: Admin@4-4 Customer@2-2 gone")

	// What nobody finds counts even while it is not open.
	other := f.authorised("other")
	tg = other
	owner := f.testUser(tg, 1, "Owner")
	scan(nil, header)
	scan(&owner, header)
	f.exec(`UPDATE vulnerabilities SET status = 'accepted-risk' WHERE target_id = $1`, tg.ID)
	scan(&owner)
	f.who("an accepted risk", tg, "10020 accepted-risk: -@13-13 Owner@14-14 gone")
	f.exec(`UPDATE vulnerabilities SET status = 'confirmed' WHERE target_id = $1`, tg.ID)
	scan(nil)
	f.who("confirmed later", tg, "10020 fixed: -@13-13 gone Owner@14-14 gone")
}

func TestAccessMigrationDownAndUp(t *testing.T) {
	f := newTargetFixture(t)
	tg := f.authorised("shop")
	const home = "https://shop.example.com/"
	customer := f.testUser(tg, 1, "Customer")
	header, xss, sqli, csp := at("10020", true, home), at("40012", false, home), at("40018", false, home), at("10038", true, home)
	worse := header
	worse.CVSS31Score, worse.CVSS40Score = 9.9, 9.9
	const rules = "10020 40012 40018 10038"
	f.scan(tg, false, rules, []string{home}, header, sqli, csp)
	f.scan(tg, false, rules, []string{home}, header, csp)
	f.as = &customer
	f.scan(tg, false, rules, []string{home}, worse, xss)
	f.exec(`UPDATE vulnerabilities SET status = 'fixed' WHERE cvss40_finding_id IN (SELECT id FROM findings WHERE rule_id = '10038')`)
	f.exec(`INSERT INTO vulnerability_events (vulnerability_id, kind, user_id, from_status, to_status, created_at)
		SELECT v.id, 'status', $1, 'open', 'fixed', now() FROM vulnerabilities v JOIN findings f ON f.id = v.cvss40_finding_id WHERE f.rule_id = '10038'`, f.manager.UserID)
	f.want("before", tg, "10020 open 1-3", "10038 fixed 1-2", "40012 open 3-3", "40018 fixed 1-1")

	m, err := db.NewMigrator(f.pool)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = m.Close() }()
	if err := m.DownTo(f.ctx, 23); err != nil {
		t.Fatal(err)
	}
	f.want("down", tg, "10020 open 1-2", "10038 fixed 1-2", "40018 fixed 1-1")
	var scans int
	var score float64
	if err := f.pool.QueryRow(f.ctx, `SELECT (SELECT count(*) FROM scans), (SELECT max(cvss40_score) FROM vulnerabilities)::float8`).Scan(&scans, &score); err != nil ||
		scans != 2 || score != header.CVSS40Score {
		t.Errorf("down: %d scans, score %v, %v", scans, score, err)
	}
	if err := m.Up(f.ctx, slog.New(slog.DiscardHandler)); err != nil {
		t.Fatal(err)
	}
	f.who("up", tg, "10020 open: -@1-2", "10038 fixed: -@1-2", "40018 fixed: -@1-1 gone")

	// A worker of the earlier version cannot leave out who found something.
	for _, sql := range []string{
		`UPDATE vulnerabilities SET last_scan_id = (SELECT id FROM scans WHERE number = 1) WHERE last_scan_id = (SELECT id FROM scans WHERE number = 2)`,
		`INSERT INTO vulnerabilities (project_id, fingerprint, fingerprint_version, category, tool, target_id, modes, status, first_scan_id, last_scan_id,
			cvss31_score, cvss31_finding_id, cvss40_score, cvss40_finding_id, created_at, updated_at)
		SELECT project_id, sha256('x'), 1, category, tool, target_id, modes, status, first_scan_id, last_scan_id,
			cvss31_score, cvss31_finding_id, cvss40_score, cvss40_finding_id, now(), now() FROM vulnerabilities LIMIT 1`,
	} {
		if _, err := f.pool.Exec(f.ctx, sql); err == nil || !strings.Contains(err.Error(), "does not say who found it") {
			t.Errorf("%.30s: %v", sql, err)
		}
	}
}
