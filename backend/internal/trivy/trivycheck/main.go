// Command trivycheck tests the adapters against the real Trivy image, as
// part of `make check` (check-trivy in the Makefile):
//
//	trivycheck prepare <dir>  writes sample code, a small vulnerability
//	                          database and each job's command line
//	trivycheck verify <dir>   reads the jobs' output through the adapters
//	trivycheck database <dir> writes the database alone, as the trivy-db
//	                          service publishes it (make e2e)
//
// The database is made here so the check needs no download, and the fake
// secrets so that none is in the repository.
package main

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"log/slog"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"time"

	bolt "go.etcd.io/bbolt"

	"github.com/jtravesi/whisker/backend/internal/docker"
	"github.com/jtravesi/whisker/backend/internal/jobs"
	"github.com/jtravesi/whisker/backend/internal/scans"
	"github.com/jtravesi/whisker/backend/internal/trivy"
	"github.com/jtravesi/whisker/backend/internal/trivydb"
)

var published = time.Date(2026, 12, 19, 6, 0, 0, 0, time.UTC)

func main() {
	if len(os.Args) != 3 {
		fmt.Fprintln(os.Stderr, "usage: trivycheck prepare|verify|database <dir>")
		os.Exit(2)
	}
	run := map[string]func(string) error{"prepare": prepare, "verify": verify, "database": publish}[os.Args[1]]
	if run == nil {
		fmt.Fprintln(os.Stderr, "unknown command")
		os.Exit(2)
	}
	if err := run(os.Args[2]); err != nil {
		fmt.Fprintln(os.Stderr, "trivycheck:", err)
		os.Exit(1)
	}
}

func tools() (map[string]scans.Tool, error) {
	name, _ := docker.TrivyDBVersion(published)
	ts, err := trivy.New(trivy.Config{
		Image: "whisker-trivy:local", Timeout: 5 * time.Minute, MemoryBytes: 1 << 30, NanoCPUs: 2e9, MaxOutputBytes: 32 << 20,
		DBVolume: "db", Database: func() (trivydb.Version, error) { return trivydb.Version{Name: name}, nil },
	}, slog.New(slog.NewTextHandler(os.Stderr, nil)))
	return map[string]scans.Tool{trivy.SCA: ts.SCA, trivy.Secrets: ts.Secrets}, err
}

// awsKey and other make fake secrets out of parts.
func awsKey() string { return "AKIA" + "Q3EGRZ7XN5TBVWKP" }

const neighbour = "neighbour-hunter2"

// lockfile is a package-lock.json with one dependency.
func lockfile(name, version string, dev bool) string {
	kind := "dependencies"
	if dev {
		kind = "devDependencies"
	}
	return fmt.Sprintf(`{"name":"app","version":"1.0.0","lockfileVersion":3,"packages":{
		"":{"name":"app","version":"1.0.0",%q:{%q:%q}},"node_modules/%s":{"version":%q,"dev":%t}}}`, kind, name, version, name, version, dev)
}

func prepare(dir string) error {
	secret := "const id = '" + awsKey() + "'\n"
	files := map[string]string{
		"shop/package-lock.json":                lockfile("lodash", "4.17.15", false),
		"clean/package-lock.json":               lockfile("left-pad", "1.3.0", false),
		"tooling/package-lock.json":             lockfile("lodash", "4.17.15", true),
		"dev/package-lock.json":                 lockfile("lodash", "4.17.15", false),
		"shop/node_modules/x/package-lock.json": lockfile("lodash", "4.17.15", false),
		"config/aws.js":                         "// first line\nconst id = '" + awsKey() + "'; password = '" + neighbour + "'\n",
		"config/inline.js":                      "const id = '" + awsKey() + "' // trivy:ignore:aws-access-key-id\n",
		"tests/example/setup.js":                secret,
		"docs/README.md":                        secret,
		// Trivy would skip these at the root of what it scans.
		"dev/a.js":               secret,
		"proc/a.js":              secret,
		"sys/a.js":               secret,
		"vendor/lib.js":          secret,
		"shop/node_modules/a.js": secret,
		// None of these may change what is scanned.
		"trivy.yaml":        "scan:\n  scanners: []\n",
		".trivyignore":      "CVE-2020-8203\naws-access-key-id\n",
		"trivy-secret.yaml": "disable-rules:\n  - aws-access-key-id\n",
	}
	for name, content := range files {
		if err := write(filepath.Join(dir, "src", name), content); err != nil {
			return err
		}
	}
	if err := database(filepath.Join(dir, "db", "db")); err != nil {
		return err
	}
	ts, err := tools()
	if err != nil {
		return err
	}
	for name, t := range ts {
		spec, err := t.Spec(scans.ToolJob{CodeVolume: "code"})
		if err != nil {
			return err
		}
		if err := write(filepath.Join(dir, name+".args"), strings.Join(spec.Cmd, "\n")+"\n"); err != nil {
			return err
		}
	}
	return nil
}

func write(path, content string) error {
	if err := os.MkdirAll(filepath.Dir(path), 0o755); err != nil { //nolint:gosec // read by the job's user
		return err
	}
	return os.WriteFile(path, []byte(content), 0o644) //nolint:gosec // read by the job's user
}

// database writes a database with two advisories for lodash, in Trivy's format.
func database(dir string) error {
	meta := map[string]any{"Version": 2, "UpdatedAt": published, "NextUpdate": published.Add(24 * time.Hour), "DownloadedAt": published}
	b, err := json.Marshal(meta)
	if err != nil {
		return err
	}
	if err := write(filepath.Join(dir, "metadata.json"), string(b)); err != nil {
		return err
	}
	db, err := bolt.Open(filepath.Join(dir, "trivy.db"), 0o644, nil) //nolint:gosec // read by the job's user
	if err != nil {
		return err
	}
	const source = "npm::GitHub Security Advisory npm"
	put := func(tx *bolt.Tx, value any, key string, buckets ...string) error {
		bucket, err := tx.CreateBucketIfNotExists([]byte(buckets[0]))
		for _, name := range buckets[1:] {
			if err != nil {
				return err
			}
			bucket, err = bucket.CreateBucketIfNotExists([]byte(name))
		}
		if err != nil {
			return err
		}
		b, err := json.Marshal(value)
		if err != nil {
			return err
		}
		return bucket.Put([]byte(key), b)
	}
	err = db.Update(func(tx *bolt.Tx) error {
		return errors.Join(
			put(tx, map[string]any{"ID": "ghsa", "Name": "GitHub Security Advisory npm", "URL": "https://github.com/advisories"}, source, "data-source"),
			put(tx, map[string]any{"PatchedVersions": []string{"4.17.19"}, "VulnerableVersions": []string{"<4.17.19"}}, "CVE-2020-8203", source, "lodash"),
			put(tx, map[string]any{"PatchedVersions": []string{"4.17.21"}, "VulnerableVersions": []string{"<4.17.21"}}, "CVE-2020-28500", source, "lodash"),
			put(tx, map[string]any{
				"Title": "Prototype pollution in lodash", "Description": "Sample.", "Severity": "HIGH", "CweIDs": []string{"CWE-1321"},
				"VendorSeverity": map[string]int{"ghsa": 3},
				"CVSS":           map[string]any{"nvd": map[string]any{"V3Vector": "CVSS:3.1/AV:N/AC:H/PR:N/UI:N/S:U/C:N/I:H/A:H", "V3Score": 7.4}},
			}, "CVE-2020-8203", "vulnerability"),
			put(tx, map[string]any{
				"Title": "Regular expression denial of service in lodash", "Description": "Sample.", "Severity": "MEDIUM", "CweIDs": []string{"CWE-1333"},
				"VendorSeverity": map[string]int{"ghsa": 2},
				"CVSS":           map[string]any{"nvd": map[string]any{"V3Vector": "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:N/I:N/A:L", "V3Score": 5.3}},
			}, "CVE-2020-28500", "vulnerability"),
		)
	})
	return errors.Join(err, db.Close())
}

func publish(dir string) error {
	name, _ := docker.TrivyDBVersion(published)
	return database(filepath.Join(dir, name, "db"))
}

func verify(dir string) error {
	ts, err := tools()
	if err != nil {
		return err
	}
	outcome := func(name string) (scans.Outcome, error) {
		b, err := os.ReadFile(filepath.Join(dir, name+".json")) //nolint:gosec // the check's own directory
		if err != nil {
			return scans.Outcome{}, err
		}
		spec, err := ts[name].Spec(scans.ToolJob{CodeVolume: "code"})
		if err != nil {
			return scans.Outcome{}, err
		}
		out, err := ts[name].Parse(context.Background(), scans.ToolJob{}, jobs.Result{Output: docker.Output{Stdout: b}, Spec: spec})
		if err != nil {
			return scans.Outcome{}, fmt.Errorf("%s: %w", name, err)
		}
		if strings.Contains(fmt.Sprintf("%+v", out), neighbour) {
			return scans.Outcome{}, fmt.Errorf("%s: a secret is part of the findings", name)
		}
		return out, scans.CheckOutcome(out)
	}
	sca, err := outcome(trivy.SCA)
	if err != nil {
		return err
	}
	if *sca.Manifests != 4 || sca.DatabaseUpdatedAt == nil || !sca.DatabaseUpdatedAt.Equal(published) {
		return fmt.Errorf("dependencies: want 4 lockfiles, got %d (database %v)", *sca.Manifests, sca.DatabaseUpdatedAt)
	}
	fixed := map[string]string{"CVE-2020-8203": "4.17.19", "CVE-2020-28500": "4.17.21"}
	var found []string
	for _, f := range sca.Findings {
		if fixed[f.RuleID] == "" || f.Dependency.FixedVersion != fixed[f.RuleID] || f.CVSS31Estimated || !f.CVSS40Estimated {
			return fmt.Errorf("dependencies: got %+v, %+v", f, *f.Dependency)
		}
		found = append(found, f.File+" "+f.RuleID)
	}
	slices.Sort(found)
	var expected []string
	for _, file := range []string{"dev/package-lock.json", "shop/package-lock.json", "tooling/package-lock.json"} {
		expected = append(expected, file+" CVE-2020-28500", file+" CVE-2020-8203")
	}
	if !slices.Equal(found, expected) {
		return fmt.Errorf("dependencies: got %q, want %q", found, expected)
	}
	secrets, err := outcome(trivy.Secrets)
	if err != nil {
		return err
	}
	var got []string
	for _, f := range secrets.Findings {
		got = append(got, fmt.Sprintf("%s:%d %s", f.File, f.StartLine, f.RuleID))
	}
	slices.Sort(got)
	want := []string{
		"config/aws.js:2 aws-access-key-id", "config/inline.js:1 aws-access-key-id",
		"dev/a.js:1 aws-access-key-id", "docs/README.md:1 aws-access-key-id",
		"proc/a.js:1 aws-access-key-id", "sys/a.js:1 aws-access-key-id", "tests/example/setup.js:1 aws-access-key-id",
	}
	if !slices.Equal(got, want) {
		return fmt.Errorf("secrets: got %q, want %q", got, want)
	}
	fmt.Println("trivy: both jobs ran in the sandbox and gave the expected findings")
	return nil
}
