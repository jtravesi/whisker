package main

import (
	"errors"
	"testing"

	"github.com/jtravesi/whisker/backend/internal/config"
)

func TestCheckMemory(t *testing.T) {
	jobs := func(conc, outMiB int) config.Jobs {
		j := config.Jobs{ScanConcurrency: conc}
		j.Opengrep.MaxOutputBytes = outMiB << 20
		return j
	}
	trivy := func(j config.Jobs, outMiB int) config.Jobs {
		j.Trivy.MaxOutputBytes = outMiB << 20
		return j
	}
	zap := func(j config.Jobs, conc, outMiB int) config.Jobs {
		j.Zap.Concurrency, j.Zap.MaxOutputBytes = conc, outMiB<<20
		return j
	}
	file := func(s string) func(string) ([]byte, error) {
		return func(p string) ([]byte, error) {
			if p != cgroupMemoryMax {
				t.Fatalf("read %s", p)
			}
			return []byte(s), nil
		}
	}
	missing := func(string) ([]byte, error) { return nil, errors.New("no such file") }
	for _, tc := range []struct {
		name string
		jobs config.Jobs
		read func(string) ([]byte, error)
		ok   bool
	}{
		// docker-compose.yml: 768 MiB, 3 jobs of 32 MiB and a login test need
		// 536 MiB.
		{"compose defaults", zap(jobs(2, 32), 1, 32), file("805306368\n"), true},
		{"at the limit", jobs(2, 32), file("427819008\n"), true},
		{"over the limit", jobs(16, 64), file("805306368\n"), false},
		{"trivy over the limit", trivy(jobs(2, 32), 64), file("427819008\n"), false},
		{"zap at the limit", zap(jobs(2, 32), 1, 32), file("562036736\n"), true},
		{"zap over the limit", zap(jobs(2, 32), 2, 32), file("562036736\n"), false},
		{"no limit", jobs(16, 64), file("max\n"), true},
		{"no cgroup v2", jobs(16, 64), missing, true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			if err := checkMemory(tc.jobs, tc.read); (err == nil) != tc.ok {
				t.Errorf("checkMemory = %v, want ok %v", err, tc.ok)
			}
		})
	}
}
