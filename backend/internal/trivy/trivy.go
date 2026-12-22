// Package trivy holds the two scan tool adapters that run Trivy: dependency
// analysis (F-005) and secrets detection (F-006). They build the sandboxed
// jobs and turn Trivy's JSON output, which is untrusted (SEC-15), into
// normalised findings.
package trivy

import (
	"bytes"
	"errors"
	"fmt"
	"log/slog"
	"strconv"
	"time"

	"github.com/jtravesi/whisker/backend/internal/jobs"
	"github.com/jtravesi/whisker/backend/internal/opengrep"
	"github.com/jtravesi/whisker/backend/internal/scans"
	"github.com/jtravesi/whisker/backend/internal/trivydb"
)

const (
	// SCA and Secrets are the tools' names in scans (the ScanTool enum).
	SCA     = "trivy-sca"
	Secrets = "trivy-secrets"
	// Version is the Trivy release in the image. It must match
	// TRIVY_VERSION in tools/trivy/Dockerfile (a test checks it).
	Version = "0.77.0"

	binary = "/usr/local/bin/trivy"
	// dbPath is where a dependency job finds its database.
	dbPath = "/trivy-db"
	// secretConfig is in the image (tools/trivy/secret.yaml).
	secretConfig = "/etc/trivy/secret.yaml" //nolint:gosec // a path, not a credential
	// tmpBytes is the job's writable /tmp, which Trivy cannot run without.
	tmpBytes  = 128 << 20
	pids      = 256
	maxStderr = 64 << 10
)

// Config holds the jobs' image and limits.
type Config struct {
	Image          string
	Timeout        time.Duration
	MemoryBytes    int64
	NanoCPUs       int64
	MaxOutputBytes int
	// DBVolume is the vulnerability database volume; Database returns the
	// version of it to use.
	DBVolume string
	Database func() (trivydb.Version, error)
}

// Tools are both adapters.
type Tools struct {
	SCA     scans.Tool
	Secrets scans.Tool
}

// New returns the adapters.
func New(cfg Config, logger *slog.Logger) (Tools, error) {
	if cfg.Image == "" || cfg.Timeout <= 0 || cfg.MemoryBytes <= 0 || cfg.NanoCPUs <= 0 || cfg.MaxOutputBytes <= 0 ||
		cfg.DBVolume == "" || cfg.Database == nil {
		return Tools{}, errors.New("trivy: image, limits and database are required")
	}
	rules, err := loadSecretRules()
	if err != nil {
		return Tools{}, err
	}
	return Tools{SCA: &scaTool{cfg, logger}, Secrets: &secretsTool{cfg, rules, logger}}, nil
}

// spec is what both jobs share. Configuration and ignore files in the
// uploaded code are not honoured: the empty values keep Trivy from looking
// for its own.
func (c Config) spec(job scans.ToolJob, scanner string, args ...string) jobs.Spec {
	cmd := []string{
		"fs", "--quiet", "--format=json", "--scanners=" + scanner,
		"--config=", "--ignorefile=",
		"--cache-backend=memory",
		"--skip-version-check", "--disable-telemetry",
		"--parallel=" + strconv.FormatInt(max(c.NanoCPUs/1e9, 1), 10),
		// Trivy gives up after five minutes by default: the runner's
		// timeout must come first.
		"--timeout=" + (c.Timeout + time.Minute).String(),
	}
	for _, dir := range opengrep.Excluded {
		cmd = append(cmd, "--skip-dirs=**/"+dir)
	}
	cmd = append(cmd, args...)
	return jobs.Spec{
		Image: c.Image, Entrypoint: []string{binary}, Cmd: append(cmd, scans.CodePath),
		Mounts:      []jobs.Mount{{Volume: job.CodeVolume, Target: scans.CodePath, ReadOnly: true}},
		Limits:      jobs.Limits{NanoCPUs: c.NanoCPUs, MemoryBytes: c.MemoryBytes, Pids: pids, Timeout: c.Timeout},
		TmpfsBytes:  tmpBytes,
		MaxStdout:   c.MaxOutputBytes,
		MaxStderr:   maxStderr,
		LogMaxBytes: opengrep.LogMaxBytes(c.MaxOutputBytes),
	}
}

// header starts Trivy's JSON output. Output that does not start with it lost
// its start to the daemon's log rotation.
var header = []byte("{\n  \"SchemaVersion\": 2,")

// checkOutput checks what comes before decoding a job's output.
func checkOutput(res jobs.Result) error {
	switch {
	case res.ExitCode != 0:
		return fmt.Errorf("trivy exited with code %d", res.ExitCode)
	case len(res.Stdout) == 0:
		return errors.New("trivy wrote no output")
	case !bytes.HasPrefix(res.Stdout, header):
		return fmt.Errorf("%w: the start of the output was rotated away", scans.ErrOutputTooLarge)
	}
	return nil
}
