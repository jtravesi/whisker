package config

import (
	"bytes"
	"encoding/json"
	"fmt"
	"log/slog"
	"net/netip"
	"strings"
	"testing"
	"time"
)

const testPassword = "s3cr3t-p@ss/word"

func env(m map[string]string) func(string) string {
	return func(k string) string { return m[k] }
}

func validEnv() map[string]string {
	return map[string]string{
		"POSTGRES_DB":       "whisker",
		"POSTGRES_USER":     "whisker",
		"POSTGRES_PASSWORD": testPassword,
	}
}

func TestLoadDefaults(t *testing.T) {
	cfg, err := Load(env(validEnv()))
	if err != nil {
		t.Fatalf("Load: %v", err)
	}
	if cfg.HTTPAddr != ":8080" {
		t.Errorf("HTTPAddr = %q, want :8080", cfg.HTTPAddr)
	}
	if cfg.LogLevel != slog.LevelInfo {
		t.Errorf("LogLevel = %v, want info", cfg.LogLevel)
	}
	if cfg.DB.Host != "postgres" || cfg.DB.Port != 5432 || cfg.DB.SSLMode != "disable" {
		t.Errorf("unexpected DB defaults: %+v", cfg.DB.LogValue())
	}
	if cfg.ZapTimeout != 4*time.Hour {
		t.Errorf("ZapTimeout = %s", cfg.ZapTimeout)
	}
}

func TestLoadMissingRequired(t *testing.T) {
	_, err := Load(env(map[string]string{}))
	if err == nil {
		t.Fatal("expected error for missing variables")
	}
	for _, key := range []string{"POSTGRES_DB", "POSTGRES_USER", "POSTGRES_PASSWORD"} {
		if !strings.Contains(err.Error(), key) {
			t.Errorf("error %q does not mention %s", err, key)
		}
	}
}

func TestLoadInvalidValues(t *testing.T) {
	cases := map[string]string{
		"LOG_LEVEL":        "verbose",
		"POSTGRES_PORT":    "70000",
		"POSTGRES_SSLMODE": "maybe",
		"HTTP_ADDR":        "8080",
		"ZAP_TIMEOUT":      "25h",
	}
	for _, addr := range []string{"10.0.0.5:8080", "api:8080", ":0", ":99999"} {
		cases["HTTP_ADDR="+addr] = addr
	}
	for key, value := range cases {
		t.Run(key, func(t *testing.T) {
			e := validEnv()
			key, _, _ := strings.Cut(key, "=")
			e[key] = value
			_, err := Load(env(e))
			if err == nil {
				t.Fatalf("expected error for %s=%q", key, value)
			}
			if !strings.Contains(err.Error(), key) {
				t.Errorf("error %q does not mention %s", err, key)
			}
		})
	}
}

func TestPasswordNeverExposed(t *testing.T) {
	cfg, err := Load(env(validEnv()))
	if err != nil {
		t.Fatalf("Load: %v", err)
	}

	var logs bytes.Buffer
	slog.New(slog.NewJSONHandler(&logs, nil)).Info("config", "db", cfg.DB)

	outputs := map[string]string{
		"String":   cfg.DB.String(),
		"%v":       fmt.Sprintf("%v", cfg.DB),
		"%+v":      fmt.Sprintf("%+v", cfg),
		"%#v":      fmt.Sprintf("%#v", cfg.DB),
		"slog":     logs.String(),
		"errorMsg": loadErr(t, testPassword),
	}
	for name, out := range outputs {
		if strings.Contains(out, testPassword) {
			t.Errorf("%s output exposes the password: %s", name, out)
		}
	}
}

// loadErr returns the error text of a failing Load that still has the password set.
func loadErr(t *testing.T, password string) string {
	t.Helper()
	_, err := Load(env(map[string]string{"POSTGRES_PASSWORD": password, "POSTGRES_PORT": "x"}))
	if err == nil {
		t.Fatal("expected error")
	}
	return err.Error()
}

func TestConnStringEscapesCredentials(t *testing.T) {
	cfg, err := Load(env(validEnv()))
	if err != nil {
		t.Fatalf("Load: %v", err)
	}
	got := cfg.DB.ConnString()
	want := "postgres://whisker:s3cr3t-p%40ss%2Fword@postgres:5432/whisker?sslmode=disable"
	if got != want {
		t.Errorf("ConnString = %q, want %q", got, want)
	}
}

func TestLoadTrimsNamesButNotPassword(t *testing.T) {
	e := validEnv()
	e["POSTGRES_USER"] = " whisker "
	e["POSTGRES_DB"] = "whisker\n"
	e["POSTGRES_PASSWORD"] = " spaced "
	cfg, err := Load(env(e))
	if err != nil {
		t.Fatalf("Load: %v", err)
	}
	if cfg.DB.User != "whisker" || cfg.DB.Name != "whisker" {
		t.Errorf("names not trimmed: user=%q db=%q", cfg.DB.User, cfg.DB.Name)
	}
	if cfg.DB.Password != " spaced " {
		t.Errorf("password was modified")
	}
}

func TestParseHTTPAddr(t *testing.T) {
	cases := map[string]string{
		":8080":          "http://127.0.0.1:8080/api/v1/health",
		" :9090 ":        "http://127.0.0.1:9090/api/v1/health",
		"0.0.0.0:8080":   "http://127.0.0.1:8080/api/v1/health",
		"[::]:8080":      "http://[::1]:8080/api/v1/health",
		"127.0.0.1:8081": "http://127.0.0.1:8081/api/v1/health",
		"[::1]:8082":     "http://[::1]:8082/api/v1/health",
	}
	for addr, want := range cases {
		got, err := ParseHTTPAddr(addr)
		if err != nil {
			t.Errorf("ParseHTTPAddr(%q): %v", addr, err)
			continue
		}
		if got != want {
			t.Errorf("ParseHTTPAddr(%q) = %q, want %q", addr, got, want)
		}
	}
	for _, addr := range []string{"", "8080", "10.0.0.5:8080", "localhost:8080", ":0", ":http"} {
		if _, err := ParseHTTPAddr(addr); err == nil {
			t.Errorf("ParseHTTPAddr(%q): expected error", addr)
		}
	}
}

func TestSessionAndProxyDefaults(t *testing.T) {
	cfg, err := Load(env(validEnv()))
	if err != nil {
		t.Fatalf("Load: %v", err)
	}
	if cfg.Session.IdleTimeout != 30*time.Minute || cfg.Session.AbsoluteTimeout != 12*time.Hour {
		t.Errorf("session timeouts = %v / %v, want 30m / 12h", cfg.Session.IdleTimeout, cfg.Session.AbsoluteTimeout)
	}
	if len(cfg.TrustedProxies) != 0 || cfg.Bootstrap.Set() {
		t.Errorf("unexpected defaults: proxies=%v bootstrap=%v", cfg.TrustedProxies, cfg.Bootstrap)
	}
}

func TestSessionProxyAndBootstrapValues(t *testing.T) {
	e := validEnv()
	e["SESSION_IDLE_TIMEOUT"] = "15m"
	e["SESSION_ABSOLUTE_TIMEOUT"] = "8h"
	e["TRUSTED_PROXIES"] = "10.0.0.0/8, 2001:db8::/32"
	e["BOOTSTRAP_ADMIN_USERNAME"] = "admin"
	e["BOOTSTRAP_ADMIN_PASSWORD"] = testPassword
	cfg, err := Load(env(e))
	if err != nil {
		t.Fatalf("Load: %v", err)
	}
	if cfg.Session.IdleTimeout != 15*time.Minute || cfg.Session.AbsoluteTimeout != 8*time.Hour {
		t.Errorf("session timeouts = %v / %v", cfg.Session.IdleTimeout, cfg.Session.AbsoluteTimeout)
	}
	want := []netip.Prefix{netip.MustParsePrefix("10.0.0.0/8"), netip.MustParsePrefix("2001:db8::/32")}
	if len(cfg.TrustedProxies) != 2 || cfg.TrustedProxies[0] != want[0] || cfg.TrustedProxies[1] != want[1] {
		t.Errorf("TrustedProxies = %v, want %v", cfg.TrustedProxies, want)
	}
	if !cfg.Bootstrap.Set() || cfg.Bootstrap.Username != "admin" {
		t.Errorf("bootstrap not loaded: %v", cfg.Bootstrap)
	}

	var logs bytes.Buffer
	slog.New(slog.NewJSONHandler(&logs, nil)).Info("config", "bootstrap", cfg.Bootstrap)
	for name, out := range map[string]string{
		"%+v": fmt.Sprintf("%+v", cfg), "%#v": fmt.Sprintf("%#v", cfg.Bootstrap), "slog": logs.String(),
	} {
		if strings.Contains(out, testPassword) {
			t.Errorf("%s exposes the bootstrap password: %s", name, out)
		}
	}
}

func TestSessionProxyAndBootstrapInvalid(t *testing.T) {
	cases := map[string]map[string]string{
		"SESSION_IDLE_TIMEOUT":     {"SESSION_IDLE_TIMEOUT": "10s"},
		"SESSION_ABSOLUTE_TIMEOUT": {"SESSION_IDLE_TIMEOUT": "2h", "SESSION_ABSOLUTE_TIMEOUT": "1h"},
		"TRUSTED_PROXIES":          {"TRUSTED_PROXIES": "10.0.0.0/8,not-a-cidr"},
		"BOOTSTRAP_ADMIN_PASSWORD": {"BOOTSTRAP_ADMIN_USERNAME": "admin"},
	}
	for name, extra := range cases {
		t.Run(name, func(t *testing.T) {
			e := validEnv()
			for k, v := range extra {
				e[k] = v
			}
			_, err := Load(env(e))
			if err == nil {
				t.Fatal("expected error")
			}
			if !strings.Contains(err.Error(), name) {
				t.Errorf("error %q does not mention %s", err, name)
			}
		})
	}
}

func TestInvalidDurationReportsOnlyItself(t *testing.T) {
	e := validEnv()
	e["SESSION_ABSOLUTE_TIMEOUT"] = "12hours"
	_, err := Load(env(e))
	if err == nil {
		t.Fatal("expected error")
	}
	if strings.Contains(err.Error(), "must not be shorter") {
		t.Errorf("parse error also reported a misleading comparison: %v", err)
	}
}

func TestSecretsKey(t *testing.T) {
	cfg, err := Load(env(validEnv()))
	if err != nil {
		t.Fatal(err)
	}
	if cfg.RequireSecretsKey() == nil {
		t.Error("missing key not reported")
	}

	const key = "q83vEjRWeJq83vEjRWeJq83vEjRWeJq83vEjRWeJq80="
	e := validEnv()
	e["SECRETS_ENCRYPTION_KEY"] = key
	cfg, err = Load(env(e))
	if err != nil {
		t.Fatalf("Load: %v", err)
	}
	if err := cfg.RequireSecretsKey(); err != nil || len(cfg.SecretsKey) != 32 {
		t.Fatalf("key not loaded: %v (%d bytes)", err, len(cfg.SecretsKey))
	}

	var logs bytes.Buffer
	slog.New(slog.NewJSONHandler(&logs, nil)).Info("config", "key", cfg.SecretsKey, "cfg", cfg)
	raw := string(cfg.SecretsKey)
	asJSON, _ := json.Marshal(cfg.SecretsKey)
	for name, out := range map[string]string{
		"json": string(asJSON),
		"%v":   fmt.Sprintf("%v", cfg), "%+v": fmt.Sprintf("%+v", cfg), "%#v": fmt.Sprintf("%#v", cfg),
		"%x": fmt.Sprintf("%x", cfg.SecretsKey), "%s": fmt.Sprintf("%s", cfg.SecretsKey), "slog": logs.String(),
	} {
		if strings.Contains(out, key) || strings.Contains(out, raw) || strings.Contains(out, fmt.Sprintf("%x", []byte(raw))) {
			t.Errorf("%s exposes the key: %s", name, out)
		}
		if strings.Contains(out, testPassword) {
			t.Errorf("%s exposes the database password: %s", name, out)
		}
	}

	e["SECRETS_ENCRYPTION_KEY"] = "dG9vLXNob3J0"
	if _, err := Load(env(e)); err == nil || !strings.Contains(err.Error(), "SECRETS_ENCRYPTION_KEY") {
		t.Errorf("short key: err = %v", err)
	}
}

func TestUploadsDefaults(t *testing.T) {
	cfg, err := Load(env(validEnv()))
	if err != nil {
		t.Fatalf("Load: %v", err)
	}
	want := Uploads{
		Dir:               "/var/lib/whisker/uploads",
		MaxArchiveBytes:   500 << 20,
		MaxExtractedBytes: 2048 << 20,
		MaxFiles:          100_000,
		MaxPathBytes:      1024,
		MaxPathDepth:      64,
		MaxConcurrent:     4,
		CodeRetention:     30 * 24 * time.Hour,
	}
	if cfg.Uploads != want {
		t.Errorf("Uploads = %+v, want %+v", cfg.Uploads, want)
	}
}

func TestUploadsValues(t *testing.T) {
	u, err := LoadUploads(env(map[string]string{
		"UPLOAD_DIR":              "/data/uploads",
		"UPLOAD_MAX_ARCHIVE_MB":   "10",
		"UPLOAD_MAX_EXTRACTED_MB": "20",
		"UPLOAD_MAX_FILES":        "300",
		"UPLOAD_MAX_PATH_BYTES":   "512",
		"UPLOAD_MAX_PATH_DEPTH":   "16",
		"UPLOAD_MAX_CONCURRENT":   "2",
		"CODE_RETENTION_DAYS":     "7",
	}))
	if err != nil {
		t.Fatalf("LoadUploads: %v", err)
	}
	want := Uploads{Dir: "/data/uploads", MaxArchiveBytes: 10 << 20, MaxExtractedBytes: 20 << 20,
		MaxFiles: 300, MaxPathBytes: 512, MaxPathDepth: 16, MaxConcurrent: 2, CodeRetention: 7 * 24 * time.Hour}
	if u != want {
		t.Errorf("Uploads = %+v, want %+v", u, want)
	}
}

func TestUploadsInvalid(t *testing.T) {
	cases := map[string]string{
		"UPLOAD_DIR":              "relative/path",
		"UPLOAD_MAX_ARCHIVE_MB":   "0",
		"UPLOAD_MAX_EXTRACTED_MB": "lots",
		"UPLOAD_MAX_FILES":        "-1",
		"UPLOAD_MAX_PATH_BYTES":   "8",
		"UPLOAD_MAX_PATH_DEPTH":   "1000",
		"UPLOAD_MAX_CONCURRENT":   "65",
		"CODE_RETENTION_DAYS":     "3651",
	}
	for key, value := range cases {
		t.Run(key, func(t *testing.T) {
			e := validEnv()
			e[key] = value
			_, err := Load(env(e))
			if err == nil {
				t.Fatalf("%s=%q accepted", key, value)
			}
			if !strings.Contains(err.Error(), key) {
				t.Errorf("error %q does not name %s", err, key)
			}
			if strings.Contains(err.Error(), value) {
				t.Errorf("error %q contains the value", err)
			}
		})
	}
	// The sandboxed extractor needs no database settings.
	if _, err := LoadUploads(env(map[string]string{})); err != nil {
		t.Errorf("LoadUploads with defaults only: %v", err)
	}
}

func TestJobsDefaults(t *testing.T) {
	j, err := LoadJobs(env(map[string]string{}))
	if err != nil {
		t.Fatal(err)
	}
	want := Jobs{
		ProxyURL: "http://docker-proxy:2375", UploadsVolume: "whisker_uploads",
		Extract:         Extract{Image: "whisker-backend:local", Timeout: 10 * time.Minute, MemoryBytes: 512 << 20, NanoCPUs: 1e9, Concurrency: 2},
		ScanConcurrency: 2,
		Opengrep: Opengrep{
			Image: "whisker-opengrep:local", Timeout: 30 * time.Minute, MemoryBytes: 2048 << 20, NanoCPUs: 2e9,
			MaxOutputBytes: 32 << 20, FileTimeout: 30 * time.Second, MaxFileBytes: 1 << 20,
		},
		Trivy: Trivy{
			Image: "whisker-trivy:local", Timeout: 15 * time.Minute, MemoryBytes: 2048 << 20, NanoCPUs: 2e9,
			MaxOutputBytes: 32 << 20, DBVolume: "whisker_trivy-db", DBDir: "/var/lib/whisker/trivy-db",
		},
		Zap: Zap{
			Image: "whisker-zap:local", Timeout: 4 * time.Hour, CrawlTimeout: 30 * time.Minute, MemoryBytes: 4096 << 20, NanoCPUs: 2e9,
			MaxOutputBytes: 32 << 20, Concurrency: 1, ScansVolume: "whisker_gateway-scans",
		},
	}
	if j != want {
		t.Fatalf("got %+v", j)
	}
}

func TestJobsInvalid(t *testing.T) {
	cases := map[string]string{
		"DOCKER_PROXY_URL":       "unix:///var/run/docker.sock",
		"UPLOADS_VOLUME":         "../x",
		"EXTRACT_IMAGE":          "bad image",
		"EXTRACT_TIMEOUT":        "3h",
		"EXTRACT_MEMORY_MB":      "7",
		"EXTRACT_CPUS":           "5",
		"EXTRACT_CONCURRENCY":    "100",
		"SCAN_CONCURRENCY":       "17",
		"OPENGREP_IMAGE":         "bad image",
		"OPENGREP_TIMEOUT":       "7h",
		"OPENGREP_MEMORY_MB":     "100",
		"OPENGREP_CPUS":          "9",
		"OPENGREP_MAX_OUTPUT_MB": "65",
		"OPENGREP_FILE_TIMEOUT":  "11m",
		"OPENGREP_MAX_FILE_KB":   "8",
		"TRIVY_IMAGE":            "bad image",
		"TRIVY_TIMEOUT":          "10s",
		"TRIVY_MEMORY_MB":        "100",
		"TRIVY_CPUS":             "9",
		"TRIVY_MAX_OUTPUT_MB":    "65",
		"TRIVY_DB_VOLUME":        "whisker_uploads",
		"TRIVY_DB_DIR":           "db/dir",
		"ZAP_IMAGE":              "bad image",
		"ZAP_TIMEOUT":            "25h",
		"ZAP_CRAWL_TIMEOUT":      "5h",
		"ZAP_MEMORY_MB":          "1024",
		"ZAP_CPUS":               "9",
		"ZAP_MAX_OUTPUT_MB":      "65",
		"ZAP_CONCURRENCY":        "0",
		"GATEWAY_SCANS_VOLUME":   "whisker_trivy-db",
	}
	for key, val := range cases {
		_, err := LoadJobs(env(map[string]string{key: val}))
		if err == nil || !strings.Contains(err.Error(), key) {
			t.Errorf("%s=%q: %v", key, val, err)
		}
		if err != nil && strings.Contains(err.Error(), val) {
			t.Errorf("%s: error echoes the value: %v", key, err)
		}
	}
}

func TestProxyConfig(t *testing.T) {
	if _, err := LoadProxy(env(map[string]string{})); err == nil || !strings.Contains(err.Error(), "DOCKER_PROXY_IMAGES") {
		t.Fatalf("images not required: %v", err)
	}
	p, err := LoadProxy(env(map[string]string{"DOCKER_PROXY_IMAGES": " whisker-backend:local , ghcr.io/x/y@sha256:" + strings.Repeat("a", 64)}))
	if err != nil {
		t.Fatal(err)
	}
	if p.Listen != ":2375" || p.Socket != "/var/run/docker.sock" || p.UploadsVolume != "whisker_uploads" || p.TrivyDBVolume != "whisker_trivy-db" || p.GatewayScansVolume != "whisker_gateway-scans" || len(p.Images) != 2 ||
		p.MaxMemory != 8192<<20 || p.MaxNanoCPUs != 4e9 || p.MaxPids != 1536 || p.MaxLogBytes != 512<<20 {
		t.Fatalf("got %+v", p)
	}
	for key, val := range map[string]string{
		"DOCKER_PROXY_LISTEN":               "2375",
		"DOCKER_PROXY_SOCKET":               "docker.sock",
		"DOCKER_PROXY_UPLOADS_VOLUME":       "/var/lib",
		"DOCKER_PROXY_TRIVY_DB_VOLUME":      "whisker_uploads",
		"DOCKER_PROXY_GATEWAY_SCANS_VOLUME": "whisker_trivy-db",
		"DOCKER_PROXY_MAX_PIDS":             "1",
		"DOCKER_PROXY_IMAGES":               "a b",
	} {
		_, err := LoadProxy(env(map[string]string{"DOCKER_PROXY_IMAGES": "whisker-backend:local", key: val}))
		if err == nil || !strings.Contains(err.Error(), key) {
			t.Errorf("%s=%q: %v", key, val, err)
		}
	}
	if u, err := ProxyHealthURL(":2375"); err != nil || u != "http://127.0.0.1:2375/_ping" {
		t.Fatalf("health url: %q %v", u, err)
	}
}

func TestTrivyDBConfig(t *testing.T) {
	c, err := LoadTrivyDB(env(map[string]string{}))
	if err != nil || c.Dir != "/var/lib/whisker/trivy-db" || c.CheckInterval != 6*time.Hour || len(c.Repositories) != 0 {
		t.Fatalf("defaults: %+v, %v", c, err)
	}
	c, err = LoadTrivyDB(env(map[string]string{"TRIVY_DB_REPOSITORY": "mirror.example/trivy-db:2, ghcr.io/x/db:2", "TRIVY_DB_CHECK_INTERVAL": "1h"}))
	if err != nil || len(c.Repositories) != 2 || c.Repositories[1] != "ghcr.io/x/db:2" || c.CheckInterval != time.Hour {
		t.Fatalf("got %+v, %v", c, err)
	}
	for key, val := range map[string]string{
		"TRIVY_DB_REPOSITORY": "https://mirror.example/db", "TRIVY_DB_CHECK_INTERVAL": "1s", "TRIVY_DB_DIR": "db", "LOG_LEVEL": "loud",
	} {
		if _, err := LoadTrivyDB(env(map[string]string{key: val})); err == nil || !strings.Contains(err.Error(), key) {
			t.Errorf("%s=%q: %v", key, val, err)
		}
	}
}

func TestSourceURL(t *testing.T) {
	const bad = "invalid"
	for raw, want := range map[string]string{
		"":                                       "",
		" ":                                      "",
		" https://git.example.com/fork/tree/v1 ": "https://git.example.com/fork/tree/v1",
		"HTTP://git.example.com:8080":            "http://git.example.com:8080",
		"git.example.com/fork":                   bad,
		"javascript:alert(1)":                    bad,
		"javascript://git.example.com/%0aalert(1)": bad,
		"ftp://git.example.com/fork":               bad,
		"//git.example.com/fork":                   bad,
		"https:///fork":                            bad,
		"https://:443/fork":                        bad,
		"https://user:hunter2@git.example.com":     bad,
		"https://git.example.com/\nfork":           bad,
	} {
		e := validEnv()
		e["SOURCE_URL"] = raw
		cfg, err := Load(env(e))
		if want == bad {
			if err == nil || !strings.Contains(err.Error(), "SOURCE_URL") || strings.Contains(err.Error(), "hunter2") {
				t.Errorf("%q: %v", raw, err)
			}
		} else if err != nil || cfg.SourceURL != want {
			t.Errorf("%q: %q, %v", raw, cfg.SourceURL, err)
		}
	}
}
