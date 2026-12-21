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
	}))
	if err != nil {
		t.Fatalf("LoadUploads: %v", err)
	}
	want := Uploads{Dir: "/data/uploads", MaxArchiveBytes: 10 << 20, MaxExtractedBytes: 20 << 20,
		MaxFiles: 300, MaxPathBytes: 512, MaxPathDepth: 16, MaxConcurrent: 2}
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
