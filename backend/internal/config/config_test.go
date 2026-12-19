package config

import (
	"bytes"
	"fmt"
	"log/slog"
	"strings"
	"testing"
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
	for key, value := range cases {
		t.Run(key, func(t *testing.T) {
			e := validEnv()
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
