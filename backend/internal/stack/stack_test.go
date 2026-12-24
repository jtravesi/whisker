package stack

import (
	"net/netip"
	"os"
	"path/filepath"
	"reflect"
	"testing"
	"time"
)

func TestWriteAndRead(t *testing.T) {
	file := filepath.Join(t.TempDir(), "stack.json")
	now := time.Date(2026, 12, 24, 10, 0, 0, 0, time.UTC)
	if _, err := Read(file, now); !os.IsNotExist(err) {
		t.Fatalf("missing file: %v", err)
	}
	want := Info{Networks: []netip.Prefix{netip.MustParsePrefix("172.18.0.0/16"), netip.MustParsePrefix("fd00:1::/64")}, Ports: []uint16{8080}, WrittenAt: now}
	for range 2 { // the second one replaces the first
		if err := Write(file, want); err != nil {
			t.Fatal(err)
		}
	}
	if got, err := Read(file, now.Add(maxAge)); err != nil || !reflect.DeepEqual(got, want) {
		t.Errorf("read = %+v, %v", got, err)
	}
	if _, err := Read(file, now.Add(maxAge+time.Second)); err == nil {
		t.Error("an old file was accepted")
	}
	if info, err := os.Stat(file); err != nil || info.Mode().Perm() != 0o644 {
		t.Errorf("mode = %v, %v", info, err)
	}
	if left, _ := os.ReadDir(filepath.Dir(file)); len(left) != 1 {
		t.Errorf("files left: %v", left)
	}
}

func TestReadRefusesABrokenFile(t *testing.T) {
	file := filepath.Join(t.TempDir(), "stack.json")
	now := time.Now()
	for _, s := range []string{
		``, `{"networks":["172.18.0.0/16"`, `{}`, `{"networks":[],"written_at":"2999-01-01T00:00:00Z"}`,
		`{"networks":["172.18.0.0"],"written_at":"2999-01-01T00:00:00Z"}`,
		`{"networks":[""],"written_at":"2999-01-01T00:00:00Z"}`,
		`{"networks":["172.18.0.0/16"]}`,
	} {
		if err := os.WriteFile(file, []byte(s), 0o600); err != nil {
			t.Fatal(err)
		}
		if got, err := Read(file, now); err == nil {
			t.Errorf("%q was read as %+v", s, got)
		}
	}
}
