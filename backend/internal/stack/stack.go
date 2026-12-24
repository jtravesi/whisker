// Package stack passes on what belongs to this whisker stack on its Docker
// host: its networks and the ports it is published on, which no scan may
// reach (SEC-02). Only docker-proxy can see them. It writes them to a file
// in a volume that the scope-gateway mounts read-only, so neither has to
// reach the other.
package stack

import (
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/netip"
	"os"
	"path/filepath"
	"time"
)

// File is where docker-proxy writes it, in the shared volume.
const File = "/run/whisker-stack/stack.json"

const (
	// Every is how often docker-proxy writes it again.
	Every = time.Minute
	// maxAge: an older file may be of a stack that has changed since.
	maxAge  = 10 * Every
	maxFile = 1 << 20
)

// Info is what belongs to the stack.
type Info struct {
	Networks []netip.Prefix `json:"networks"`
	// Ports published on the computer.
	Ports     []uint16  `json:"ports"`
	WrittenAt time.Time `json:"written_at"`
}

// Write replaces the file at once, so that nobody reads half of it.
func Write(file string, info Info) error {
	b, err := json.Marshal(info)
	if err != nil {
		return err
	}
	f, err := os.CreateTemp(filepath.Dir(file), ".stack-*")
	if err != nil {
		return err
	}
	defer func() { _ = os.Remove(f.Name()) }()
	_, err = f.Write(b)
	// The gateway runs as another user.
	err = errors.Join(err, f.Chmod(0o644), f.Close())
	if err != nil {
		return err
	}
	return os.Rename(f.Name(), file)
}

// Read returns what the file says. It fails if it is missing, broken, old
// or without networks: a stack always has some.
func Read(file string, now time.Time) (Info, error) {
	f, err := os.Open(file) //nolint:gosec // G304: a fixed path
	if err != nil {
		return Info{}, err
	}
	defer func() { _ = f.Close() }()
	var info Info
	if err := json.NewDecoder(io.LimitReader(f, maxFile)).Decode(&info); err != nil {
		return Info{}, fmt.Errorf("stack file: %w", err)
	}
	if age := now.Sub(info.WrittenAt); age > maxAge {
		return Info{}, fmt.Errorf("stack file: written %s ago", age.Round(time.Second))
	}
	if len(info.Networks) == 0 {
		return Info{}, errors.New("stack file: no networks")
	}
	for _, n := range info.Networks {
		if !n.IsValid() {
			return Info{}, errors.New("stack file: invalid network")
		}
	}
	return info, nil
}
