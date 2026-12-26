// Package codelines runs Opengrep in a scan job and completes its output
// (F-004). It adds what the rules that follow values find, which run apart,
// the lines of code around each result, because Opengrep only gives those that
// matched, and the routes that the code declares. Run does it inside the job, the only place where
// uploaded code is read (SEC-13); the adapter reads what it wrote with Split,
// ReadFlows and Read.
//
// Each goes in one JSON line after Opengrep's output, which stays as it was.
// Without them the results of the first run are still good.
package codelines

import (
	"bytes"
	"encoding/json"
	"errors"
	"fmt"
	"strings"
	"unicode/utf8"

	"github.com/jtravesi/whisker/backend/internal/opengrep/routes"
)

const (
	// Lines is how many are kept at each side of a result.
	Lines = 5
	// MaxLine is the most bytes of a line, with the mark of a cut one.
	MaxLine = 400
	// cutMark ends a line that was longer.
	cutMark = "…"
)

// prefix starts the line of this package. Opengrep's output cannot have a
// line like it: its strings escape their line breaks.
var prefix = []byte(`{"context":[`)

const suffix = "]}\n"

// Around is the code around one result.
type Around struct {
	// Result is its position in Opengrep's list.
	Result int `json:"r"`
	// Before and After hold whole lines, each with a line break at its end.
	Before string `json:"b"`
	After  string `json:"a"`
}

// Parts are Opengrep's output and the lines that Run added to it. Each of
// these is nil if it is not there.
type Parts struct {
	Tool []byte
	// Flows are the rules that follow values, Around the code around the
	// results, and Routes those of the code.
	Flows, Around, Routes []byte
}

// Split separates them.
func Split(out []byte) Parts {
	var p Parts
	p.Tool, p.Routes = last(out, routes.Prefix)
	p.Tool, p.Around = last(p.Tool, prefix)
	p.Tool, p.Flows = last(p.Tool, flowsPrefix)
	return p
}

// last separates the last line if it starts with prefix.
func last(out, prefix []byte) (rest, line []byte) {
	body := bytes.TrimSuffix(out, []byte("\n"))
	i := bytes.LastIndexByte(body, '\n')
	if i < 0 || !bytes.HasPrefix(body[i+1:], prefix) {
		return out, nil
	}
	return body[:i], body[i+1:]
}

// Read reads the line with the code around the results, of at most limit results. It is as
// untrusted as the rest of the output (SEC-15).
func Read(added []byte, limit int) (map[int]Around, error) {
	// One by one, so that a hostile list cannot take many times its size.
	dec := json.NewDecoder(bytes.NewReader(added[len(prefix)-1:]))
	if _, err := dec.Token(); err != nil {
		return nil, err
	}
	all := map[int]Around{}
	for dec.More() {
		if len(all) == limit {
			return nil, errors.New("too many results")
		}
		var a Around
		if err := dec.Decode(&a); err != nil {
			return nil, err
		}
		if _, ok := all[a.Result]; ok || a.Result < 0 || a.Result >= limit {
			return nil, fmt.Errorf("bad result %d", a.Result)
		}
		all[a.Result] = a
	}
	if _, err := dec.Token(); err != nil {
		return nil, err
	}
	return all, nil
}

// Clean returns the lines of one side as they can be stored: at most Lines,
// each cut at MaxLine bytes, of valid UTF-8 without NUL characters. They stay
// plain text: the UI escapes them (SEC-16).
func Clean(side string) []string {
	lines := []string{}
	for line := range strings.SplitSeq(strings.TrimSuffix(side, "\n"), "\n") {
		if side == "" || len(lines) == Lines {
			break
		}
		lines = append(lines, Cut(line))
	}
	return lines
}

// Cut returns one line as valid UTF-8 without NUL characters, and at most
// MaxLine bytes long.
func Cut(line string) string {
	line = strings.TrimSuffix(line, "\r")
	long := len(line) > MaxLine
	if long {
		line = line[:MaxLine]
	}
	line = strings.ReplaceAll(strings.ToValidUTF8(line, "\uFFFD"), "\x00", "")
	if !long && len(line) <= MaxLine {
		return line
	}
	end := min(len(line), MaxLine-len(cutMark))
	for end > 0 && end < len(line) && !utf8.RuneStart(line[end]) {
		end--
	}
	return line[:end] + cutMark
}
