// Package codelines adds the lines of code around each result to Opengrep's
// output (F-004), which only has the lines that matched. Run does it inside
// the scan job, the only place where uploaded code is read (SEC-13); the
// adapter reads what it wrote with Split and Read.
//
// The lines go in one JSON line after Opengrep's output, which stays as it
// was. They are an extra: without them the results are still good.
package codelines

import (
	"bytes"
	"encoding/json"
	"errors"
	"fmt"
	"strings"
	"unicode/utf8"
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

// Split separates Opengrep's output from the line that Run added, which is
// nil if there is none.
func Split(out []byte) (tool, added []byte) {
	body := bytes.TrimSuffix(out, []byte("\n"))
	i := bytes.LastIndexByte(body, '\n')
	if i < 0 || !bytes.HasPrefix(body[i+1:], prefix) {
		return out, nil
	}
	return body[:i], body[i+1:]
}

// Read reads the line that Run added, of at most limit results. It is as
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
		lines = append(lines, cut(line))
	}
	return lines
}

func cut(line string) string {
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
