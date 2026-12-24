// Package vulns groups findings into vulnerabilities (F-011): what makes
// two findings the same issue, and how a finished job changes the
// project's vulnerabilities.
package vulns

import (
	"cmp"
	"crypto/sha256"
	"encoding/binary"
	"slices"
	"strings"
	"unicode"

	"github.com/jtravesi/whisker/backend/internal/scope"
)

// FingerprintVersion identifies the method of Fingerprints. Changing what
// goes into a fingerprint needs a new version and a migration that
// recomputes the stored ones: otherwise every vulnerability would look new
// and lose its triage.
const FingerprintVersion = 1

// Finding categories, as the findings table has them.
const (
	sast    = "sast"
	sca     = "sca"
	secrets = "secrets"
	dast    = "dast"
)

// Item is what a finding's fingerprint is made of. Line and Col only order
// identical matches: they are never part of it. There is no field for a
// secret's value, which no finding has (SEC-42).
type Item struct {
	Category string
	RuleID   string
	// File is relative to the code root.
	File      string
	Line, Col int
	// Snippet is the matched code, for code findings.
	Snippet string
	// Ecosystem, Package and InstalledVersion are for dependencies.
	Ecosystem, Package, InstalledVersion string
	SecretType                           string
	// Target, Host (with its port), Method, Path (decoded) and Param are for
	// dynamic scans. Passive: the rule only reads responses, and what it
	// finds is one issue for the whole host.
	Target, Host, Method, Path, Param string
	Passive                           bool
}

// Fingerprints returns the fingerprint of each of a job's findings. They
// must be all of the job's: identical matches in a file are told apart by
// their order. root is the archive's top-level folder, or empty.
func Fingerprints(root string, items []Item) [][]byte {
	keys := make([]string, len(items))
	order := make([]int, len(items))
	for i, it := range items {
		keys[i], order[i] = key(root, it), i
	}
	slices.SortStableFunc(order, func(a, b int) int {
		return cmp.Or(
			strings.Compare(keys[a], keys[b]),
			cmp.Compare(items[a].Line, items[b].Line),
			cmp.Compare(items[a].Col, items[b].Col),
		)
	})
	out := make([][]byte, len(items))
	n := 0
	for i, at := range order {
		if i > 0 && keys[at] == keys[order[i-1]] {
			n++
		} else {
			n = 0
		}
		position := n
		if c := items[at].Category; c == sca || c == dast {
			// The vulnerabilities of one package are one, and so is what a
			// rule finds twice in the same place.
			position = 0
		}
		sum := sha256.Sum256(binary.AppendUvarint([]byte(keys[at]), uint64(position))) //nolint:gosec // never negative
		out[at] = sum[:]
	}
	return out
}

// key encodes the fields that make two findings the same. Each is prefixed
// with its length, so no two lists of fields give the same key.
func key(root string, it Item) string {
	fields := []string{it.Category, TrimRoot(root, it.File)}
	switch it.Category {
	case sast:
		fields = append(fields, it.RuleID, CodeKey(it.Snippet))
	case sca:
		fields = append(fields, it.Ecosystem, it.Package, it.InstalledVersion)
	case secrets:
		fields = append(fields, it.SecretType)
	case dast:
		fields = append(fields, it.Target, it.RuleID, it.Host, it.Param)
		if !it.Passive {
			fields = append(fields, it.Method, scope.PathTemplate(it.Path))
		}
	}
	b := []byte{FingerprintVersion}
	for _, f := range fields {
		b = binary.AppendUvarint(b, uint64(len(f)))
		b = append(b, f...)
	}
	// Hashed so that the keys of a job's findings stay small.
	sum := sha256.Sum256(b)
	return string(sum[:])
}

// TrimRoot returns file without the archive's top-level folder.
func TrimRoot(root, file string) string {
	if root == "" {
		return file
	}
	return strings.TrimPrefix(file, root+"/")
}

// maxCodeKey bounds the matched code in a fingerprint. Snippets are cut at
// 2 KiB with their indentation: using less than that keeps where they were
// cut, which depends on the indentation, out of the fingerprint.
const maxCodeKey = 1024

// CodeKey returns the part of a snippet that a fingerprint uses: its first
// bytes without whitespace.
func CodeKey(s string) string {
	s = strings.Map(func(r rune) rune {
		if unicode.IsSpace(r) {
			return -1
		}
		return r
	}, s)
	return s[:min(len(s), maxCodeKey)]
}
