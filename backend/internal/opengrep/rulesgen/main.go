// Command rulesgen checks the project's rule packs and writes their
// metadata for the worker to embed. `make gen` runs it; `make check` fails
// when its output is out of date.
package main

import (
	"bytes"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"os"

	"github.com/jtravesi/whisker/backend/internal/opengrep/rulepack"
	"github.com/jtravesi/whisker/backend/internal/taxonomy"
)

func main() {
	if err := run(os.Args[1:]); err != nil {
		fmt.Fprintln(os.Stderr, "rulesgen:", err)
		os.Exit(1)
	}
}

func run(args []string) error {
	fl := flag.NewFlagSet("rulesgen", flag.ContinueOnError)
	rules := fl.String("rules", "", "rules root")
	owaspFile := fl.String("owasp", "", "OWASP Top 10:2025 table")
	out := fl.String("out", "", "output file")
	if err := fl.Parse(args); err != nil {
		return err
	}
	if *rules == "" || *owaspFile == "" || *out == "" {
		return errors.New("-rules, -owasp and -out are required")
	}
	data, err := os.ReadFile(*owaspFile)
	if err != nil {
		return err
	}
	owasp, err := taxonomy.ParseOWASP(data)
	if err != nil {
		return err
	}
	rs, err := rulepack.Build(os.DirFS(*rules), owasp)
	if err != nil {
		return err
	}
	var buf bytes.Buffer
	enc := json.NewEncoder(&buf)
	enc.SetEscapeHTML(false)
	enc.SetIndent("", "  ")
	if err := enc.Encode(map[string]any{"rules": rs}); err != nil {
		return err
	}
	return os.WriteFile(*out, buf.Bytes(), 0o644) //nolint:gosec // generated source, committed
}
