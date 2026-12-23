// Command importcapec builds taxonomy/cwe-capec.json from MITRE's CWE and
// CAPEC catalogues: the name of every CWE and the attack patterns the CWE
// catalogue relates to it, without the deprecated ones. encoding/xml never
// resolves external entities. Run it by hand when MITRE publishes a new
// version of either (see taxonomy/README.md).
//
//	go run ./internal/taxonomy/importcapec cwec_v5.1.xml capec_v3.9.xml > ../taxonomy/cwe-capec.json
package main

import (
	"bytes"
	"encoding/json"
	"encoding/xml"
	"errors"
	"fmt"
	"io"
	"os"
	"slices"

	"github.com/jtravesi/whisker/backend/internal/taxonomy"
)

// maxXML bounds each catalogue read (CWE 5.1 is about 19 MB).
const maxXML = 256 << 20

type weakness struct {
	ID      int    `xml:"ID,attr"`
	Name    string `xml:"Name,attr"`
	Related []struct {
		ID int `xml:"CAPEC_ID,attr"`
	} `xml:"Related_Attack_Patterns>Related_Attack_Pattern"`
}

type pattern struct {
	ID     int    `xml:"ID,attr"`
	Name   string `xml:"Name,attr"`
	Level  string `xml:"Abstraction,attr"`
	Status string `xml:"Status,attr"`
}

func main() {
	if err := run(os.Args[1:], os.Stdout); err != nil {
		fmt.Fprintln(os.Stderr, "importcapec:", err)
		os.Exit(1)
	}
}

func run(args []string, out io.Writer) error {
	if len(args) != 2 {
		return errors.New("usage: importcapec cwec_vX.Y.xml capec_vX.Y.xml")
	}
	var files [2]io.Reader
	for i, name := range args {
		f, err := os.Open(name) //nolint:gosec // G703: the maintainer names the files to import
		if err != nil {
			return err
		}
		defer func() { _ = f.Close() }()
		files[i] = io.LimitReader(f, maxXML)
	}
	t, err := build(files[0], files[1])
	if err != nil {
		return err
	}
	data, err := encode(t)
	if err != nil {
		return err
	}
	if _, err := taxonomy.ParseWeaknesses(data); err != nil {
		return err
	}
	_, err = out.Write(data)
	return err
}

// each decodes the elements of a catalogue with one of the names, and
// returns the version of the catalogue.
func each(r io.Reader, names []string, fn func(dec *xml.Decoder, se *xml.StartElement) error) (string, error) {
	// encoding/xml resolves no external entities or DTDs (SEC-15).
	dec := xml.NewDecoder(r) //nolint:gosec // G709: tokens only, no entity expansion
	version := ""
	for {
		tok, err := dec.Token()
		if errors.Is(err, io.EOF) {
			break
		}
		if err != nil {
			return "", err
		}
		se, ok := tok.(xml.StartElement)
		if !ok {
			continue
		}
		if se.Name.Local == "Weakness_Catalog" || se.Name.Local == "Attack_Pattern_Catalog" {
			for _, a := range se.Attr {
				if a.Name.Local == "Version" {
					version = a.Value
				}
			}
		}
		if slices.Contains(names, se.Name.Local) {
			if err := fn(dec, &se); err != nil {
				return "", err
			}
		}
	}
	if version == "" {
		return "", errors.New("no catalogue version")
	}
	return version, nil
}

func build(cwe, capec io.Reader) (*taxonomy.Weaknesses, error) {
	patterns := map[int]pattern{}
	capecVersion, err := each(capec, []string{"Attack_Pattern"}, func(dec *xml.Decoder, se *xml.StartElement) error {
		var p pattern
		if err := dec.DecodeElement(&p, se); err != nil {
			return err
		}
		patterns[p.ID] = p
		return nil
	})
	if err != nil {
		return nil, fmt.Errorf("CAPEC: %w", err)
	}
	t := &taxonomy.Weaknesses{}
	used := map[int]bool{}
	// Some CVEs name a category instead of a weakness: it has only a name.
	cweVersion, err := each(cwe, []string{"Weakness", "Category", "Grouping"}, func(dec *xml.Decoder, se *xml.StartElement) error {
		var w weakness
		if err := dec.DecodeElement(&w, se); err != nil {
			return err
		}
		e := taxonomy.Weakness{ID: w.ID, Name: w.Name}
		for _, r := range w.Related {
			p, ok := patterns[r.ID]
			if !ok {
				return fmt.Errorf("CWE-%d has CAPEC-%d, which is not in the CAPEC catalogue", w.ID, r.ID)
			}
			if p.Status == "Deprecated" || slices.Contains(e.CAPEC, p.ID) {
				continue
			}
			e.CAPEC = append(e.CAPEC, p.ID)
			if !used[p.ID] {
				used[p.ID] = true
				t.CAPEC = append(t.CAPEC, taxonomy.AttackPattern{ID: p.ID, Name: p.Name, Level: p.Level})
			}
		}
		slices.Sort(e.CAPEC)
		t.CWE = append(t.CWE, e)
		return nil
	})
	if err != nil {
		return nil, fmt.Errorf("CWE: %w", err)
	}
	slices.SortFunc(t.CWE, func(a, b taxonomy.Weakness) int { return a.ID - b.ID })
	slices.SortFunc(t.CAPEC, func(a, b taxonomy.AttackPattern) int { return a.ID - b.ID })
	t.Source = fmt.Sprintf("MITRE CWE %s and CAPEC %s", cweVersion, capecVersion)
	return t, nil
}

// encode writes one entry per line, so that a new version gives a diff
// people can read.
func encode(t *taxonomy.Weaknesses) ([]byte, error) {
	var buf bytes.Buffer
	enc := json.NewEncoder(&buf)
	enc.SetEscapeHTML(false)
	var err error
	line := func(before string, v any, after string) {
		buf.WriteString(before)
		if e := enc.Encode(v); e != nil && err == nil {
			err = e
		}
		buf.Truncate(buf.Len() - 1) // the encoder's line end
		buf.WriteString(after)
	}
	comma := func(i, n int) string {
		if i == n-1 {
			return "\n"
		}
		return ",\n"
	}
	line("{\n  \"source\": ", t.Source, ",\n  \"cwe\": [\n")
	for i, w := range t.CWE {
		line("    ", w, comma(i, len(t.CWE)))
	}
	buf.WriteString("  ],\n  \"capec\": [\n")
	for i, p := range t.CAPEC {
		line("    ", p, comma(i, len(t.CAPEC)))
	}
	buf.WriteString("  ]\n}\n")
	return buf.Bytes(), err
}
