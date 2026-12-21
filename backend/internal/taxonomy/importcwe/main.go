// Command importcwe builds taxonomy/owasp-top10-2025.json from MITRE's CWE
// catalogue (the cwec_vX.Y.xml file in https://cwe.mitre.org/data/xml/cwec_latest.xml.zip):
// the members of view 1450's ten "OWASP Top Ten 2025 Category" groupings.
// encoding/xml never resolves external entities. Run it by hand when MITRE
// publishes a new CWE version (see taxonomy/README.md).
//
//	go run ./internal/taxonomy/importcwe cwec_v5.1.xml > ../taxonomy/owasp-top10-2025.json
package main

import (
	"bytes"
	"encoding/json"
	"encoding/xml"
	"errors"
	"fmt"
	"io"
	"os"
	"regexp"
	"slices"

	"github.com/jtravesi/whisker/backend/internal/taxonomy"
)

type member struct {
	CWEID  int    `xml:"CWE_ID,attr"`
	ViewID string `xml:"View_ID,attr"`
}

type entry struct {
	Name    string   `xml:"Name,attr"`
	Members []member `xml:"Relationships>Has_Member"`
}

var categoryName = regexp.MustCompile(`^OWASP Top Ten 2025 Category (A[0-9]{2}:2025) - (.+)$`)

func main() {
	if err := run(os.Args[1:], os.Stdout); err != nil {
		fmt.Fprintln(os.Stderr, "importcwe:", err)
		os.Exit(1)
	}
}

// maxXML bounds the catalogue read (CWE 5.1 is about 16 MiB).
const maxXML = 256 << 20

func run(args []string, out io.Writer) error {
	if len(args) != 1 {
		return errors.New("usage: importcwe cwec_vX.Y.xml")
	}
	f, err := os.Open(args[0]) //nolint:gosec // G703: the maintainer names the file to import
	if err != nil {
		return err
	}
	defer func() { _ = f.Close() }()
	t, err := parse(io.LimitReader(f, maxXML))
	if err != nil {
		return err
	}
	var buf bytes.Buffer
	enc := json.NewEncoder(&buf)
	enc.SetEscapeHTML(false)
	enc.SetIndent("", "  ")
	if err := enc.Encode(t); err != nil {
		return err
	}
	if _, err := taxonomy.ParseOWASP(buf.Bytes()); err != nil {
		return err
	}
	_, err = out.Write(buf.Bytes())
	return err
}

func parse(r io.Reader) (*taxonomy.OWASP, error) {
	// encoding/xml resolves no external entities or DTDs (SEC-15).
	dec := xml.NewDecoder(r) //nolint:gosec // G709: tokens only, no entity expansion
	version := ""
	var cats []taxonomy.Category
	for {
		tok, err := dec.Token()
		if errors.Is(err, io.EOF) {
			break
		}
		if err != nil {
			return nil, err
		}
		se, ok := tok.(xml.StartElement)
		if !ok {
			continue
		}
		switch se.Name.Local {
		case "Weakness_Catalog":
			for _, a := range se.Attr {
				if a.Name.Local == "Version" {
					version = a.Value
				}
			}
		case "Grouping", "Category":
			var e entry
			if err := dec.DecodeElement(&e, &se); err != nil {
				return nil, err
			}
			m := categoryName.FindStringSubmatch(e.Name)
			if m == nil {
				continue
			}
			c := taxonomy.Category{ID: m[1], Name: m[2], CWE: []int{}}
			for _, mb := range e.Members {
				if mb.ViewID == "1450" && !slices.Contains(c.CWE, mb.CWEID) {
					c.CWE = append(c.CWE, mb.CWEID)
				}
			}
			slices.Sort(c.CWE)
			cats = append(cats, c)
		}
	}
	if version == "" {
		return nil, errors.New("no catalogue version")
	}
	slices.SortFunc(cats, func(a, b taxonomy.Category) int {
		switch {
		case a.ID < b.ID:
			return -1
		case a.ID > b.ID:
			return 1
		}
		return 0
	})
	return &taxonomy.OWASP{
		Source:     fmt.Sprintf("MITRE CWE %s, view 1450 (Weaknesses in the OWASP Top Ten (2025))", version),
		Categories: cats,
	}, nil
}
