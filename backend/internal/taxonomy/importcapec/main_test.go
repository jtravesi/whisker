package main

import (
	"strings"
	"testing"

	"github.com/jtravesi/whisker/backend/internal/taxonomy"
)

const capecXML = `<Attack_Pattern_Catalog Version="3.9"><Attack_Patterns>
<Attack_Pattern ID="7" Name="Blind &amp; quiet" Abstraction="Detailed" Status="Draft"/>
<Attack_Pattern ID="66" Name="Standard one" Abstraction="Standard" Status="Draft"/>
<Attack_Pattern ID="5" Name="Old" Abstraction="Standard" Status="Deprecated"/>
<Attack_Pattern ID="9" Name="Unrelated" Abstraction="Meta" Status="Draft"/>
</Attack_Patterns></Attack_Pattern_Catalog>`

func cweXML(related string) string {
	return `<Weakness_Catalog Version="5.1"><Weaknesses>
<Weakness ID="89" Name="SQL"><Related_Attack_Patterns>` + related + `</Related_Attack_Patterns></Weakness>
<Weakness ID="20" Name="Input"/></Weaknesses>
<Categories><Category ID="16" Name="Configuration"/></Categories></Weakness_Catalog>`
}

func TestBuild(t *testing.T) {
	related := `<Related_Attack_Pattern CAPEC_ID="66"/><Related_Attack_Pattern CAPEC_ID="5"/>` +
		`<Related_Attack_Pattern CAPEC_ID="7"/><Related_Attack_Pattern CAPEC_ID="66"/>`
	table, err := build(strings.NewReader(cweXML(related)), strings.NewReader(capecXML))
	if err != nil {
		t.Fatal(err)
	}
	data, err := encode(table)
	if err != nil {
		t.Fatal(err)
	}
	const want = `{
  "source": "MITRE CWE 5.1 and CAPEC 3.9",
  "cwe": [
    {"id":16,"name":"Configuration"},
    {"id":20,"name":"Input"},
    {"id":89,"name":"SQL","capec":[7,66]}
  ],
  "capec": [
    {"id":7,"name":"Blind & quiet","level":"Detailed"},
    {"id":66,"name":"Standard one","level":"Standard"}
  ]
}
`
	if string(data) != want {
		t.Errorf("got %s", data)
	}
	if _, err := taxonomy.ParseWeaknesses(data); err != nil {
		t.Error(err)
	}
}

func TestBuildRejects(t *testing.T) {
	for name, in := range map[string][2]string{
		"pattern not in the catalogue": {cweXML(`<Related_Attack_Pattern CAPEC_ID="1234"/>`), capecXML},
		"no CWE version":               {`<Weakness_Catalog/>`, capecXML},
		"no CAPEC version":             {cweXML(""), `<Attack_Pattern_Catalog/>`},
		"broken":                       {cweXML("")[:80], capecXML},
	} {
		if _, err := build(strings.NewReader(in[0]), strings.NewReader(in[1])); err == nil {
			t.Errorf("%s: accepted", name)
		}
	}
}
