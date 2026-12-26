package routes

import (
	"bytes"
	"reflect"
	"strings"
	"testing"
)

func TestLine(t *testing.T) {
	f := in(map[string]string{"a.js": express + "app.get('/<b>', " + handler + ")\napp.use('/x/:id', require('x'))"})
	f.Partial = true
	line, err := f.Encode(1 << 20)
	if err != nil {
		t.Fatal(err)
	}
	if !bytes.HasPrefix(line, Prefix) || bytes.Count(line, []byte("\n")) != 1 || !bytes.HasSuffix(line, []byte("}\n")) {
		t.Fatalf("%s", line)
	}
	if got, err := Read(line); err != nil || len(got.Routes) != 2 || !reflect.DeepEqual(got, f) {
		t.Fatalf("got %+v, %v", got, err)
	}
	empty, err := Found{}.Encode(100)
	if err != nil {
		t.Fatal(err)
	}
	if got, err := Read(empty); err != nil || got.Total != 0 || len(got.Routes) != 0 {
		t.Fatalf("empty: %+v, %v", got, err)
	}
	if line, err := f.Encode(len(empty) - 5); line != nil || err != nil {
		t.Fatalf("without room: %s, %v", line, err)
	}
	for name, bad := range map[string]string{
		"cut":             `{"routes":[{"m":"GET"}`,
		"no totals":       `{"routes":[]}`,
		"no resolved":     `{"routes":[],"total":1}`,
		"few":             `{"routes":[{"m":"GET"}],"total":0,"resolved":0}`,
		"negative":        `{"routes":[],"total":1,"resolved":-1}`,
		"more than all":   `{"routes":[],"total":1,"resolved":2}`,
		"something else":  `{"routes":[],"total":1,"resolved":1,"x":[[[[]]]]}`,
		"not a list":      `{"routes":{"a":1},"total":1,"resolved":1}`,
		"not routes":      `{"routes":["a"],"total":1,"resolved":1}`,
		"too many routes": `{"routes":[` + strings.Repeat("{},", MaxRoutes) + `{}],"total":9999,"resolved":1}`,
	} {
		if got, err := Read([]byte(bad)); err == nil {
			t.Errorf("%s: %+v", name, got)
		}
	}
}
