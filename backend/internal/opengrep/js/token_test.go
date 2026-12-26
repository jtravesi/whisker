package js

import (
	"strings"
	"testing"
)

func TestTokenize(t *testing.T) {
	src := "a.b /* x */ = 'c\\'d' // e\n" + "`f ${g({h: `i${j}`})} \\` k` / 2; x = /['\"/]\\//g.test(l) ? <p>Don't</p> : ñ"
	var got []string
	for _, x := range Tokenize([]byte(src)) {
		s := x.Text
		if x.Kind == Text {
			s = "'" + s + "'"
		}
		if x.Kind == Pattern {
			s = "REGEX"
		}
		if x.First {
			s = "|" + s
		}
		got = append(got, s)
	}
	want := "|a . b = 'c\\'d' |` ${ g ( { h : ` ${ j } ` } ) } ` / 2 ; x = REGEX g . test ( l ) ? < p > Don ' t < / p > : ñ"
	if s := strings.Join(got, " "); s != want {
		t.Fatalf("got  %s\nwant %s", s, want)
	}
}
