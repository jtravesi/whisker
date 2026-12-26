// Package js reads JavaScript and TypeScript just enough to follow names in it
// (F-004). It runs inside the scan job, on code of whoever uploads it.
package js

import (
	"bytes"
	"slices"
	"unicode/utf8"
)

// Token is a piece of JavaScript or TypeScript. This is not a parser: it only
// knows enough to tell code from the text of strings and comments. What it
// takes wrong leaves a parameter without a name, and nothing else.
type Token struct {
	Kind byte // one of the constants below
	// Text of a string is what is between its quotes, as written.
	Text string
	// Start and End are its place in the file, in bytes.
	Start, End int
	// First says that it is the first one of its line.
	First bool
}

const (
	Word    = 'w' // names, keywords and numbers
	Text    = 't' // strings
	Mark    = 'm' // the rest, such as "." or "=>"
	Pattern = 'r' // regular expressions
)

// Is says whether it is one of some marks.
func (t Token) Is(marks ...string) bool { return t.Kind == Mark && slices.Contains(marks, t.Text) }

// marks of more than one character, the longest ones first.
var marks = []string{
	">>>=", "...", "===", "!==", "**=", "<<=", ">>=", ">>>", "&&=", "||=", "??=",
	"=>", "==", "!=", "<=", ">=", "&&", "||", "??", "?.", "++", "--", "+=", "-=", "*=", "/=", "%=", "&=", "|=", "^=", "**", "<<", ">>",
}

// Tokenize splits code. The code of a template, between "${" and "}", is split
// too, and the marks "`" around it keep it apart from the rest.
func Tokenize(src []byte) Code {
	var out Code
	all := string(src) // what the tokens have is part of it
	// depth of the braces of each template that is open, to know which one
	// ends its code.
	var templates []int
	line := true
	// unclosed is where the line ends, for what does not close in it: without
	// this, a long line full of them would be read again from each one.
	unclosed := map[byte]int{}
	put := func(kind byte, s string, start, end int) {
		out = append(out, Token{Kind: kind, Text: s, Start: start, End: end, First: line})
		line = false
	}
	// template goes on with the text of a template, from i.
	template := func(i int) int {
		for i < len(src) {
			switch {
			case src[i] == '\\':
				i++
			case src[i] == '`':
				put(Mark, "`", i, i+1)
				return i + 1
			case src[i] == '$' && i+1 < len(src) && src[i+1] == '{':
				put(Mark, "${", i, i+2)
				templates = append(templates, 0)
				return i + 2
			}
			i++
		}
		return len(src)
	}
	for i := 0; i < len(src); {
		c := src[i]
		switch {
		case c == '\n':
			line = true
			i++
		case c == ' ' || c == '\t' || c == '\r':
			i++
		case i == 0 && bytes.HasPrefix(src, []byte("\uFEFF")): // the mark of some editors
			i += len("\uFEFF")
		case bytes.HasPrefix(src[i:], []byte("//")):
			if n := bytes.IndexByte(src[i:], '\n'); n >= 0 {
				i += n
			} else {
				i = len(src)
			}
		case bytes.HasPrefix(src[i:], []byte("/*")):
			if n := bytes.Index(src[i+2:], []byte("*/")); n >= 0 {
				line = line || bytes.IndexByte(src[i:i+2+n], '\n') >= 0
				i += n + 4
			} else {
				i = len(src)
			}
		case (c == '\'' || c == '"') && i >= unclosed[c]:
			end := i + 1
			for end < len(src) && src[end] != c && src[end] != '\n' {
				if src[end] == '\\' {
					end++
				}
				end++
			}
			if end < len(src) && src[end] == c {
				put(Text, all[i+1:end], i, end+1)
				i = end + 1
			} else {
				put(Mark, string(c), i, i+1) // not a string, as in the text of JSX
				i++
				unclosed[c] = min(end, len(src))
			}
		case c == '`':
			put(Mark, "`", i, i+1)
			i = template(i + 1)
		case wordByte(c):
			end := i
			for end < len(src) && wordByte(src[end]) {
				end++
			}
			put(Word, all[i:end], i, end)
			i = end
		case c == '/' && i >= unclosed[c] && regexCanStart(out):
			if end, ok := regexEnd(src, i); ok {
				put(Pattern, "", i, end)
				i = end
			} else {
				put(Mark, "/", i, i+1)
				i++
				unclosed[c] = end
			}
		default:
			s := ""
			for _, m := range marks {
				if bytes.HasPrefix(src[i:], []byte(m)) {
					s = m
					break
				}
			}
			if s == "" {
				_, n := utf8.DecodeRune(src[i:])
				s = all[i : i+n]
			}
			put(Mark, s, i, i+len(s))
			i += len(s)
			if n := len(templates); n > 0 {
				switch {
				case s == "{":
					templates[n-1]++
				case s == "}" && templates[n-1] > 0:
					templates[n-1]--
				case s == "}":
					templates = templates[:n-1]
					i = template(i)
				}
			}
		}
	}
	return out
}

func wordByte(c byte) bool {
	return c >= 'a' && c <= 'z' || c >= 'A' && c <= 'Z' || c >= '0' && c <= '9' || c == '_' || c == '$' || c >= utf8.RuneSelf
}

// regexCanStart: after a value, a slash is a division.
func regexCanStart(before Code) bool {
	if len(before) == 0 {
		return true
	}
	last := before[len(before)-1]
	if last.Kind == Word {
		return slices.Contains([]string{"return", "typeof", "case", "in", "of", "do", "else", "void", "delete"}, last.Text)
	}
	return last.Kind == Mark && !last.Is(")", "]", "}", "`")
}

// regexEnd returns where a regular expression ends, or the line without one.
func regexEnd(src []byte, i int) (int, bool) {
	class := false
	for i++; i < len(src) && src[i] != '\n'; i++ {
		switch src[i] {
		case '\\':
			i++
		case '[':
			class = true
		case ']':
			class = false
		case '/':
			if !class {
				return i + 1, true
			}
		}
	}
	return min(i, len(src)), false
}
