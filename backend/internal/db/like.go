package db

import "strings"

// Contains is an ILIKE pattern that matches any text containing s, every
// character literally. It relies on ILIKE's default escape character, \.
func Contains(s string) string {
	return "%" + strings.NewReplacer(`\`, `\\`, `%`, `\%`, `_`, `\_`).Replace(s) + "%"
}
