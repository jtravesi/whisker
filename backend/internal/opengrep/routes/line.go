package routes

import (
	"bytes"
	"encoding/json"
	"errors"
	"fmt"
)

// Prefix starts the line that the scan job writes with the routes.
var Prefix = []byte(`{"routes":[`)

// tail ends it.
type tail struct {
	Total    int  `json:"total"`
	Resolved int  `json:"resolved"`
	Partial  bool `json:"partial"`
}

// Encode returns the line in at most limit bytes, or nil if not even an empty
// one fits. The routes that do not are left out, and the totals say so.
func (f Found) Encode(limit int) ([]byte, error) {
	var b bytes.Buffer
	b.Write(Prefix)
	end, err := json.Marshal(tail{f.Total, f.Resolved, f.Partial})
	if err != nil {
		return nil, err
	}
	end[0] = ','
	end = append([]byte("]"), append(end, '\n')...)
	if limit < b.Len()+len(end) {
		return nil, nil
	}
	for i, r := range f.Routes {
		var one bytes.Buffer
		enc := json.NewEncoder(&one)
		enc.SetEscapeHTML(false)
		if err := enc.Encode(r); err != nil {
			return nil, err
		}
		if b.Len()+one.Len()+len(end) > limit {
			break
		}
		if i > 0 {
			b.WriteByte(',')
		}
		b.Write(bytes.TrimSuffix(one.Bytes(), []byte("\n")))
	}
	b.Write(end)
	return b.Bytes(), nil
}

// Read reads the line. It is as untrusted as the output of a tool (SEC-15).
func Read(line []byte) (Found, error) {
	dec := json.NewDecoder(bytes.NewReader(line))
	// One by one, so that a hostile list cannot take many times its size.
	for range 3 { // {"routes":[
		if _, err := dec.Token(); err != nil {
			return Found{}, err
		}
	}
	out := Found{Routes: []Route{}}
	for dec.More() {
		if len(out.Routes) == MaxRoutes {
			return Found{}, errors.New("too many routes")
		}
		var r Route
		if err := dec.Decode(&r); err != nil {
			return Found{}, err
		}
		out.Routes = append(out.Routes, r)
	}
	if _, err := dec.Token(); err != nil { // ]
		return Found{}, err
	}
	var total, resolved *int
	for dec.More() {
		name, err := dec.Token()
		if err != nil {
			return Found{}, err
		}
		switch name {
		case "total":
			err = dec.Decode(&total)
		case "resolved":
			err = dec.Decode(&resolved)
		case "partial":
			err = dec.Decode(&out.Partial)
		default:
			err = fmt.Errorf("unknown %v", name)
		}
		if err != nil {
			return Found{}, err
		}
	}
	if _, err := dec.Token(); err != nil { // }
		return Found{}, err
	}
	if total == nil || resolved == nil || *total < len(out.Routes) || *resolved < 0 || *resolved > *total {
		return Found{}, errors.New("bad totals")
	}
	out.Total, out.Resolved = *total, *resolved
	return out, nil
}
