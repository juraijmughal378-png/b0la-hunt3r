package recovery

import (
	"encoding/json"
	"strings"
)

// Review 2026-12-29 second pass, duplicate keys: the
// parsed walk collapses duplicate object keys last-wins
// (jsonx), so a reset token in a shadowed first branch —
// {"reset_token":"…","reset_token":""} — vanished. This
// token-stream walk sees every key occurrence with the
// same rules as responseTokenFields (scalar or
// array-wrapped scalar value, bounded depth, names only).
// It runs only beside a successful parse.
func scanResponseTokenDuplicates(body string, fields map[string]bool) {
	dec := json.NewDecoder(strings.NewReader(body))
	dec.UseNumber()
	var read func(depth int, canonical string, arrayOK bool)
	read = func(depth int, canonical string, arrayOK bool) {
		tok, err := dec.Token()
		if err != nil {
			return
		}
		switch t := tok.(type) {
		case json.Delim:
			switch t {
			case '{':
				for dec.More() {
					ktok, err := dec.Token()
					if err != nil {
						return
					}
					key, _ := ktok.(string)
					read(depth-1,
						tokenParamNames[normaliseName(key)], true)
				}
				dec.Token() // '}'
			case '[':
				// Direct scalar elements carry the
				// wrapper's name; a nested array does
				// not pass it further (arrayOK false).
				if !arrayOK {
					canonical = ""
				}
				for dec.More() {
					read(depth-1, canonical, false)
				}
				dec.Token() // ']'
			}
		case string:
			if depth > 0 && canonical != "" &&
				strings.TrimSpace(t) != "" {
				fields[canonical] = true
			}
		case json.Number:
			if depth > 0 && canonical != "" {
				fields[canonical] = true
			}
		}
	}
	read(10, "", false)
}
