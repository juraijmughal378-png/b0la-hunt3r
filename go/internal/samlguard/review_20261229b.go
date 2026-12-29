package samlguard

import (
	"encoding/json"
	"regexp"
	"strings"
)

// Review 2026-12-29b helpers: a SAMLResponse carried in
// a JSON body or a multipart field is the same message
// an SP that accepts those encodings reads, so it is
// collected alongside the form/query spellings.
// Duplicate JSON keys are all collected: stacks
// disagree on first-vs-last, as with duplicate form
// parameters.

var multipartFieldRe = regexp.MustCompile(
	`(?i)content-disposition\s*:[^\r\n]*?;\s*name\s*=\s*"?([^";\s]+)"?`)

func collectStructuredSAML(body string, out map[string][]string) {
	add := func(name, value string) {
		lower := strings.ToLower(normalizeParamName(name))
		switch lower {
		case "samlresponse", "samlrequest", "relaystate":
		default:
			return
		}
		for _, existing := range out[lower] {
			if existing == value {
				return
			}
		}
		if len(out[lower]) < 32 {
			out[lower] = append(out[lower], value)
		}
	}
	if trimmed := strings.TrimSpace(body); strings.HasPrefix(trimmed, "{") {
		dec := json.NewDecoder(strings.NewReader(trimmed))
		walkSAMLJSON(dec, add)
	}
	if !strings.Contains(strings.ToLower(body), "content-disposition") {
		return
	}
	for _, m := range multipartFieldRe.FindAllStringSubmatchIndex(body, -1) {
		rest := body[m[1]:]
		blank := strings.Index(rest, "\r\n\r\n")
		sep := 4
		if blank < 0 {
			blank = strings.Index(rest, "\n\n")
			sep = 2
		}
		if blank < 0 {
			continue
		}
		value := rest[blank+sep:]
		if i := strings.IndexAny(value, "\r\n"); i >= 0 {
			value = value[:i]
		}
		if value = strings.TrimSpace(value); value != "" {
			add(body[m[2]:m[3]], value)
		}
	}
}

// walkSAMLJSON walks one JSON value member by member,
// reporting every string value under a SAML parameter
// name at any depth, duplicates included.
func walkSAMLJSON(dec *json.Decoder, add func(name, value string)) {
	tok, err := dec.Token()
	if err != nil {
		return
	}
	delim, isDelim := tok.(json.Delim)
	if !isDelim {
		return
	}
	switch delim {
	case '{':
		for dec.More() {
			keyTok, err := dec.Token()
			if err != nil {
				return
			}
			key, _ := keyTok.(string)
			// Peek the value: a string is collected,
			// a nested object/array is walked.
			var raw json.RawMessage
			if err := dec.Decode(&raw); err != nil {
				return
			}
			var text string
			if err := json.Unmarshal(raw, &text); err == nil {
				add(key, text)
			} else if len(raw) > 0 && raw[0] == '[' {
				// An array value ({"SAMLResponse":
				// ["…","…"]}) carries each element
				// under the same name (2026-12-29c).
				collectSAMLArray(key, raw, add)
				walkSAMLJSON(json.NewDecoder(strings.NewReader(string(raw))), add)
			} else if len(raw) > 0 && raw[0] == '{' {
				walkSAMLJSON(json.NewDecoder(strings.NewReader(string(raw))), add)
			}
		}
	case '[':
		for dec.More() {
			walkSAMLJSON(dec, add)
		}
	}
}

// collectSAMLArray reports every string element of a
// JSON array value under its member name, nested
// arrays included (2026-12-29c).
func collectSAMLArray(key string, raw json.RawMessage,
	add func(name, value string)) {
	var items []json.RawMessage
	if err := json.Unmarshal(raw, &items); err != nil {
		return
	}
	for _, item := range items {
		var text string
		if err := json.Unmarshal(item, &text); err == nil {
			add(key, text)
		} else if len(item) > 0 && item[0] == '[' {
			collectSAMLArray(key, item, add)
		}
	}
}
