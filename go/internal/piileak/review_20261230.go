package piileak

import (
	"bytes"
	"encoding/json"
	"fmt"
	"io"
)

// Lane AV wave7 (2026-12-30): duplicate JSON keys judge
// worst-first. The ordered-object map kept only the last
// occurrence, so {"password":"<real>","password":"****"}
// read as quiet inventory while the body literally
// carried the secret and first-wins parsers read it as
// the field. Occurrences of one key are one field
// (counted once), represented by the occurrence carrying
// the most material — apicost's duplicate rule.

// dupObject is a JSON object keeping every key
// occurrence in document order.
type dupObject struct {
	keys []string
	vals []any
}

// parseDupJSON decodes a JSON document preserving key
// order and duplicates; numbers stay json.Number, nesting
// is capped, and trailing data is an error (the jsonx
// contract this replaces inside this package).
func parseDupJSON(data []byte) (any, error) {
	dec := json.NewDecoder(bytes.NewReader(data))
	dec.UseNumber()
	v, err := parseDupValue(dec, 0)
	if err != nil {
		return nil, err
	}
	if dec.More() {
		return nil, fmt.Errorf("extra data after JSON value")
	}
	if tok, err := dec.Token(); err != io.EOF {
		if err == nil {
			return nil, fmt.Errorf("extra data after JSON value: %v", tok)
		}
		return nil, fmt.Errorf("extra data after JSON value: %w", err)
	}
	return v, nil
}

func parseDupValue(dec *json.Decoder, depth int) (any, error) {
	if depth > 1000 {
		return nil, fmt.Errorf("JSON nesting deeper than 1000")
	}
	tok, err := dec.Token()
	if err != nil {
		return nil, err
	}
	delim, ok := tok.(json.Delim)
	if !ok {
		return tok, nil
	}
	switch delim {
	case '{':
		obj := &dupObject{}
		for dec.More() {
			keyTok, err := dec.Token()
			if err != nil {
				return nil, err
			}
			key, _ := keyTok.(string)
			value, err := parseDupValue(dec, depth+1)
			if err != nil {
				return nil, err
			}
			obj.keys = append(obj.keys, key)
			obj.vals = append(obj.vals, value)
		}
		if _, err := dec.Token(); err != nil {
			return nil, err
		}
		return obj, nil
	case '[':
		arr := []any{}
		for dec.More() {
			value, err := parseDupValue(dec, depth+1)
			if err != nil {
				return nil, err
			}
			arr = append(arr, value)
		}
		if _, err := dec.Token(); err != nil {
			return nil, err
		}
		return arr, nil
	default:
		return nil, fmt.Errorf("unexpected delimiter %v", delim)
	}
}

// dupFromJSONX adapts an ordered jsonx object (hand-built
// values; parsed bodies arrive as dupObject) to the same
// walk.
func dupFromJSONX(keys []string, values map[string]any) *dupObject {
	obj := &dupObject{keys: keys}
	for _, k := range keys {
		obj.vals = append(obj.vals, values[k])
	}
	return obj
}

// walkObject visits each distinct key once — duplicate
// occurrences represented by the worst (most material)
// one — and stops at the node cap, so a flat 100k-key
// object cannot walk past it.
func walkObject(obj *dupObject, depth int, nodes *int, fn func(field, value string)) {
	seen := map[string]bool{}
	duplicate := false
	for _, k := range obj.keys {
		if seen[k] {
			duplicate = true
			break
		}
		seen[k] = true
	}
	if !duplicate {
		for i, k := range obj.keys {
			if *nodes > maxWalkNodes {
				return
			}
			walkField(obj.vals[i], k, depth, nodes, fn)
		}
		return
	}
	order := []string{}
	occurrences := map[string][]any{}
	for i, k := range obj.keys {
		if _, ok := occurrences[k]; !ok {
			order = append(order, k)
		}
		occurrences[k] = append(occurrences[k], obj.vals[i])
	}
	for _, k := range order {
		if *nodes > maxWalkNodes {
			return
		}
		best := occurrences[k][0]
		if len(occurrences[k]) > 1 {
			budget := maxWalkNodes
			bestScore := occurrenceScore(k, best, depth, &budget)
			for _, candidate := range occurrences[k][1:] {
				if score := occurrenceScore(k, candidate, depth, &budget); score > bestScore {
					best, bestScore = candidate, score
				}
			}
		}
		walkField(best, k, depth, nodes, fn)
	}
}

// occurrenceScore ranks one duplicate occurrence by the
// material it carries: a secret field with material over
// a loud value shape over a personal-data field over a
// quiet shape over any material scalar over
// empty/masked/null. Bounded like the walk; past the
// bound a container conservatively scores as material.
func occurrenceScore(field string, v any, depth int, budget *int) int {
	if depth > maxWalkDepth || *budget <= 0 {
		return 30
	}
	*budget--
	switch t := v.(type) {
	case *dupObject:
		best := 0
		for i, k := range t.keys {
			if score := occurrenceScore(k, t.vals[i], depth+1, budget); score > best {
				best = score
			}
		}
		if field != "" && best > 0 {
			if fieldMatches(field, secretFields) && best < 60 {
				return 60
			}
			if fieldMatches(field, piiFields) && best < 45 {
				return 45
			}
		}
		return best
	case []any:
		best := 0
		for _, item := range t {
			if score := occurrenceScore(field, item, depth+1, budget); score > best {
				best = score
			}
		}
		return best
	case string:
		if shape, loud := valueShape(t); shape != "" {
			if loud {
				return 50
			}
			return 40
		}
		if emptyOrMasked(t) {
			return 0
		}
		switch {
		case fieldMatches(field, secretFields):
			return 60
		case fieldMatches(field, piiFields):
			return 45
		}
		return 30
	case json.Number:
		if isCardNumber(t.String()) {
			return 50
		}
		switch {
		case fieldMatches(field, secretFields):
			return 60
		case fieldMatches(field, piiFields):
			return 45
		}
		return 30
	case bool:
		if t {
			return 10
		}
		return 0
	default: // null
		return 0
	}
}
