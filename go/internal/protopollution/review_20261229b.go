package protopollution

import (
	"encoding/json"
	"strings"
)

// Review 2026-12-29 second pass, duplicate keys: the
// parsed walk collapses duplicate object keys last-wins
// (jsonx), so a pollution key in a shadowed first branch
// — {"a":{"__proto__":{…}},"a":{}} — vanished even though
// the recording carried it and a first-wins parser merges
// exactly that branch. This token-stream walk sees every
// key occurrence, in order, with the same parent rule as
// scanJSON (array elements reset the parent). It runs
// only beside a successful parse, so malformed JSON is
// still never guessed at, and values are never read.
func scanJSONRawKeys(body string, found map[string]bool) {
	dec := json.NewDecoder(strings.NewReader(body))
	type frame struct {
		object     bool
		expectKey  bool
		parentLast string
		keyLast    string
	}
	var stack []frame
	complete := func() {
		if n := len(stack); n > 0 && stack[n-1].object {
			stack[n-1].expectKey = true
		}
	}
	for {
		tok, err := dec.Token()
		if err != nil {
			return
		}
		switch t := tok.(type) {
		case json.Delim:
			switch t {
			case '{', '[':
				if len(stack) > maxJSONDepth {
					return
				}
				parent := ""
				if t == '{' && len(stack) > 0 &&
					stack[len(stack)-1].object {
					parent = stack[len(stack)-1].keyLast
				}
				stack = append(stack, frame{
					object:     t == '{',
					expectKey:  t == '{',
					parentLast: parent,
					keyLast:    parent,
				})
			case '}', ']':
				if len(stack) == 0 {
					return
				}
				stack = stack[:len(stack)-1]
				complete()
			}
		case string:
			if n := len(stack); n > 0 && stack[n-1].object &&
				stack[n-1].expectKey {
				segments := pathSegments(t)
				scanSegments(segments, stack[n-1].parentLast, found)
				if len(segments) > 0 {
					stack[n-1].keyLast = segments[len(segments)-1]
				}
				stack[n-1].expectKey = false
			} else {
				complete()
			}
		default:
			complete()
		}
	}
}
