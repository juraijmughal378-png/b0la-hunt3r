package webtransportguard

import (
	"regexp"
	"sort"
	"strings"
)

// Review 2026-12-28d: the createBidirectionalStream
// method taken as a value and invoked with its receiver
// (cs.call(t)) is the same stream shape. A bare cs()
// throws Illegal invocation and stays quiet.
var (
	bidiAliasAssignRe = regexp.MustCompile(
		`([A-Za-z_$][A-Za-z0-9_$]*)\s*(\?\?|\|\||&&)?=`)
	bidiAliasRHSRe = regexp.MustCompile(
		`^\s*\(?\s*[A-Za-z_$][A-Za-z0-9_$]*(?:\s*\.\s*[A-Za-z_$][A-Za-z0-9_$]*)*` +
			`\s*\.\s*createBidirectionalStream\s*(?:;|,|\)|\]|}|$)`)
	bidiAliasCopyRe = regexp.MustCompile(
		`^\s*\(?\s*([A-Za-z_$][A-Za-z0-9_$]*)\s*\)?\s*(?:;|,|\)|\]|}|$)`)
	bidiDestructureRe = regexp.MustCompile(
		`\{[^{}]*\bcreateBidirectionalStream\s*:\s*([A-Za-z_$][A-Za-z0-9_$]*)[^{}]*\}\s*=`)
	bidiAliasUseRe = regexp.MustCompile(
		`(?:([A-Za-z_$][A-Za-z0-9_$]*)\s*\.\s*(?:call|apply|bind)\s*\(` +
			`|Reflect\s*\.\s*apply\s*\(\s*([A-Za-z_$][A-Za-z0-9_$]*)\s*,)`)
	bidiCompoundRe = regexp.MustCompile(
		`([A-Za-z_$][A-Za-z0-9_$]*)\s*(?:\+\+|--|\+=|-=|\*=|/=|%=)`)
)

func scanBidiAliases(code string, emit func(verdict, shape string)) {
	type event struct {
		at    int
		kind  int // 0 define, 1 assign, 2 use, 3 invalidate
		name  string
		rhs   string
		logic bool
	}
	var events []event
	var destructureSpans [][2]int
	for _, m := range bidiDestructureRe.FindAllStringSubmatchIndex(code, -1) {
		destructureSpans = append(destructureSpans, [2]int{m[0], m[1]})
		events = append(events, event{m[0], 0, code[m[2]:m[3]], "", false})
	}
	inDestructure := func(at int) bool {
		for _, span := range destructureSpans {
			if at >= span[0] && at < span[1] {
				return true
			}
		}
		return false
	}
	for _, m := range bidiAliasAssignRe.FindAllStringSubmatchIndex(code, -1) {
		if !boundaryBefore(code, m[0]) || inDestructure(m[0]) ||
			(m[1] < len(code) && (code[m[1]] == '=' || code[m[1]] == '>')) {
			continue
		}
		events = append(events, event{
			m[0], 1, code[m[2]:m[3]], code[m[1]:], m[4] >= 0,
		})
	}
	for _, m := range bidiCompoundRe.FindAllStringSubmatchIndex(code, -1) {
		if boundaryBefore(code, m[0]) && !inDestructure(m[0]) {
			events = append(events, event{m[0], 3, code[m[2]:m[3]], "", false})
		}
	}
	for _, m := range bidiAliasUseRe.FindAllStringSubmatchIndex(code, -1) {
		name := ""
		if m[2] >= 0 {
			name = code[m[2]:m[3]]
		} else if m[4] >= 0 {
			name = code[m[4]:m[5]]
		}
		if boundaryBefore(code, m[0]) && name != "" &&
			!strings.Contains(name, "createBidirectionalStream") {
			events = append(events, event{m[0], 2, name, "", false})
		}
	}
	sort.SliceStable(events, func(i, j int) bool {
		if events[i].at != events[j].at {
			return events[i].at < events[j].at
		}
		return events[i].kind < events[j].kind
	})
	tracked := map[string]bool{}
	for _, e := range events {
		switch e.kind {
		case 0:
			tracked[e.name] = true
		case 2:
			if tracked[e.name] {
				emit(VerdictBidiStream, "createBidirectionalStream")
			}
		case 3:
			delete(tracked, e.name)
		case 1:
			if e.logic {
				continue
			}
			if bidiAliasRHSRe.MatchString(e.rhs) {
				tracked[e.name] = true
				continue
			}
			if m := bidiAliasCopyRe.FindStringSubmatch(e.rhs); m != nil &&
				tracked[m[1]] {
				tracked[e.name] = true
				continue
			}
			delete(tracked, e.name)
		}
	}
}
