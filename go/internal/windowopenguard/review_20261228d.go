package windowopenguard

import (
	"regexp"
	"sort"
	"strings"
)

// Review 2026-12-28d: a features string held in a tracked
// constant (const f = "noopener"; window.open(url,
// "_blank", f)) severs the opener like the literal.
// Bindings resolve in source order up to the call: a
// rebound or dynamic value, and a use before assignment,
// do not count.
var (
	constAssignRe = regexp.MustCompile(
		`([A-Za-z_$][A-Za-z0-9_$]*)\s*(\?\?|\|\||&&)?=`)
	constCompoundRe = regexp.MustCompile(
		`([A-Za-z_$][A-Za-z0-9_$]*)\s*(?:\+\+|--|\+=|-=|\*=|/=|%=)`)
)

type constEvent struct {
	at    int
	name  string
	rhs   string
	logic bool
	kill  bool
}

// constStringEvents extracts assignment events once per
// snippet; resolving them per call must not rescan the
// body (6000 alias uses stay linear).
func constStringEvents(code string) []constEvent {
	var events []constEvent
	for _, m := range constAssignRe.FindAllStringSubmatchIndex(code, -1) {
		if !boundaryBefore(code, m[0]) ||
			(m[1] < len(code) && (code[m[1]] == '=' || code[m[1]] == '>')) {
			continue
		}
		// RHS runs to the statement end; a comma at depth
		// zero ends one declarator in a declaration list.
		rhs := code[m[1]:]
		depth := 0
		for i := 0; i < len(rhs); i++ {
			switch rhs[i] {
			case '(', '[', '{':
				depth++
			case ')', ']', '}':
				if depth == 0 {
					rhs = rhs[:i]
					i = len(rhs)
					continue
				}
				depth--
			case ';', ',':
				if depth == 0 {
					rhs = rhs[:i]
					i = len(rhs)
				}
			}
		}
		events = append(events, constEvent{
			at: m[0], name: code[m[2]:m[3]], rhs: rhs,
			logic: m[4] >= 0,
		})
	}
	for _, m := range constCompoundRe.FindAllStringSubmatchIndex(code, -1) {
		if boundaryBefore(code, m[0]) {
			events = append(events, constEvent{
				at: m[0], name: code[m[2]:m[3]], kill: true,
			})
		}
	}
	sort.SliceStable(events, func(i, j int) bool {
		return events[i].at < events[j].at
	})
	return events
}

func constStringBindings(events []constEvent, literals []string,
	before int) map[string]string {
	tracked := map[string]string{}
	for _, e := range events {
		if e.at >= before {
			break
		}
		if e.kill {
			delete(tracked, e.name)
			continue
		}
		if e.logic {
			continue
		}
		if value, ok := argLiteral(e.rhs, literals); ok {
			tracked[e.name] = value
			continue
		}
		if name := strings.TrimSpace(e.rhs); identRe.MatchString(name) {
			if value, ok := tracked[name]; ok {
				tracked[e.name] = value
				continue
			}
		}
		delete(tracked, e.name)
	}
	return tracked
}
