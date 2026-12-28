package webcodecsguard

import (
	"regexp"
	"sort"
)

// Review 2026-12-28d: a constructor alias taken from the
// WebCodecs global (const VE = VideoEncoder; new VE())
// is the same construction. A fake or shadowed source, a
// rebound alias, or a use before assignment stays quiet.
var (
	codecAliasAssignRe = regexp.MustCompile(
		`([A-Za-z_$][A-Za-z0-9_$]*)\s*(\?\?|\|\||&&)?=`)
	codecAliasRHSRe = regexp.MustCompile(
		`^\s*\(?\s*((?:window|globalThis|self)\s*\.\s*)?` +
			`(VideoEncoder|VideoDecoder|AudioEncoder|AudioDecoder)` +
			`\s*\)?\s*(?:;|,|\)|\]|}|$)`)
	codecAliasCopyRe = regexp.MustCompile(
		`^\s*\(?\s*([A-Za-z_$][A-Za-z0-9_$]*)\s*\)?\s*(?:;|,|\)|\]|}|$)`)
	codecDestructureRe = regexp.MustCompile(
		`\{[^{}]*\b(VideoEncoder|VideoDecoder|AudioEncoder|AudioDecoder)` +
			`\s*:\s*([A-Za-z_$][A-Za-z0-9_$]*)[^{}]*\}\s*=\s*` +
			`(?:window|globalThis|self)\b(\s*\.)?`)
	codecAliasUseRe = regexp.MustCompile(
		`(?:\bnew\s*\(?\s*|Reflect\s*\.\s*construct\s*\(\s*\(?\s*)` +
			`([A-Za-z_$][A-Za-z0-9_$]*)`)
	codecCompoundRe = regexp.MustCompile(
		`([A-Za-z_$][A-Za-z0-9_$]*)\s*(?:\+\+|--|\+=|-=|\*=|/=|%=)`)
)

var codecVerdicts = map[string][2]string{
	"VideoEncoder": {VerdictVideoEncoder, "new VideoEncoder"},
	"VideoDecoder": {VerdictVideoDecoder, "new VideoDecoder"},
	"AudioEncoder": {VerdictAudioEncoder, "new AudioEncoder"},
	"AudioDecoder": {VerdictAudioDecoder, "new AudioDecoder"},
}

func scanCtorAliases(code string, shadowed map[string]bool,
	emit func(verdict, shape string)) {
	type event struct {
		at    int
		kind  int // 0 define, 1 assign, 2 use, 3 invalidate
		name  string
		value string // constructor name for define
		rhs   string
		logic bool
	}
	var events []event
	var destructureSpans [][2]int
	for _, m := range codecDestructureRe.FindAllStringSubmatchIndex(code, -1) {
		destructureSpans = append(destructureSpans, [2]int{m[0], m[1]})
		if m[6] >= 0 {
			continue // = window.foo: a member, not the global
		}
		events = append(events, event{
			at: m[0], kind: 0, name: code[m[4]:m[5]],
			value: code[m[2]:m[3]],
		})
	}
	inDestructure := func(at int) bool {
		for _, span := range destructureSpans {
			if at >= span[0] && at < span[1] {
				return true
			}
		}
		return false
	}
	for _, m := range codecAliasAssignRe.FindAllStringSubmatchIndex(code, -1) {
		if !boundaryBefore(code, m[0]) || inDestructure(m[0]) ||
			(m[1] < len(code) && (code[m[1]] == '=' || code[m[1]] == '>')) {
			continue
		}
		events = append(events, event{
			at: m[0], kind: 1, name: code[m[2]:m[3]],
			rhs: code[m[1]:], logic: m[4] >= 0,
		})
	}
	for _, m := range codecCompoundRe.FindAllStringSubmatchIndex(code, -1) {
		if boundaryBefore(code, m[0]) && !inDestructure(m[0]) {
			events = append(events, event{at: m[0], kind: 3, name: code[m[2]:m[3]]})
		}
	}
	for _, m := range codecAliasUseRe.FindAllStringSubmatchIndex(code, -1) {
		name := code[m[2]:m[3]]
		if boundaryBefore(code, m[0]) && boundaryAfter(code, m[1]) &&
			codecVerdicts[name] == [2]string{} {
			events = append(events, event{at: m[0], kind: 2, name: name})
		}
	}
	sort.SliceStable(events, func(i, j int) bool {
		if events[i].at != events[j].at {
			return events[i].at < events[j].at
		}
		return events[i].kind < events[j].kind
	})
	tracked := map[string]string{}
	for _, e := range events {
		switch e.kind {
		case 0:
			tracked[e.name] = e.value
		case 2:
			if ctor, ok := tracked[e.name]; ok {
				v := codecVerdicts[ctor]
				emit(v[0], v[1])
			}
		case 3:
			delete(tracked, e.name)
		case 1:
			if e.logic {
				continue
			}
			if m := codecAliasRHSRe.FindStringSubmatch(e.rhs); m != nil &&
				(m[1] != "" || !shadowed[m[2]]) {
				tracked[e.name] = m[2]
				continue
			}
			if m := codecAliasCopyRe.FindStringSubmatch(e.rhs); m != nil {
				if ctor, ok := tracked[m[1]]; ok {
					tracked[e.name] = ctor
					continue
				}
			}
			delete(tracked, e.name)
		}
	}
}
