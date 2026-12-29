package opfsguard

import (
	"regexp"
	"sort"
	"strings"
)

// Wave-O review (2026-12-28): the OPFS storage object
// reached through an alias (const s = navigator.storage)
// or destructuring (const {storage} = navigator) is the
// same getDirectory shape. Tracking is source-ordered: a
// use before the alias or after reassignment to something
// else does not count.

var (
	storageAssignRe = regexp.MustCompile(
		`([A-Za-z_$][A-Za-z0-9_$]*)\s*(\?\?|\|\||&&)?=`)
	storageRHSRe = regexp.MustCompile(
		`^\s*\(?\s*(?:(window|globalThis|self)\s*\.\s*)?` +
			`navigator\s*\.\s*storage\s*\)?\s*(?:[;,\])|&?:]|$)`)
	storageCopyRHSRe = regexp.MustCompile(
		`^\s*\(?\s*([A-Za-z_$][A-Za-z0-9_$]*)\s*\)?\s*(?:[;,\])|&?:]|$)`)
	storageDestructureRe = regexp.MustCompile(
		`\{\s*([^{}]*)\}\s*=\s*\(?\s*` +
			`(?:(window|globalThis|self)\s*\.\s*)?navigator\s*\)?` +
			`\s*(?:[;,\])|&?:]|$)`)
	storageEntryRe = regexp.MustCompile(
		`^storage(?:\s*:\s*([A-Za-z_$][A-Za-z0-9_$]*))?$`)
	storageUseRe = regexp.MustCompile(
		`([A-Za-z_$][A-Za-z0-9_$]*)\s*\.\s*getDirectory\s*` +
			`(?:\.\s*(?:call|apply)\s*|\.\s*bind\s*\([^()]*\)\s*)?\(`)
)

func scanStorageAliases(code string, shadowed map[string]bool,
	emit func(verdict, shape string)) {
	type event struct {
		at     int
		assign bool
		name   string
		rhs    string
		logic  bool
		forced bool // destructuring: definitely storage
	}
	var events []event
	for _, m := range storageAssignRe.FindAllStringSubmatchIndex(code, -1) {
		if !boundaryBefore(code, m[0]) {
			continue
		}
		if m[1] < len(code) && (code[m[1]] == '=' || code[m[1]] == '>') {
			continue // comparison or arrow, not assignment
		}
		if m[0] > 0 && strings.ContainsRune("=!<>", rune(code[m[0]-1])) {
			continue
		}
		events = append(events, event{at: m[0], assign: true,
			name: code[m[2]:m[3]], rhs: code[m[1]:], logic: m[4] >= 0})
	}
	for _, m := range storageDestructureRe.FindAllStringSubmatchIndex(code, -1) {
		if !destructureBoundary(code, m[0]) {
			continue
		}
		// A shadowed navigator/qualifier is a local
		// object, not the global one (2026-12-29).
		if m[4] >= 0 {
			if shadowed[code[m[4]:m[5]]] {
				continue
			}
		} else if shadowed["navigator"] {
			continue
		}
		for _, entry := range strings.Split(code[m[2]:m[3]], ",") {
			em := storageEntryRe.FindStringSubmatch(strings.TrimSpace(entry))
			if em == nil {
				continue
			}
			name := em[1]
			if name == "" {
				name = "storage"
			}
			events = append(events, event{at: m[0], assign: true,
				name: name, forced: true})
		}
	}
	for _, m := range storageUseRe.FindAllStringSubmatchIndex(code, -1) {
		if boundaryBefore(code, m[0]) {
			events = append(events, event{at: m[0], name: code[m[2]:m[3]]})
		}
	}
	sort.Slice(events, func(i, j int) bool {
		if events[i].at != events[j].at {
			return events[i].at < events[j].at
		}
		return events[i].assign && !events[j].assign
	})
	tracked := map[string]bool{}
	for _, e := range events {
		if !e.assign {
			if tracked[e.name] {
				emit(VerdictGetDirectory, "storage.getDirectory")
			}
			continue
		}
		rhsStorage := false
		if m := storageRHSRe.FindStringSubmatch(e.rhs); m != nil {
			if m[1] != "" {
				rhsStorage = !shadowed[m[1]]
			} else {
				rhsStorage = !shadowed["navigator"]
			}
		}
		switch {
		case e.forced || rhsStorage:
			tracked[e.name] = true
		case storageCopyRHSRe.MatchString(e.rhs):
			src := storageCopyRHSRe.FindStringSubmatch(e.rhs)[1]
			if tracked[src] {
				tracked[e.name] = true
			} else if !e.logic {
				delete(tracked, e.name)
			}
		case !e.logic:
			delete(tracked, e.name)
		}
	}
}

// destructureBoundary allows the '{' of a destructuring
// pattern glued to its declaration keyword
// (const{storage}=navigator), which boundaryBefore rejects.
func destructureBoundary(code string, i int) bool {
	if boundaryBefore(code, i) {
		return true
	}
	for _, kw := range []string{"const", "let", "var"} {
		if i >= len(kw) && code[i-len(kw):i] == kw &&
			(i == len(kw) || !isIdentByte(code[i-len(kw)-1])) {
			return true
		}
	}
	return false
}
