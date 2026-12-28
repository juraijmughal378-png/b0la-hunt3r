package deviceguard

import (
	"regexp"
	"sort"
	"strconv"
	"strings"
)

// Review 2026-12-28: an extracted powerful-API method
// (const r = navigator.bluetooth.requestDevice, or the
// destructured {requestDevice: r} = navigator.bluetooth)
// invoked via r.call/r.apply with the API object as
// receiver, via Reflect.apply(r, ...), or via an
// immediately-invoked r.bind(...) really runs the API.
// Object aliases were tracked, but the extracted-method
// binding was not, so these spellings evaded inventory.
// A bare r(...) is not counted: WebIDL methods throw
// illegal invocation without their receiver. A later
// reassignment ends the binding, as with object aliases.

var (
	methodDirectAssignRe = regexp.MustCompile(
		`([A-Za-z_$][A-Za-z0-9_$]*)\s*=\s*\(?\s*(` + qualifierChain +
			`(?:document\s*\)*\s*\.\s*defaultView\s*\)*\s*\.\s*)?navigator)\s*\)*\s*\.\s*` +
			apiObjectAlt + `\s*\)*\s*\.\s*` + apiMethodAlt + `\b`)
	methodLegacyAssignRe = regexp.MustCompile(
		`([A-Za-z_$][A-Za-z0-9_$]*)\s*=\s*\(?\s*(` + qualifierChain +
			`(?:document\s*\)*\s*\.\s*defaultView\s*\)*\s*\.\s*)?navigator)\s*\)*\s*\.\s*` +
			`((?:webkit|moz|ms)GetUserMedia|getUserMedia)\b`)
	methodAliasAssignRe = regexp.MustCompile(
		`([A-Za-z_$][A-Za-z0-9_$]*)\s*=\s*\(?\s*([A-Za-z_$][A-Za-z0-9_$]*)\s*\)*\s*\.\s*` +
			apiMethodAlt + `\b`)
	methodNavAliasAssignRe = regexp.MustCompile(
		`([A-Za-z_$][A-Za-z0-9_$]*)\s*=\s*\(?\s*([A-Za-z_$][A-Za-z0-9_$]*)\s*\)*\s*\.\s*` +
			apiObjectAlt + `\s*\)*\s*\.\s*` + apiMethodAlt + `\b`)
	methodDestructureRe = regexp.MustCompile(
		`(?:\b(?:const|let|var)\s*|\(\s*|,\s*|;\s*)\{([^{}]*)\}\s*=\s*\(?\s*(?:(` +
			qualifierChain +
			`(?:document\s*\)*\s*\.\s*defaultView\s*\)*\s*\.\s*)?navigator)\s*\)*\s*\.\s*` +
			apiObjectAlt + `\b|([A-Za-z_$][A-Za-z0-9_$]*)\b)`)
	methodCopyAssignRe = regexp.MustCompile(
		`([A-Za-z_$][A-Za-z0-9_$]*)\s*=\s*\(?\s*([A-Za-z_$][A-Za-z0-9_$]*)\s*\)*\s*(?:[;,\]\)}]|:|$)`)
	methodCallUseRe = regexp.MustCompile(
		`([A-Za-z_$][A-Za-z0-9_$]*)\s*\)*\s*\.\s*(?:call|apply)\s*\(`)
	methodBindUseRe = regexp.MustCompile(
		`([A-Za-z_$][A-Za-z0-9_$]*)\s*\)*\s*\.\s*bind\s*\([^()]*\)\s*\(`)
	methodReflectUseRe = regexp.MustCompile(
		qualifierChain + `Reflect\s*\)*\s*\.\s*apply\s*\(\s*\(?\s*` +
			`([A-Za-z_$][A-Za-z0-9_$]*)\b`)
)

type methodEvent struct {
	pos   int
	shape string // "" ends the binding
}

func scanExtractedMethods(code string, shadowed map[string]bool,
	events map[string][]aliasEvent, emit func(shape string)) {
	// Every counted use spells call/apply/bind (bracket
	// and escape spellings are normalised by lexJS), so a
	// snippet without one cannot match; skip the binding
	// scans entirely on large benign bodies.
	if !strings.Contains(code, "call") &&
		!strings.Contains(code, "apply") &&
		!strings.Contains(code, "bind") {
		return
	}
	precededOK := func(pos int) bool {
		if pos == 0 {
			return true
		}
		c := code[pos-1]
		return !(c >= 'a' && c <= 'z' || c >= 'A' && c <= 'Z' ||
			c >= '0' && c <= '9' || c == '_' || c == '$' || c == '.')
	}
	// A binding whose right-hand side continues into a
	// member/call (.bind, .call, .length) binds that
	// result, not the method itself; the .bind form is
	// already counted at its own site by apiPatterns.
	continues := func(end int) bool {
		rest := strings.TrimSpace(code[end:])
		return strings.HasPrefix(rest, ".") ||
			strings.HasPrefix(rest, "(") ||
			strings.HasPrefix(rest, "[")
	}
	bindings := map[string][]methodEvent{}
	bindingPos := map[string]bool{}
	addBinding := func(name string, pos int, shape string) {
		switch name {
		case "navigator", "window", "globalThis", "self",
			"top", "parent", "frames", "opener",
			"Reflect", "document":
			return
		}
		if _, ok := bindings[name]; !ok && len(bindings) >= 64 {
			return
		}
		bindings[name] = append(bindings[name], methodEvent{pos, shape})
		if shape != "" {
			bindingPos[name+"\x00"+strconv.Itoa(pos)] = true
		}
	}
	shapeAt := func(name string, pos int) string {
		shape, best := "", -1
		for _, ev := range bindings[name] {
			if ev.pos < pos && (ev.pos > best ||
				ev.pos == best && ev.shape != "") {
				best, shape = ev.pos, ev.shape
			}
		}
		return shape
	}

	for _, m := range methodDirectAssignRe.FindAllStringSubmatchIndex(code, -1) {
		if !precededOK(m[2]) || continues(m[1]) ||
			matchShadowed(code[m[4]:m[5]], shadowed) {
			continue
		}
		if shape := apiShape(code[m[6]:m[7]], code[m[8]:m[9]]); shape != "" {
			addBinding(code[m[2]:m[3]], m[0], shape)
		}
	}
	for _, m := range methodLegacyAssignRe.FindAllStringSubmatchIndex(code, -1) {
		if precededOK(m[2]) && !continues(m[1]) &&
			!matchShadowed(code[m[4]:m[5]], shadowed) {
			addBinding(code[m[2]:m[3]], m[0], "mediaDevices:getUserMedia")
		}
	}
	for _, m := range methodNavAliasAssignRe.FindAllStringSubmatchIndex(code, -1) {
		if !precededOK(m[2]) || continues(m[1]) ||
			aliasKindAt(events, code[m[4]:m[5]], m[0]) != "navigator" {
			continue
		}
		if shape := apiShape(code[m[6]:m[7]], code[m[8]:m[9]]); shape != "" {
			addBinding(code[m[2]:m[3]], m[0], shape)
		}
	}
	for _, m := range methodAliasAssignRe.FindAllStringSubmatchIndex(code, -1) {
		source := code[m[4]:m[5]]
		if !precededOK(m[2]) || continues(m[1]) || source == "navigator" {
			continue
		}
		kind := aliasKindAt(events, source, m[0])
		if kind == "" || kind == "navigator" {
			continue
		}
		if shape := apiShape(kind, code[m[6]:m[7]]); shape != "" {
			addBinding(code[m[2]:m[3]], m[0], shape)
		}
	}
	// Destructured method: {requestDevice: r} =
	// navigator.bluetooth, or = a tracked API alias.
	for _, m := range methodDestructureRe.FindAllStringSubmatchIndex(code, -1) {
		object := ""
		if m[8] >= 0 { // tracked alias source
			object = aliasKindAt(events, code[m[8]:m[9]], m[0])
			if object == "" || object == "navigator" {
				continue
			}
		} else {
			if matchShadowed(code[m[4]:m[5]], shadowed) {
				continue
			}
			object = code[m[6]:m[7]]
		}
		for _, b := range methodDestructureBindings(code[m[2]:m[3]]) {
			if shape := apiShape(object, b.object); shape != "" {
				addBinding(b.name, m[0], shape)
			}
		}
	}
	// Destructured legacy getUserMedia off navigator or a
	// navigator alias: {getUserMedia: g} = navigator.
	for _, m := range destructureRe.FindAllStringSubmatchIndex(code, -1) {
		if m[6] >= 0 {
			if aliasKindAt(events, code[m[6]:m[7]], m[0]) != "navigator" {
				continue
			}
		} else if matchShadowed(code[m[4]:m[5]], shadowed) {
			continue
		}
		for _, b := range methodDestructureBindings(code[m[2]:m[3]]) {
			switch b.object {
			case "getUserMedia", "webkitGetUserMedia",
				"mozGetUserMedia", "msGetUserMedia":
				addBinding(b.name, m[0], "mediaDevices:getUserMedia")
			}
		}
	}

	// Any other assignment (or compound assignment) to a
	// bound name ends the binding at that point.
	for _, m := range aliasAssignRe.FindAllStringSubmatchIndex(code, -1) {
		name := code[m[2]:m[3]]
		if _, ok := bindings[name]; ok &&
			!bindingPos[name+"\x00"+strconv.Itoa(m[0])] {
			bindings[name] = append(bindings[name], methodEvent{m[0], ""})
		}
	}
	for _, m := range aliasCompoundRe.FindAllStringSubmatchIndex(code, -1) {
		name := submatch(code, m, 1)
		if name == "" {
			name = submatch(code, m, 2)
		}
		if _, ok := bindings[name]; ok {
			bindings[name] = append(bindings[name], methodEvent{m[0], ""})
		}
	}

	// Copies of an extracted method, in source order so a
	// copy resolves against the state at that point. The
	// copy assignment also recorded an invalidation above
	// at the same position; shapeAt prefers the binding.
	type copyAssign struct {
		name, source string
		pos          int
	}
	var copies []copyAssign
	for _, m := range methodCopyAssignRe.FindAllStringSubmatchIndex(code, -1) {
		if precededOK(m[2]) {
			copies = append(copies, copyAssign{
				code[m[2]:m[3]], code[m[4]:m[5]], m[0]})
		}
	}
	sort.Slice(copies, func(i, j int) bool { return copies[i].pos < copies[j].pos })
	for _, c := range copies {
		if shape := shapeAt(c.source, c.pos); shape != "" {
			addBinding(c.name, c.pos, shape)
		}
	}

	if len(bindings) == 0 {
		return
	}
	for _, re := range []*regexp.Regexp{methodCallUseRe, methodBindUseRe} {
		for _, m := range re.FindAllStringSubmatchIndex(code, -1) {
			if !precededOK(m[2]) {
				continue
			}
			if shape := shapeAt(code[m[2]:m[3]], m[0]); shape != "" {
				emit(shape)
			}
		}
	}
	for _, m := range methodReflectUseRe.FindAllStringSubmatchIndex(code, -1) {
		if !precededOK(m[0]) ||
			reflectShadowed(code[m[0]:m[1]], shadowed) {
			continue
		}
		if shape := shapeAt(code[m[2]:m[3]], m[0]); shape != "" {
			emit(shape)
		}
	}
}

// methodDestructureBindings extracts {method: name} and
// {method} bindings; nested patterns and defaults do not
// bind the method itself.
func methodDestructureBindings(body string) []destructureBinding {
	var out []destructureBinding
	for _, part := range splitTopLevel(body) {
		part = strings.TrimSpace(part)
		if part == "" || strings.HasPrefix(part, "...") {
			continue
		}
		key, name := part, part
		if i := strings.Index(part, ":"); i >= 0 {
			key = strings.TrimSpace(part[:i])
			name = strings.TrimSpace(part[i+1:])
		}
		if strings.ContainsAny(name, "={}[]") ||
			!identRe.MatchString(key) || !identRe.MatchString(name) {
			continue
		}
		out = append(out, destructureBinding{key, name})
	}
	return out
}
