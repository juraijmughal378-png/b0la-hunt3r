package downloadguard

import (
	"github.com/juraijmughal378-png/b0la-hunt3r/go/internal/regexcache"
	"regexp"
	"strings"
)

// Third pass 2026-12-29: srcdoc documents and the
// alias/bind/Reflect spellings of a script-built anchor
// (see the c test). expandSrcdocTags appends the tags
// of iframe srcdoc documents (depth-capped, entity-
// decoded by the attribute parser) so their anchors and
// scripts are scanned like top-level ones.
func expandSrcdocTags(tags []htmlTag, depth int) []htmlTag {
	if depth >= 3 {
		return tags
	}
	out := tags
	for _, tag := range tags {
		if tag.name != "iframe" {
			continue
		}
		if srcdoc, ok := tag.attrs["srcdoc"]; ok {
			out = append(out, expandSrcdocTags(scanTags(srcdoc), depth+1)...)
		}
	}
	return out
}

var h29cCreateAnchorNSRe = regexp.MustCompile(
	`([A-Za-z_$][A-Za-z0-9_$]*)\s*=\s*(?:[A-Za-z_$][A-Za-z0-9_$]*\s*\.\s*)?createElementNS\s*\(\s*(\x01[0-9]+\x02)\s*,\s*(\x01[0-9]+\x02)\s*\)`)

// h29cAnchorAliases returns alias plus every plain copy
// of it (const b = a) in code, transitively; a copy
// later reassigned to something else is dropped.
func h29cAnchorAliases(code, alias string) []string {
	aliases := []string{alias}
	seen := map[string]bool{alias: true}
	for changed := true; changed; {
		changed = false
		for _, a := range aliases {
			copyRe := regexcache.MustCompile(
				`\b([A-Za-z_$][A-Za-z0-9_$]*)\s*=\s*` +
					regexp.QuoteMeta(a) + `\s*(?:;|,|\)|\]|}|$)`)
			for _, m := range copyRe.FindAllStringSubmatchIndex(code, -1) {
				if m[0] > 0 && (code[m[0]-1] == '.' || isIdentByte(code[m[0]-1])) {
					continue
				}
				name := code[m[2]:m[3]]
				if !seen[name] {
					seen[name] = true
					aliases = append(aliases, name)
					changed = true
				}
			}
		}
	}
	out := aliases[:1]
	for _, name := range aliases[1:] {
		if !h29cReassigned(code, name, seen) {
			out = append(out, name)
		}
	}
	return out
}

func h29cReassigned(code, name string, aliases map[string]bool) bool {
	assign := regexcache.MustCompile(`\b` + regexp.QuoteMeta(name) +
		`\s*(==|=>|=)\s*([A-Za-z_$][A-Za-z0-9_$]*)?`)
	for _, m := range assign.FindAllStringSubmatchIndex(code, -1) {
		if m[0] > 0 && code[m[0]-1] == '.' {
			continue
		}
		if code[m[2]:m[3]] != "=" {
			continue
		}
		rhs := ""
		if m[4] >= 0 {
			rhs = code[m[4]:m[5]]
		}
		if !aliases[rhs] {
			return true
		}
	}
	return false
}

// h29cAssignedValueExtra finds the bracket, Reflect.set
// and Object.assign spellings of alias.prop = 'value'.
func h29cAssignedValueExtra(code string, literals []string, alias, prop string) (string, int) {
	q := regexp.QuoteMeta(alias)
	// alias['href'] = 'value'
	bracketRe := regexcache.MustCompile(`\b` + q +
		`\s*\[\s*(\x01[0-9]+\x02)\s*\]\s*=\s*(\x01[0-9]+\x02)`)
	for _, m := range bracketRe.FindAllStringSubmatchIndex(code, -1) {
		if h29bLiteral(literals, code[m[2]:m[3]]) == prop {
			return h29bLiteral(literals, code[m[4]:m[5]]), m[0]
		}
	}
	// Reflect.set(alias, 'href', 'value')
	reflectRe := regexcache.MustCompile(`\bReflect\s*\.\s*set\s*\(\s*` + q +
		`\s*,\s*(\x01[0-9]+\x02)\s*,\s*(\x01[0-9]+\x02)\s*\)`)
	for _, m := range reflectRe.FindAllStringSubmatchIndex(code, -1) {
		if m[0] > 0 && (code[m[0]-1] == '.' || isIdentByte(code[m[0]-1])) {
			continue
		}
		if h29bLiteral(literals, code[m[2]:m[3]]) == prop {
			return h29bLiteral(literals, code[m[4]:m[5]]), m[0]
		}
	}
	// Object.assign(alias, {href: 'value', download: 'x'})
	assignRe := regexcache.MustCompile(`\bObject\s*\.\s*assign\s*\(\s*` + q +
		`\s*,\s*\{([^{}]*)\}`)
	for _, m := range assignRe.FindAllStringSubmatchIndex(code, -1) {
		if m[0] > 0 && (code[m[0]-1] == '.' || isIdentByte(code[m[0]-1])) {
			continue
		}
		obj := code[m[2]:m[3]]
		propRe := regexcache.MustCompile(`(?:\b` + prop + `\b|(\x01[0-9]+\x02))\s*:\s*(\x01[0-9]+\x02)`)
		for _, pm := range propRe.FindAllStringSubmatchIndex(obj, -1) {
			if pm[2] >= 0 && h29bLiteral(literals, obj[pm[2]:pm[3]]) != prop {
				continue
			}
			return h29bLiteral(literals, obj[pm[4]:pm[5]]), m[0]
		}
		if prop == "download" &&
			regexcache.MustCompile(`\bdownload\b`).MatchString(obj) {
			return "", m[0]
		}
	}
	return "", -1
}

// h29cClickOffset returns the earliest click of any of
// the aliases: alias.click(), a bound click
// (const c = alias.click.bind(alias); c()), or
// Reflect.apply(alias.click, alias, []).
func h29cClickOffset(code string, aliases []string) int {
	best := -1
	consider := func(at int) {
		if at >= 0 && (best < 0 || at < best) {
			best = at
		}
	}
	for _, alias := range aliases {
		q := regexp.QuoteMeta(alias)
		for _, pattern := range []string{
			`\b` + q + `\s*\.\s*click\s*\(`,
			`\bReflect\s*\.\s*apply\s*\(\s*` + q + `\s*\.\s*click\b`,
			`\b` + q + `\s*\.\s*click\s*\.\s*(?:call|apply)\s*\(`,
		} {
			if m := regexcache.MustCompile(pattern).FindStringIndex(code); m != nil {
				consider(m[0])
			}
		}
		boundRe := regexcache.MustCompile(
			`\b([A-Za-z_$][A-Za-z0-9_$]*)\s*=\s*` + q +
				`\s*\.\s*click\s*\.\s*bind\s*\(`)
		for _, m := range boundRe.FindAllStringSubmatchIndex(code, -1) {
			if m[0] > 0 && (code[m[0]-1] == '.' || isIdentByte(code[m[0]-1])) {
				continue
			}
			name := code[m[2]:m[3]]
			callRe := regexcache.MustCompile(`\b` + regexp.QuoteMeta(name) + `\s*\(`)
			rest := code[m[1]:]
			if cm := callRe.FindStringIndex(rest); cm != nil &&
				!strings.Contains(rest[:cm[0]], name+" =") {
				consider(m[1] + cm[0])
			}
		}
	}
	return best
}
