package storageguard

import (
	"regexp"
	"strings"
)

// Hardening 2026-12-29: an imported binding named like
// a storage/global name shadows the bare global (the
// module's local value is what a bare use reads), the
// same rule indexeddbguard applies. Importing under
// another name, or a side-effect import, binds nothing
// here; the module specifier is a literal placeholder
// in lexed code. document.defaultView handling lives in
// isGlobalPath; document joins the shadow name list so
// a local document cannot pose as the page document.

var importClauseRe = regexp.MustCompile(
	`\bimport\s+(?:type\s+)?([^\x01;]*?)\s+from\s*\x01`)

// importShadowNames returns the shadow-list names a
// static import binds locally in this snippet.
func importShadowNames(code string) []string {
	var out []string
	add := func(name string) {
		if isShadowName(name) || name == "document" {
			out = append(out, name)
		}
	}
	for _, m := range importClauseRe.FindAllStringSubmatch(code, -1) {
		clause := strings.TrimSpace(m[1])
		if i := strings.Index(clause, "{"); i >= 0 {
			head := strings.TrimSpace(
				strings.TrimSuffix(strings.TrimSpace(clause[:i]), ","))
			add(head)
			end := strings.LastIndex(clause, "}")
			if end < i {
				continue
			}
			for _, entry := range strings.Split(clause[i+1:end], ",") {
				fields := strings.Fields(entry)
				if len(fields) > 1 && fields[0] == "type" &&
					fields[1] != "as" {
					fields = fields[1:]
				}
				switch {
				case len(fields) == 1:
					add(fields[0])
				case len(fields) == 3 && fields[1] == "as":
					add(fields[2])
				}
			}
			continue
		}
		fields := strings.Fields(clause)
		switch {
		case len(fields) == 1:
			add(fields[0])
		case len(fields) == 3 && fields[0] == "*" &&
			fields[1] == "as":
			add(fields[2])
		case len(fields) > 0:
			add(strings.TrimSuffix(fields[0], ","))
		}
	}
	return out
}
