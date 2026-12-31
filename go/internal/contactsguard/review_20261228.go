package contactsguard

import (
	"github.com/juraijmughal378-png/b0la-hunt3r/go/internal/regexcache"
	"regexp"
	"strings"
)

// Review 2026-12-28: Reflect.apply(member, receiver,
// args) invokes the member with that receiver, so
// Reflect.apply(navigator.contacts.select,
// navigator.contacts, [['email']]) is the same Contact
// Picker shape as the direct and .call/.apply spellings
// already counted. Bracket/optional spellings reach here
// already normalised to dot form by lexJS; tracked
// aliases (nav, contacts object, extracted method) are
// the same shape through Reflect.apply too.
var reflectApplyPrefix = globalQualifier + `Reflect\s*\.\s*apply\s*\(\s*\(?\s*`

var reflectDirectRe = regexp.MustCompile(reflectApplyPrefix + navigatorQualifier +
	`\s*\.\s*contacts\s*\.\s*(select|getProperties)\b`)

// scanReflectApply emits for Reflect.apply spellings.
// boundaryBefore keeps foo.Reflect / foo.window.Reflect
// inert, matching the direct patterns' lookalike rule.
func scanReflectApply(code string, emitMethod func(string)) {
	if !strings.Contains(code, "Reflect") {
		return
	}
	for _, m := range reflectDirectRe.FindAllStringSubmatchIndex(code, -1) {
		if boundaryBefore(code, m[0]) {
			emitMethod(code[m[2]:m[3]])
		}
	}
	nav, contacts, bound, method := collectAliases(code)
	for _, name := range nav {
		re := regexcache.MustCompile(reflectApplyPrefix + regexp.QuoteMeta(name) +
			`\s*\.\s*contacts\s*\.\s*(select|getProperties)\b`)
		for _, m := range re.FindAllStringSubmatchIndex(code, -1) {
			if boundaryBefore(code, m[0]) {
				emitMethod(code[m[2]:m[3]])
			}
		}
	}
	for _, name := range contacts {
		re := regexcache.MustCompile(reflectApplyPrefix + regexp.QuoteMeta(name) +
			`\s*\.\s*(select|getProperties)\b`)
		for _, m := range re.FindAllStringSubmatchIndex(code, -1) {
			if boundaryBefore(code, m[0]) {
				emitMethod(code[m[2]:m[3]])
			}
		}
	}
	// An extracted (unbound or bound) method handed to
	// Reflect.apply with the contacts receiver runs; a
	// bare extracted call would throw, so only this
	// indirection is added for method aliases.
	for name, meth := range bound {
		scanReflectApplyName(code, name, func() { emitMethod(meth) })
	}
	for name, meth := range method {
		if _, dup := bound[name]; dup {
			continue // bound binding already scanned above
		}
		scanReflectApplyName(code, name, func() { emitMethod(meth) })
	}
}

func scanReflectApplyName(code, name string, emit func()) {
	re := regexcache.MustCompile(reflectApplyPrefix + regexp.QuoteMeta(name) + `\b`)
	for _, m := range re.FindAllStringIndex(code, -1) {
		if boundaryBefore(code, m[0]) {
			emit()
		}
	}
}
