package stateverify

// Method-override tunnel gate (2026-12-25, lane E).
//
// The replay engine allows known-verb _method tunnels
// under the write opt-in and sends identity material
// verbatim, so without this gate the effective verb can
// differ from the verb the verdict binds (mirrors bfla's
// bound-function rule, 2026-12-24):
//   - an owner identity carrying X-HTTP-Method-Override:
//     DELETE turns the phase-1 snapshot GET into a delete
//     that destroys the canary before the write under test;
//   - an attacker identity overriding DELETE to GET
//     manufactures a NOT_CONFIRMED "defended" verdict for a
//     function never invoked;
//   - a recorded write/restore tunnelling a different verb
//     (_method / method_override in query, matrix parameter,
//     form body or JSON field) misbinds the finding class
//     and the cleanup shape (a PUT that really deletes, a
//     restore that really deletes during cleanup).
//
// Record the real method instead. A tunnel naming the
// recorded verb itself invokes the bound function and
// stays allowed.

import (
	"fmt"
	"net/url"
	"regexp"
	"strings"

	"github.com/juraijmughal378-png/b0la-hunt3r/go/internal/models"
)

// methodOverrideHeader names headers that turn the
// recorded verb into a different effective verb on
// servers honouring them (mirrors bfla/replay; separator
// spellings fold like the engine's header normalisation).
func methodOverrideHeader(name string) bool {
	n := strings.NewReplacer("_", "-", ".", "-").
		Replace(strings.ToLower(strings.TrimSpace(name)))
	switch n {
	case "x-http-method-override", "x-method-override",
		"x-original-method", "x-http-method", "x-method",
		"-method":
		return true
	}
	return false
}

// identityOverrideRefusal refuses method-override material
// in either identity: identity headers are sent verbatim
// on every leg that identity presents (snapshot, write,
// restore), so the effective verb would differ per leg
// from the recorded one the verdict binds.
func identityOverrideRefusal(identities ...models.Identity) error {
	for _, id := range identities {
		for name := range id.AuthHeaders {
			if methodOverrideHeader(name) {
				return fmt.Errorf("stateverify: identity %q carries method-override header %q; the effective method would differ from the recorded method being bound", id.Label, name)
			}
		}
	}
	return nil
}

// Tunnel names other frameworks honour beside _method /
// method_override (2026-12-26): the override header names
// sent as form/JSON fields, and http_method_override.
var jsonMethodTunnelRe = regexp.MustCompile(
	`(?i)["'](_method|method_override|http_method_override|x-http-method-override|x-method-override)["']\s*:\s*(?:\[\s*)?["']([^"']*)["']`)

var jsonUnicodeEscapeRe = regexp.MustCompile(`\\u([0-9a-fA-F]{4})`)

// decodeJSONUnicodeEscapes folds \uXXXX escapes to the
// runes a JSON parser would produce, for tunnel scanning
// only: "\u005fmethod" is "_method" to the server, and
// the raw-text pattern alone let it through (2026-12-26;
// mirrors replay lane J). The body sent is never rewritten.
func decodeJSONUnicodeEscapes(s string) string {
	if !strings.Contains(s, `\u`) {
		return s
	}
	return jsonUnicodeEscapeRe.ReplaceAllStringFunc(s, func(m string) string {
		var n int
		for _, c := range m[2:] {
			n *= 16
			switch {
			case c >= '0' && c <= '9':
				n += int(c - '0')
			case c >= 'a' && c <= 'f':
				n += int(c-'a') + 10
			default:
				n += int(c-'A') + 10
			}
		}
		if n == 0 {
			return "\x00"
		}
		return string(rune(n))
	})
}

func tunnelName(name string) bool {
	for _, known := range []string{
		"_method", "method_override", "http_method_override",
		"x-http-method-override", "x-method-override",
	} {
		if strings.EqualFold(name, known) {
			return true
		}
	}
	return false
}

// tunnelMismatchVerb returns the first non-empty verb an
// _method / method_override tunnel names in the leg's URL
// (query or matrix parameter) or body (form field or JSON
// field) that differs from the leg's recorded method, or
// "" when every tunnelled verb is the recorded method.
// Every occurrence is scanned: frameworks disagree on
// first-vs-last duplicate wins.
func tunnelMismatchVerb(leg models.Exchange) string {
	recorded := strings.ToUpper(strings.TrimSpace(leg.Method))
	var verbs []string
	path := leg.URL
	if i := strings.IndexAny(path, "?#"); i >= 0 {
		path = path[:i]
	}
	for _, seg := range strings.Split(path, "/") {
		if i := strings.IndexByte(seg, ';'); i >= 0 {
			verbs = append(verbs, tunnelVerbsIn(seg[i+1:])...)
		}
	}
	if i := strings.IndexByte(leg.URL, '?'); i >= 0 {
		q := leg.URL[i+1:]
		if j := strings.IndexByte(q, '#'); j >= 0 {
			q = q[:j]
		}
		verbs = append(verbs, tunnelVerbsIn(q)...)
	}
	verbs = append(verbs, tunnelVerbsIn(leg.RequestBody)...)
	for _, m := range jsonMethodTunnelRe.FindAllStringSubmatch(decodeJSONUnicodeEscapes(leg.RequestBody), -1) {
		if v := strings.ToUpper(strings.TrimSpace(m[2])); v != "" {
			verbs = append(verbs, v)
		}
	}
	for _, v := range verbs {
		if v != recorded {
			return v
		}
	}
	return ""
}

// tunnelVerbsIn extracts _method / method_override verbs
// from one &- or ;-separated pair list. Names are
// percent-decoded, bracketed spellings (_method[]) count,
// and matching is case-insensitive.
func tunnelVerbsIn(pairs string) []string {
	var out []string
	for _, pair := range strings.FieldsFunc(pairs, func(r rune) bool {
		return r == '&' || r == ';'
	}) {
		name, value, _ := strings.Cut(pair, "=")
		if un, err := url.QueryUnescape(name); err == nil {
			name = un
		}
		name = strings.TrimSpace(name)
		if i := strings.IndexByte(name, '['); i >= 0 {
			name = name[:i]
		}
		if !tunnelName(name) {
			continue
		}
		if un, err := url.QueryUnescape(value); err == nil {
			value = un
		}
		if v := strings.ToUpper(strings.TrimSpace(value)); v != "" {
			out = append(out, v)
		}
	}
	return out
}

// legTunnelRefusal refuses a recorded write/restore leg
// carrying an override header or tunnelling a different
// verb than it records.
func legTunnelRefusal(kind string, leg models.Exchange) error {
	for _, h := range leg.RequestHeaders {
		if h.Present && methodOverrideHeader(h.Name) {
			return fmt.Errorf("stateverify: recorded %s header %q is a method-override header; record the real method instead", kind, h.Name)
		}
	}
	if verb := tunnelMismatchVerb(leg); verb != "" {
		return fmt.Errorf("stateverify: recorded %s tunnels method %s via _method/method_override; record the real method instead of %s so the bound verb is the invoked verb",
			kind, verb, strings.ToUpper(strings.TrimSpace(leg.Method)))
	}
	return nil
}
