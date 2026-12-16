// Package storageguard inventories Web Storage
// (localStorage / sessionStorage) usage shapes in
// recorded HTML/JS bodies, with attention to sensitive
// key names being stored.
//
// Why it matters: anything in localStorage is readable
// by every script on the origin, so one XSS anywhere
// exfiltrates a stored token, password or secret —
// unlike an HttpOnly cookie, which script cannot read.
// localStorage also persists across sessions, so the
// secret outlives logout on a shared machine.
// sessionStorage at least dies with the tab, so the
// same shape there is inventoried quietly.
//
// Verdicts:
//   - storageguard_local_sensitive_key (loud): a
//     token/password/secret-shaped key name written to
//     localStorage (setItem, property or bracket write).
//   - storageguard_session_sensitive_key (quiet): the
//     same key shape written to sessionStorage.
//   - storageguard_storage_use (quiet): any other
//     storage operation, recorded by operation shape.
//
// Only the key CATEGORY (token/password/secret) is
// recorded — never the key name itself and never any
// stored value. Signals, not findings: the value under
// a token-shaped key may be a harmless preference, and
// the write may be dead code — a human confirms.
package storageguard

import (
	"fmt"
	"net/url"
	"regexp"
	"sort"
	"strings"

	"github.com/juraijmughal378-png/b0la-hunt3r/go/internal/models"
)

const (
	VerdictLocalSensitiveKey   = "storageguard_local_sensitive_key"
	VerdictSessionSensitiveKey = "storageguard_session_sensitive_key"
	VerdictStorageUse          = "storageguard_storage_use"
)

// maxBodyScan bounds the body scanned per response.
const maxBodyScan = 256 * 1024

// Entry is one aggregated storageguard signal. Shapes carries
// category shapes only — never values, hosts or URLs.
type Entry struct {
	Template   string
	Method     string
	Verdict    string
	Loud       bool
	Identities []string
	Hits       int
	Statuses   []int
	Shapes     []string
}

// Detail renders the human sentence for the entry.
func (e Entry) Detail() string {
	ids := strings.Join(e.Identities, ", ")
	shapes := strings.Join(e.Shapes, ", ")
	switch e.Verdict {
	case VerdictLocalSensitiveKey:
		return fmt.Sprintf("%s %s writes a sensitive-shaped key to localStorage (%s) — any script on the origin can read it back, so one XSS exfiltrates it and it persists across sessions; signal only: the value may be harmless; fix if confirmed: keep tokens/secrets in HttpOnly cookies, never Web Storage; %d hit(s), identities %s, statuses %v",
			e.Method, e.Template, shapes, e.Hits, ids, e.Statuses)
	case VerdictSessionSensitiveKey:
		return fmt.Sprintf("%s %s writes a sensitive-shaped key to sessionStorage (%s) — readable by any script on the origin while the tab lives; signal only: the value may be harmless; %d hit(s), identities %s, statuses %v",
			e.Method, e.Template, shapes, e.Hits, ids, e.Statuses)
	default:
		return fmt.Sprintf("%s %s uses Web Storage (%s) — inventoried so storage surface is visible beside the sensitive-key shapes; %d hit(s), identities %s, statuses %v",
			e.Method, e.Template, shapes, e.Hits, ids, e.Statuses)
	}
}

// Analyze inventories Web Storage usage shapes in served HTML/JS responses, loud first, then
// method, template and verdict.
func Analyze(exchanges []models.Exchange) []Entry {
	type agg struct {
		entry      Entry
		identities map[string]bool
		statuses   map[int]bool
		shapes     map[string]bool
	}
	groups := map[string]*agg{}

	for _, ex := range exchanges {
		if ex.Status < 200 || ex.Status >= 300 {
			continue
		}
		body := ex.ResponseBody
		if len(body) > maxBodyScan {
			body = body[:maxBodyScan]
		}
		// Cheap prefilter that cannot hide an executed
		// spelling: bracket/escaped/entity forms all carry
		// "torage", a \u escape or an entity reference.
		if !strings.Contains(body, "torage") &&
			!strings.Contains(body, `\u`) &&
			!strings.Contains(body, "&#") {
			continue
		}
		page, err := url.Parse(ex.URL)
		if err != nil || page.Host == "" {
			continue
		}
		template := templateOf(ex.URL)
		add := func(verdict string, loud bool, shape string) {
			method := strings.ToUpper(strings.TrimSpace(ex.Method))
			key := strings.Join([]string{method, template, verdict}, "\x00")
			g, ok := groups[key]
			if !ok {
				g = &agg{
					entry:      Entry{Template: template, Method: method, Verdict: verdict, Loud: loud},
					identities: map[string]bool{},
					statuses:   map[int]bool{},
					shapes:     map[string]bool{},
				}
				groups[key] = g
			}
			g.entry.Hits++
			g.identities[ex.IdentityLabel] = true
			g.statuses[ex.Status] = true
			if shape != "" {
				g.shapes[shape] = true
			}
		}
		scan(body, page, add)
	}

	out := []Entry{}
	for _, g := range groups {
		g.entry.Identities = sortedKeys(g.identities)
		g.entry.Statuses = sortedStatuses(g.statuses)
		g.entry.Shapes = sortedKeys(g.shapes)
		out = append(out, g.entry)
	}
	sort.Slice(out, func(i, j int) bool {
		if out[i].Loud != out[j].Loud {
			return out[i].Loud
		}
		if out[i].Method != out[j].Method {
			return out[i].Method < out[j].Method
		}
		if out[i].Template != out[j].Template {
			return out[i].Template < out[j].Template
		}
		return out[i].Verdict < out[j].Verdict
	})
	return out
}

var (
	storageOpRe     = regexp.MustCompile(`(localStorage|sessionStorage)\s*\.\s*(setItem|getItem|removeItem|clear)\s*\(`)
	dotAssignRe     = regexp.MustCompile(`(localStorage|sessionStorage)\s*\.\s*([A-Za-z_$][A-Za-z0-9_$]*)\s*(\?\?=|\|\|=|&&=|\+=|=)`)
	bracketAssignRe = regexp.MustCompile("(localStorage|sessionStorage)\\s*\\[\\s*\x01([0-9]+)\x02\\s*\\]\\s*(\\?\\?=|\\|\\|=|&&=|\\+=|=)")
	placeholderRe   = regexp.MustCompile(`^\x01([0-9]+)\x02`)
)

// scan inventories one body. add records one hit. Only
// executable code is scanned (lex.go): writes quoted in
// comments/strings/regexes/prose are inert, while bracket
// access, optional chaining, escaped identifiers, literal
// concatenation in the key and logical assignment are the
// same write.
func scan(body string, page *url.URL, add func(verdict string, loud bool, shape string)) {
	for _, snippet := range extractJS(body) {
		code, literals := lexJS(snippet)
		scanCode(code, literals, add)
	}
}

func scanCode(code string, literals []string, add func(verdict string, loud bool, shape string)) {
	for _, m := range storageOpRe.FindAllStringSubmatchIndex(code, -1) {
		if m[0] > 0 && isIdentByte(code[m[0]-1]) {
			continue // mylocalStorage is a different name
		}
		store := code[m[2]:m[3]]
		op := code[m[4]:m[5]]
		key, hasKey := literalExpr(code, literals, m[1])
		category := ""
		if hasKey {
			category = keyCategory(key)
		}
		if op == "setItem" && category != "" {
			addSensitive(store, category, add)
			continue
		}
		shape := store + ":" + op
		switch {
		case category != "":
			shape += ":" + category + "-key"
		case op != "clear" && !hasKey:
			shape += ":dynamic-key"
		}
		add(VerdictStorageUse, false, shape)
	}
	for _, m := range dotAssignRe.FindAllStringSubmatchIndex(code, -1) {
		if m[0] > 0 && isIdentByte(code[m[0]-1]) {
			continue
		}
		if m[1] < len(code) && (code[m[1]] == '=' || code[m[1]] == '>') {
			continue // == / === / => is not a write
		}
		store, prop := code[m[2]:m[3]], code[m[4]:m[5]]
		if isStorageMember(prop) {
			continue // method/length assignment, not a key write
		}
		if category := keyCategory(prop); category != "" {
			addSensitive(store, category, add)
		} else {
			add(VerdictStorageUse, false, store+":property-write")
		}
	}
	for _, m := range bracketAssignRe.FindAllStringSubmatchIndex(code, -1) {
		if m[0] > 0 && isIdentByte(code[m[0]-1]) {
			continue
		}
		if m[1] < len(code) && (code[m[1]] == '=' || code[m[1]] == '>') {
			continue
		}
		store := code[m[2]:m[3]]
		key := literalValue(literals, code[m[4]:m[5]])
		if category := keyCategory(key); category != "" {
			addSensitive(store, category, add)
		} else {
			add(VerdictStorageUse, false, store+":bracket-write")
		}
	}
}

// literalExpr reads a string literal or a concatenation
// of string literals at or after i in lexed code. A
// literal glued to a dynamic part is dynamic, not a key.
func literalExpr(code string, literals []string, i int) (string, bool) {
	i = skipSpace(code, i)
	var b strings.Builder
	for {
		m := placeholderRe.FindStringSubmatch(code[i:])
		if m == nil {
			return "", false
		}
		b.WriteString(literalValue(literals, m[1]))
		i = skipSpace(code, i+len(m[0]))
		if i < len(code) && code[i] == '+' {
			next := skipSpace(code, i+1)
			if placeholderRe.MatchString(code[next:]) {
				i = next
				continue
			}
			return "", false // dynamic concatenation
		}
		if i < len(code) && code[i] != ',' && code[i] != ')' {
			return "", false
		}
		return b.String(), true
	}
}

func skipSpace(code string, i int) int {
	for i < len(code) && (code[i] == ' ' || code[i] == '\t' ||
		code[i] == '\n' || code[i] == '\r' || code[i] == '\f' || code[i] == '\v') {
		i++
	}
	return i
}

func isIdentByte(c byte) bool {
	return c >= 'a' && c <= 'z' || c >= 'A' && c <= 'Z' ||
		c >= '0' && c <= '9' || c == '_' || c == '$' || c >= 0x80
}

// addSensitive records a sensitive-shaped key write:
// loud for localStorage, quiet for sessionStorage.
func addSensitive(store, category string, add func(verdict string, loud bool, shape string)) {
	shape := store + ":" + category + "-key"
	if store == "localStorage" {
		add(VerdictLocalSensitiveKey, true, shape)
	} else {
		add(VerdictSessionSensitiveKey, false, shape)
	}
}

// keyCategory classifies a storage key NAME into the
// token/password/secret category it resembles, or "".
// The name itself is never recorded. Matching is by name
// segment (camel/snake/kebab split) and known compounds,
// so tokenizer/secretary/passwordless and metadata keys
// (token_type, jwt_issuer, password_hint) are not
// sensitive, while accessToken/client_secret/apiKey are.
func keyCategory(key string) string {
	segments := keySegments(key)
	if len(segments) == 0 {
		return ""
	}
	if metadataSegments[segments[len(segments)-1]] && len(segments) > 1 {
		return ""
	}
	// Whole-key shapes with no keyword segment.
	if len(segments) == 1 {
		switch segments[0] {
		case "auth", "bearer", "authorization":
			return "token"
		}
	}
	// Password wins over secret wins over token.
	for _, category := range []struct {
		name     string
		keywords []string
	}{
		{"password", []string{"password", "passwd", "pwd"}},
		{"secret", []string{"secret", "apikey", "privatekey",
			"credential", "credentials"}},
		{"token", []string{"token", "jwt"}},
	} {
		for _, seg := range segments {
			for _, kw := range category.keywords {
				if segmentMatches(seg, kw) {
					return category.name
				}
			}
		}
	}
	return ""
}

// metadataSegments are trailing name segments that make
// a key metadata about a credential, not the credential.
var metadataSegments = map[string]bool{
	"type": true, "expiry": true, "expires": true,
	"expiration": true, "issuer": true, "hint": true,
	"question": true, "count": true, "length": true,
	"enabled": true, "mode": true, "policy": true,
	"format": true, "version": true, "url": true,
	"endpoint": true, "required": true, "strength": true,
	"visible": true, "visibility": true, "state": true,
	"name": true, "label": true,
}

// segmentMatches reports whether one name segment is the
// keyword, a compound ending in it (accesstoken,
// clientsecret, userpassword), or the keyword plus a
// value-ish suffix (tokenvalue, secretkey, passwordhash).
// Tokenizer, secretary and passwordless match none.
func segmentMatches(seg, kw string) bool {
	seg = strings.TrimRight(seg, "0123456789")
	if seg == kw {
		return true
	}
	if strings.HasSuffix(seg, kw) && len(seg) > len(kw) {
		return true
	}
	if strings.HasPrefix(seg, kw) {
		switch seg[len(kw):] {
		case "value", "key", "hash", "code", "data", "string", "text":
			return true
		}
	}
	return false
}

// keySegments splits a key name on non-alphanumerics and
// camel-case transitions, lower-cased. Adjacent
// api/private + key segments fuse into apikey/privatekey.
func keySegments(key string) []string {
	var segments []string
	var cur strings.Builder
	flush := func() {
		if cur.Len() > 0 {
			segments = append(segments, strings.ToLower(cur.String()))
			cur.Reset()
		}
	}
	runes := []rune(key)
	for i, r := range runes {
		if !(r >= 'a' && r <= 'z' || r >= 'A' && r <= 'Z' ||
			r >= '0' && r <= '9') {
			flush()
			continue
		}
		if r >= 'A' && r <= 'Z' && cur.Len() > 0 {
			prev := runes[i-1]
			nextLower := i+1 < len(runes) &&
				runes[i+1] >= 'a' && runes[i+1] <= 'z'
			if prev >= 'a' && prev <= 'z' || prev >= '0' && prev <= '9' ||
				(prev >= 'A' && prev <= 'Z' && nextLower) {
				flush()
			}
		}
		cur.WriteRune(r)
	}
	flush()
	fused := segments[:0]
	for i := 0; i < len(segments); i++ {
		if (segments[i] == "api" || segments[i] == "private") &&
			i+1 < len(segments) && segments[i+1] == "key" {
			fused = append(fused, segments[i]+"key")
			i++
			continue
		}
		fused = append(fused, segments[i])
	}
	return fused
}

func isStorageMember(prop string) bool {
	switch prop {
	case "setItem", "getItem", "removeItem", "clear", "key", "length":
		return true
	}
	return false
}

// templateOf collapses ID-like path segments so the same
// page groups together; matrix parameters are dropped.
func templateOf(raw string) string {
	u, err := url.Parse(raw)
	if err != nil || u.Path == "" {
		return "/"
	}
	parts := []string{}
	for _, seg := range strings.Split(u.Path, "/") {
		if seg == "" {
			continue
		}
		if i := strings.Index(seg, ";"); i >= 0 {
			seg = seg[:i]
		}
		if seg == "" {
			continue
		}
		if isIDShaped(seg) {
			parts = append(parts, "{id}")
		} else {
			parts = append(parts, models.FoldPathSegment(seg))
		}
	}
	if len(parts) == 0 {
		return "/"
	}
	return "/" + strings.Join(parts, "/")
}

func isIDShaped(seg string) bool {
	if isAllDigits(seg) {
		return true
	}
	if len(seg) == 36 && seg[8] == '-' && seg[13] == '-' &&
		seg[18] == '-' && seg[23] == '-' {
		return true
	}
	if len(seg) == 24 {
		for _, r := range seg {
			if !(r >= '0' && r <= '9' || r >= 'a' && r <= 'f' || r >= 'A' && r <= 'F') {
				return false
			}
		}
		return true
	}
	return false
}

func isAllDigits(s string) bool {
	for _, r := range s {
		if r < '0' || r > '9' {
			return false
		}
	}
	return s != ""
}

func sortedKeys(m map[string]bool) []string {
	out := make([]string, 0, len(m))
	for k := range m {
		out = append(out, k)
	}
	sort.Strings(out)
	return out
}

func sortedStatuses(m map[int]bool) []int {
	out := make([]int, 0, len(m))
	for k := range m {
		out = append(out, k)
	}
	sort.Ints(out)
	return out
}
