package cspreportguard

import (
	"crypto/sha256"
	"encoding/hex"
	"strings"
	"unicode/utf8"

	"github.com/juraijmughal378-png/b0la-hunt3r/go/internal/models"
)

// Output scrubbing parity with cspguard (wave15): this
// module predated the 2026-12-19 sibling sweep, so a
// secret/email identity, a credential recorded as the
// method, lookalike spellings and credential/ID path
// segments reached Entry/Detail verbatim or split one
// route into twins. The helpers below are the cspguard
// shapes, kept in step deliberately.

// foldLookalikes folds fullwidth ASCII and Cyrillic/Greek
// homoglyph letters to the Latin letter they imitate and
// drops format/bidi/variation characters, so lookalike
// spellings aggregate with the plain spelling instead of
// splitting one identity/method/route into twins
// (hardening 2026-12-19, sibling-module sweep). A
// legitimately non-Latin name partially folds — the same
// deliberate tradeoff as shadow/tenantid.
func foldLookalikes(s string) string {
	var b strings.Builder
	for _, r := range s {
		switch {
		case isFormatRune(r):
			// dropped
		case r >= '\uff01' && r <= '\uff5e':
			b.WriteRune(r - 0xfee0)
		case r == '\u3000':
			b.WriteByte(' ')
		case r == '\u3002' || r == '\uff0e' || r == '\uff61':
			b.WriteByte('.')
		default:
			if folded, ok := homoglyphs[r]; ok {
				b.WriteRune(folded)
			} else if folded, ok := foldMathCircled(r); ok {
				b.WriteRune(folded)
			} else if folded, ok := foldExtraDisguise(r); ok {
				b.WriteRune(folded)
			} else {
				b.WriteRune(r)
			}
		}
	}
	return b.String()
}

var homoglyphs = map[rune]rune{
	'а': 'a', 'е': 'e', 'о': 'o', 'р': 'p', 'с': 'c', 'х': 'x', 'у': 'y',
	'к': 'k', 'і': 'i', 'ѕ': 's',
	'А': 'A', 'В': 'B', 'Е': 'E', 'К': 'K', 'М': 'M', 'Н': 'H', 'О': 'O',
	'Р': 'P', 'С': 'C', 'Т': 'T', 'Х': 'X',
	'α': 'a', 'ε': 'e', 'ι': 'i', 'κ': 'k', 'ν': 'v', 'ο': 'o',
	'ρ': 'p', 'τ': 't', 'χ': 'x', 'ω': 'w',
}

func isFormatRune(r rune) bool {
	switch {
	case r == 0x00ad || r == 0x061c || r == 0x180e || r == 0xfeff:
		return true
	case r >= 0x200b && r <= 0x200f:
		return true
	case r >= 0x202a && r <= 0x202e:
		return true
	case r >= 0x2060 && r <= 0x2064:
		return true
	case r >= 0x2066 && r <= 0x206f:
		return true
	case r >= 0xfe00 && r <= 0xfe0f:
		return true
	case r == 0x034f || r == 0x115f || r == 0x1160 ||
		r == 0x17b4 || r == 0x17b5 || r == 0xffa0 ||
		r >= 0xe0020 && r <= 0xe007f ||
		r >= 0xe0100 && r <= 0xe01ef:
		return true
	}
	return false
}

// containsSecretShape reports whether s carries a
// credential shape anywhere: a known provider prefix
// glued into other text, or a token-shaped field.
func containsSecretShape(s string) bool {
	s = foldLookalikes(s)
	lower := strings.ToLower(s)
	for _, prefix := range []string{
		"sk-live-", "sk-proj-", "ghp_", "gho_", "ghu_", "ghs_",
		"ghr_", "github_pat_", "glpat-", "xoxb-", "xoxp-",
		"xoxa-", "xoxr-", "xoxs-", "-----begin",
		"sk-", "sk_live_", "rk_live_", "whsec_", "npm_",
		"hf_", "pypi-", "xoxe-", "ghp-", "gho-",
	} {
		if strings.Contains(lower, prefix) {
			return true
		}
	}
	for _, field := range strings.FieldsFunc(s, func(r rune) bool {
		return r == ' ' || r == '\t' || r == '/' || r == ':' ||
			r == '|' || r == ',' || r == ';'
	}) {
		if len(field) >= 16 &&
			(strings.HasPrefix(field, "AKIA") ||
				strings.HasPrefix(field, "ASIA") ||
				strings.HasPrefix(field, "AIza")) {
			return true
		}
		if models.IsTokenPathSegment(field) {
			return true
		}
	}
	return false
}

func isEmailShaped(s string) bool {
	// No dot required after the @: alice@intranet is
	// still address-shaped (2026-12-28), in any field.
	for _, field := range strings.Fields(s) {
		if at := strings.LastIndex(field, "@"); at > 0 && at < len(field)-1 {
			return true
		}
	}
	return false
}

func shortHash(s string) string {
	sum := sha256.Sum256([]byte(s))
	return hex.EncodeToString(sum[:4])
}

// cleanIdentity normalises an identity label for
// aggregation and Detail: lookalikes fold, case folds,
// whitespace collapses, so padding or a bidi twin cannot
// split one identity or inject a fake detail line.
// Secret/email-shaped labels render {redacted}~hash so
// distinct labels stay distinct without printing the
// credential; over-long labels cap with a hash suffix.
// An empty result is not an identity.
func cleanIdentity(label string) string {
	// Commas/semicolons cannot forge a multi-identity
	// list in Detail (2026-12-28).
	label = strings.NewReplacer(",", " ", ";", " ").Replace(label)
	folded := strings.ToLower(strings.Join(
		strings.Fields(foldLookalikes(label)), " "))
	if folded == "" {
		return ""
	}
	credentialPrefixed := false
	for _, field := range strings.Fields(folded) {
		if credentialPrefixedValue(field) {
			credentialPrefixed = true
		}
	}
	if containsSecretShape(folded) || isEmailShaped(folded) || credentialPrefixed ||
		credentialNameValue(folded) {
		return "{redacted}~" + shortHash(folded)
	}
	if utf8.RuneCountInString(folded) > 128 {
		return string([]rune(folded)[:128]) + "~" + shortHash(folded)
	}
	return folded
}

// cleanMethod normalises a recorded method: lookalikes
// fold, control bytes vanish (a NUL inside PO\x00ST is
// recording noise, not a different method), upper case.
// A credential recorded as the method, an over-long
// method, or one carrying non-method characters renders
// {redacted} instead of leaking.
func cleanMethod(method string) string {
	method = foldLookalikes(method)
	method = strings.Map(func(r rune) rune {
		if r < 0x20 || r == 0x7f {
			return -1
		}
		return r
	}, method)
	method = strings.ToUpper(strings.Join(strings.Fields(method), " "))
	if method == "" {
		return ""
	}
	if containsSecretShape(method) ||
		utf8.RuneCountInString(method) > 16 ||
		strings.ContainsFunc(method, func(r rune) bool {
			return !(r >= 'A' && r <= 'Z' || r >= '0' && r <= '9' || r == '-')
		}) {
		return "{redacted}"
	}
	return method
}

// mediaEssence returns the lower-cased media-type
// essence of a Content-Type value, or "" when the value
// carries no parseable essence ("; charset=utf-8",
// "text / html", a BOM glued to the type). An
// unparseable essence is not an explicit non-HTML type:
// browsers fall back to sniffing, so neither may this
// module suppress a meta policy or a missing-policy
// verdict on it (wave15).
func mediaEssence(ct string) string {
	ct = strings.Map(func(r rune) rune {
		if r == 0x2215 || r == 0x2044 || r == 0x29f5 {
			return '/'
		}
		return r
	}, foldLookalikes(ct))
	essence, _, _ := strings.Cut(ct, ";")
	essence = strings.TrimSpace(essence)
	typ, sub, ok := strings.Cut(essence, "/")
	if !ok || !isMediaToken(typ) || !isMediaToken(sub) {
		return ""
	}
	return strings.ToLower(essence)
}

func isMediaToken(s string) bool {
	if s == "" {
		return false
	}
	for i := 0; i < len(s); i++ {
		c := s[i]
		if c >= 'a' && c <= 'z' || c >= 'A' && c <= 'Z' ||
			c >= '0' && c <= '9' ||
			strings.ContainsRune("!#$%&'*+-.^_`|~", rune(c)) {
			continue
		}
		return false
	}
	return true
}

// explicitNonHTML reports whether a captured content type
// says this body is not an HTML document. An unparseable
// essence decides nothing (wave15, see mediaEssence).
// contentTypeValue reads the recorded Content-Type with
// header-name drift folding (2026-12-28).
func contentTypeValue(ex models.Exchange) (string, bool) {
	// Duplicate Content-Type headers combine into one
	// comma-joined value in a browser; the combination
	// is unparseable as a media type, so sniffing
	// decides instead of whichever header came first
	// (2026-12-28 second pass).
	var values []string
	for _, h := range ex.ResponseHeaders {
		if h.Present && h.Value != "" &&
			normalizeHeaderName(h.Name) == "content-type" {
			values = append(values, h.Value)
		}
	}
	if len(values) == 0 {
		return "", false
	}
	return strings.Join(values, ", "), true
}

func explicitNonHTML(ex models.Exchange) bool {
	ct, ok := contentTypeValue(ex)
	if !ok {
		return false
	}
	essence := mediaEssence(ct)
	return essence != "" && essence != "text/html"
}

func isHTML(ex models.Exchange, body string) bool {
	if ct, ok := contentTypeValue(ex); ok {
		if essence := mediaEssence(ct); essence != "" {
			return essence == "text/html"
		}
	}
	return htmlSniffRe.MatchString(body)
}

// displayTemplate scrubs a stored template segment by
// segment for Detail, so hand-built entries get the same
// treatment as Analyze output.
func displayTemplate(template string) string {
	if template == "" {
		return "/"
	}
	parts := []string{}
	total := 0
	for _, seg := range strings.Split(template, "/") {
		if seg == "" {
			continue
		}
		shown := displaySegment(seg)
		total += len(shown) + 1
		if total > 512 {
			// Bound the rendered template so a long
			// recorded route (or hand-built entry)
			// cannot mint an unbounded Detail line;
			// aggregation keeps the full template.
			parts = append(parts, "{redacted}")
			break
		}
		parts = append(parts, shown)
	}
	if len(parts) == 0 {
		return "/"
	}
	return "/" + strings.Join(parts, "/")
}

var credentialSegmentNames = map[string]bool{
	"password": true, "passwd": true, "pwd": true,
	"secret": true, "token": true, "apikey": true,
	"api-key": true, "auth": true, "session": true,
	"sid": true, "csrf": true, "otp": true,
	"credential": true, "authorization": true,
	"user": true, "username": true, "root": true,
}

// displaySegment renders one path segment for a template:
// lookalikes fold, secret/credential-bearing and over-long
// segments redact, identifier spellings (bare, prefixed,
// signed, colon sub-action, extension) fold to {id} forms,
// and ordinary route structure survives.
func displaySegment(seg string) string {
	seg = foldLookalikes(seg)
	if utf8.RuneCountInString(seg) > 128 {
		return "{redacted}"
	}
	if strings.HasPrefix(seg, "{") && strings.HasSuffix(seg, "}") &&
		len(seg) > 2 {
		inner := seg[1 : len(seg)-1]
		if containsSecretShape(inner) || credentialPrefixedValue(inner) ||
			models.IsTokenPathSegment(inner) {
			return "{redacted}"
		}
		if isIDShaped(inner) {
			return "{id}"
		}
		return seg
	}
	if name, _, ok := strings.Cut(seg, "="); ok &&
		isCredentialSegmentName(name) {
		return strings.ToLower(foldLookalikes(name)) + "={redacted}"
	}
	if name, _, ok := strings.Cut(seg, ":"); ok &&
		isCredentialSegmentName(name) {
		return "{redacted}"
	}
	if isUserPasswordSegment(seg) {
		return "{redacted}"
	}
	// A glued identifier value must not ride through on
	// the route shape around it: x=<uuid>, 42:<uuid>,
	// usr-<uuid> and name=<email> fold the value half
	// (wave15; the bare/prefixed rules below kept most
	// of a UUID verbatim).
	if name, value, ok := strings.Cut(seg, "="); ok && value != "" {
		switch {
		case isIDShaped(value):
			return name + "={id}"
		case isEmailShaped(value) || containsSecretShape(value) ||
			models.IsTokenPathSegment(value):
			return name + "={redacted}"
		}
	}
	if left, right, ok := strings.Cut(seg, ":"); ok && right != "" {
		switch {
		case isIDShaped(right):
			if isIDShaped(left) {
				left = "{id}"
			}
			return left + ":{id}"
		case isEmailShaped(right) || containsSecretShape(right) ||
			models.IsTokenPathSegment(right):
			if isIDShaped(left) {
				left = "{id}"
			}
			return left + ":{redacted}"
		}
	}
	if containsSecretShape(seg) || isEmailShaped(seg) ||
		credentialPrefixedValue(seg) || credentialNameValue(seg) {
		return "{redacted}"
	}
	if folded, ok := foldGluedUUID(seg); ok {
		return cleanSegment(folded)
	}
	if folded, ok := foldIDSegment(seg); ok {
		return folded
	}
	return cleanSegment(models.FoldPathSegment(seg))
}

// foldGluedUUID replaces a UUID embedded in a segment
// (usr-<uuid>, doc_<uuid>) with {id}, keeping the route
// shape around it.
func foldGluedUUID(seg string) (string, bool) {
	for i := 0; i+36 <= len(seg); i++ {
		cand := seg[i : i+36]
		if cand[8] != '-' || cand[13] != '-' ||
			cand[18] != '-' || cand[23] != '-' {
			continue
		}
		hex := true
		for j := 0; j < len(cand); j++ {
			c := cand[j]
			if c == '-' {
				continue
			}
			if !(c >= '0' && c <= '9' || c >= 'a' && c <= 'f' ||
				c >= 'A' && c <= 'F') {
				hex = false
				break
			}
		}
		if hex {
			return seg[:i] + "{id}" + seg[i+36:], true
		}
	}
	return "", false
}

// foldIDSegment folds identifier spellings the bare
// numeric/UUID/ObjectId rule misses: signed numbers,
// prefixed sequential IDs (usr_41, doc-9), and an ID with
// a colon sub-action or file extension (42:cancel,
// 42.json), keeping the route shape around the value.
func foldIDSegment(seg string) (string, bool) {
	if isIDShaped(seg) {
		return "{id}", true
	}
	if len(seg) > 1 && (seg[0] == '-' || seg[0] == '+') &&
		isAllDigits(seg[1:]) {
		return "{id}", true
	}
	if left, right, ok := strings.Cut(seg, ":"); ok &&
		right != "" && isIDShaped(left) {
		return "{id}:" + right, true
	}
	if i := strings.LastIndex(seg, "."); i > 0 &&
		isAllDigits(seg[:i]) && isAllLetters(seg[i+1:]) {
		return "{id}." + seg[i+1:], true
	}
	if i := strings.LastIndexAny(seg, "-_"); i > 0 &&
		isAllDigits(seg[i+1:]) && hasLetter(seg[:i]) {
		return seg[:i+1] + "{id}", true
	}
	return "", false
}

func isAllLetters(s string) bool {
	for _, r := range s {
		if !(r >= 'a' && r <= 'z' || r >= 'A' && r <= 'Z') {
			return false
		}
	}
	return s != ""
}

func hasLetter(s string) bool {
	for _, r := range s {
		if r >= 'a' && r <= 'z' || r >= 'A' && r <= 'Z' {
			return true
		}
	}
	return false
}

// cleanShape keeps only the generated shape vocabulary
// (lower-case words joined by ':'/'-') for Detail, so a
// hand-built entry cannot smuggle a secret or a fake
// detail line through Shapes (wave15).
func cleanShape(shape string) string {
	if shape == "" || len(shape) > 128 ||
		containsSecretShape(shape) {
		return "{redacted}"
	}
	for i := 0; i < len(shape); i++ {
		c := shape[i]
		if c >= 'a' && c <= 'z' || c >= '0' && c <= '9' ||
			c == ':' || c == '-' || c == '.' {
			continue
		}
		return "{redacted}"
	}
	return shape
}

// foldMathCircled folds mathematical alphanumeric and
// circled/parenthesised letters to the ASCII letter
// they imitate (cspguard parity, 2026-12-28).
func foldMathCircled(r rune) (rune, bool) {
	for _, base := range []rune{
		0x1d400, 0x1d434, 0x1d468, 0x1d49c, 0x1d4d0,
		0x1d504, 0x1d538, 0x1d56c, 0x1d5a0, 0x1d5d4,
		0x1d608, 0x1d63c, 0x1d670,
	} {
		if r >= base && r < base+26 {
			return 'A' + r - base, true
		}
		if r >= base+26 && r < base+52 {
			return 'a' + r - base - 26, true
		}
	}
	switch {
	case r >= 0x24b6 && r <= 0x24cf:
		return 'A' + r - 0x24b6, true
	case r >= 0x24d0 && r <= 0x24e9:
		return 'a' + r - 0x24d0, true
	case r >= 0x249c && r <= 0x24b5:
		return 'a' + r - 0x249c, true
	}
	return r, false
}
