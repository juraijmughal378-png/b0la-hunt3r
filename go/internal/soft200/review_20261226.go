package soft200

// Held-out probing (2026-12-26). Refusal shapes that
// judged inconclusive instead of enforced: HTML login
// walls, WAF/captcha block pages, maintenance pages, a
// meta-refresh to /login, an empty SPA shell, and
// framework envelopes (Laravel "Unauthenticated.", Rails
// sign-in, OAuth invalid_token with error_description).
// Identical-body proof missed rotation of cursors,
// deploy/rate-limit/timing/viewer labels and relative
// labels, and spelling variants (stringly-typed scalars,
// entity/email-domain case, set-like array order). A
// transaction record's timestamp masked as fetch
// bookkeeping — the false-bypass direction.
//
// Every HTML refusal shape is guarded by low
// non-boilerplate visible content: a data page carrying a
// header login form or a comment captcha stays data, and
// owner data inside a refusal still defeats enforced via
// ownerDataInBody in JudgeEnforcement. Ad copy is
// deliberately NOT masked here: differ's profile triage
// may collapse an ad slot, proof-grade identical-body
// may not, because private copy under an "ad" label is
// indistinguishable from a creative.

import (
	"encoding/json"
	"regexp"
	"strconv"
	"strings"
)

// htmlBoilerplateWords are visible words a refusal/shell
// page legitimately carries. Content beyond a small count
// of other words means the page carries data.
var htmlBoilerplateWords = map[string]bool{
	"sign": true, "in": true, "log": true, "login": true,
	"logout": true, "password": true, "email": true,
	"username": true, "user": true, "name": true,
	"forgot": true, "register": true, "create": true,
	"account": true, "welcome": true, "back": true,
	"remember": true, "me": true, "submit": true,
	"continue": true, "or": true, "with": true,
	"google": true, "facebook": true, "apple": true,
	"github": true, "please": true, "enter": true,
	"your": true, "verify": true, "human": true,
	"are": true, "you": true, "a": true, "robot": true,
	"captcha": true, "attention": true, "required": true,
	"sorry": true, "have": true, "been": true,
	"blocked": true, "access": true, "to": true,
	"this": true, "page": true, "has": true,
	"denied": true, "checking": true, "browser": true,
	"down": true, "for": true, "maintenance": true,
	"we": true, "will": true, "be": true, "soon": true,
	"under": true, "scheduled": true, "app": true,
	"loading": true, "home": true, "search": true,
	"menu": true, "help": true, "support": true,
	"privacy": true, "terms": true, "of": true,
	"service": true, "copyright": true, "all": true,
	"rights": true, "reserved": true, "cloudflare": true,
	"ray": true, "id": true, "performance": true,
	"security": true, "by": true, "enable": true,
	"javascript": true, "cookies": true, "challenge": true,
	"unusual": true, "traffic": true, "from": true,
	"computer": true, "network": true, "try": true,
	"again": true, "later": true, "error": true,
	"forbidden": true, "unauthorized": true, "not": true,
	"found": true, "the": true, "an": true, "and": true,
	"is": true, "it": true, "if": true, "do": true,
	"unable": true, "one": true, "more": true,
	"step": true, "complete": true, "action": true,
	"below": true, "click": true, "button": true,
	"seconds": true, "redirecting": true, "wait": true,
}

var (
	htmlScriptStyleRe = regexp.MustCompile(
		`(?is)<(script|style)\b[^>]*>.*?</(script|style)\s*>`)
	htmlTagRe        = regexp.MustCompile(`(?s)<[^>]*>`)
	metaRefreshLogin = regexp.MustCompile(
		`(?i)<meta\b[^>]*http-equiv\s*=\s*["']?refresh["']?[^>]*url\s*=\s*["']?[^"'>\s]*(?:/login|/signin|/sign-in|/auth)`)
)

// visibleNonBoilerplateWords counts visible words outside
// the refusal boilerplate set.
func visibleNonBoilerplateWords(body string) int {
	text := htmlScriptStyleRe.ReplaceAllString(body, " ")
	text = htmlTagRe.ReplaceAllString(text, " ")
	n := 0
	for _, w := range envelopeWords(text) {
		if !htmlBoilerplateWords[w] {
			n++
		}
	}
	return n
}

// htmlRefusalShape classifies HTML refusal pages and empty
// SPA shells. ok=false means the body is not one.
func htmlRefusalShape(body string) (bodyShape, bool) {
	if !strings.Contains(body, "<") {
		return shapeData, false
	}
	lower := strings.ToLower(body)
	nonBoilerplate := visibleNonBoilerplateWords(body)
	switch {
	case metaRefreshLogin.MatchString(body) &&
		nonBoilerplate <= 12:
		return shapeError, true
	case strings.Contains(lower, `type="password"`) ||
		strings.Contains(lower, `type='password'`) ||
		strings.Contains(lower, "type=password"):
		// Login wall: a password form that is the page,
		// not a header widget on a data page.
		if nonBoilerplate <= 12 &&
			(strings.Contains(lower, "login") ||
				strings.Contains(lower, "sign in") ||
				strings.Contains(lower, "sign-in") ||
				strings.Contains(lower, "signin")) {
			return shapeError, true
		}
	case nonBoilerplate <= 20 && (strings.Contains(lower,
		"attention required") ||
		strings.Contains(lower, "you have been blocked") ||
		strings.Contains(lower, "verify you are human") ||
		strings.Contains(lower, "checking your browser") ||
		strings.Contains(lower, "are you a robot") ||
		strings.Contains(lower, "unusual traffic") ||
		strings.Contains(lower,
			"access to this page has been denied")):
		return shapeError, true
	case nonBoilerplate <= 20 &&
		(strings.Contains(lower, "g-recaptcha") ||
			strings.Contains(lower, "h-captcha") ||
			strings.Contains(lower, "cf-turnstile")) &&
		(strings.Contains(lower, "verify") ||
			strings.Contains(lower, "human") ||
			strings.Contains(lower, "challenge") ||
			strings.Contains(lower, "captcha")):
		return shapeError, true
	case nonBoilerplate <= 20 &&
		(strings.Contains(lower, "down for maintenance") ||
			strings.Contains(lower, "under maintenance") ||
			strings.Contains(lower, "scheduled maintenance") ||
			strings.Contains(lower, "be back soon")):
		return shapeError, true
	case isSPAShell(lower, body):
		return shapeEmpty, true
	}
	return shapeData, false
}

// isSPAShell: an app root element, a script bundle, almost
// no visible text, and no inline data payload. The shell
// carries no object data in the body itself.
func isSPAShell(lower, body string) bool {
	if !(strings.Contains(lower, `id="root"`) ||
		strings.Contains(lower, `id='root'`) ||
		strings.Contains(lower, `id="app"`) ||
		strings.Contains(lower, `id='app'`) ||
		strings.Contains(lower, "<app-root")) {
		return false
	}
	if !strings.Contains(lower, "<script") ||
		strings.Contains(lower, `type="password"`) {
		return false
	}
	for _, marker := range []string{
		"__next_data__", "window.__", "initialstate",
		"initial_state", "__data__", "preloadedstate",
	} {
		if strings.Contains(lower, marker) {
			return false
		}
	}
	return visibleNonBoilerplateWords(body) <= 8
}

// --- identical-body canonicalisation (2026-12-26) ----------

// rotationMaskFor reports whether a field value is fetch
// rotation under a label the volatile set does not cover:
// cursor, deploy/release ID, rate-limit remaining, timing
// and live-viewer measurements, relative-time labels.
// Shape guards mirror differ: numeric labels mask only
// numbers, ID/cursor labels only single tokens, labels
// only relative-time spellings. Prose, containers and
// bool/null state never mask.
func rotationMaskFor(folded string, value any) bool {
	switch folded {
	case "viewer", "currentuser", "authenticatedas",
		"actor", "principal", "subject", "identity":
		// Identity echo (lane D 2026-12-31): who asked
		// differs between fetches of the same object, so
		// it must not defeat identical-body proof beside
		// identical private content. Single-token only;
		// a container or prose value is content.
		s, ok := value.(string)
		return ok && singleTokenValue(s) &&
			!strings.Contains(s, "b0la-canary-")
	case "deployid", "deploymentid", "releaseid":
		s, ok := value.(string)
		return ok && singleTokenValue(s)
	case "ratelimitremaining", "xratelimitremaining",
		"generatedinms", "renderedinms", "responsetimems",
		"processingtimems", "viewersnow", "watchingnow",
		"activeviewers", "onlinenow":
		return numericValue(value)
	}
	if strings.Contains(folded, "cursor") {
		s, ok := value.(string)
		return ok && singleTokenValue(s) &&
			!strings.Contains(s, "@") &&
			!strings.Contains(s, "b0la-canary-")
	}
	if strings.HasSuffix(folded, "label") {
		s, ok := value.(string)
		return ok && relativeLabelShape(strings.TrimSpace(s))
	}
	return false
}

func singleTokenValue(s string) bool {
	trimmed := strings.TrimSpace(s)
	return trimmed != "" &&
		!strings.ContainsAny(trimmed, " \t\r\n")
}

func numericValue(value any) bool {
	switch v := value.(type) {
	case json.Number:
		return true
	case string:
		_, ok := numericString(v)
		return ok
	}
	return false
}

var relativeLabelRe = regexp.MustCompile(
	`(?i)^(?:(\d+)\s*(s|sec|secs|second|seconds|m|min|mins|minute|minutes|h|hr|hrs|hour|hours)\s+ago|just\s+now)$`)

func relativeLabelShape(s string) bool {
	groups := relativeLabelRe.FindStringSubmatch(s)
	if groups == nil {
		return false
	}
	if groups[1] == "" {
		return true
	}
	n, err := strconv.Atoi(groups[1])
	if err != nil {
		return false
	}
	switch strings.ToLower(groups[2]) {
	case "s", "sec", "secs", "second", "seconds":
		return n <= 7200
	case "m", "min", "mins", "minute", "minutes":
		return n <= 120
	default:
		return n <= 48
	}
}

// setLikeFoldedKeys: string arrays under these names are
// sets; order is serialisation noise. Ranked lists keep
// their order.
func setLikeFoldedKey(folded string) bool {
	switch folded {
	case "tags", "permissions", "permission", "scopes",
		"roles", "features", "categories", "labels",
		"capabilities", "grants":
		return true
	}
	return false
}

// recordTimeRefused: a timestamp inside a financial
// record in a list is when the money moved, not fetch
// bookkeeping, so it does not mask.
func recordTimeRefused(folded string, inArray, moneySibling bool) bool {
	if !inArray || !moneySibling {
		return false
	}
	switch folded {
	case "timestamp", "createdat", "time", "date",
		"occurredat", "bookedat", "postedat":
		return true
	}
	return false
}

func hasMoneySiblingFolded(keys []string) bool {
	for _, k := range keys {
		switch foldKey(k) {
		case "amount", "balance", "price", "total", "debit",
			"credit", "charge", "payment", "cost", "fee":
			return true
		}
		if strings.HasSuffix(foldKey(k), "amount") ||
			strings.HasSuffix(foldKey(k), "balance") {
			return true
		}
	}
	return false
}

// canonicalStringValue renders a JSON string leaf in its
// canonical spelling for identical-body comparison:
// stringly-typed number/bool, UUID case, email-domain
// case and XML entities merge with the same value spelled
// the other way. It only merges spellings of one value;
// epoch-shaped and leading-zero strings keep their exact
// spelling, and a version field is not a number.
func canonicalStringValue(foldedKey, s string) string {
	trimmed := strings.TrimSpace(s)
	if trimmed == s {
		if isUUIDShape(trimmed) {
			return strconv.Quote(strings.ToLower(trimmed))
		}
		if foldedKey != "" {
			if trimmed == "true" || trimmed == "false" {
				return trimmed
			}
			if foldedKey != "version" &&
				!strings.HasSuffix(foldedKey, "version") {
				if n, ok := canonicalNumericString(trimmed); ok {
					return "num:" + canonicalNumber(n)
				}
			}
			if email, ok := canonicalEmailDomain(trimmed); ok {
				return strconv.Quote(email)
			}
		}
	}
	if strings.Contains(s, "&") {
		s = decodeXMLEntities(s)
	}
	return strconv.Quote(s)
}

func isUUIDShape(s string) bool {
	if len(s) != 36 {
		return false
	}
	for i := 0; i < len(s); i++ {
		c := s[i]
		switch i {
		case 8, 13, 18, 23:
			if c != '-' {
				return false
			}
		default:
			if !(c >= '0' && c <= '9' || c >= 'a' && c <= 'f' ||
				c >= 'A' && c <= 'F') {
				return false
			}
		}
	}
	return true
}

func canonicalNumericString(s string) (string, bool) {
	if s == "" || len(s) > 24 {
		return "", false
	}
	// Epoch-shaped strings keep their spelling: two
	// different epoch strings must not become distinct
	// numbers here, nor merge with a numeric epoch.
	if (len(s) == 10 || len(s) == 13) && allDigits(s) {
		if n, err := strconv.ParseInt(s, 10, 64); err == nil {
			sec := n
			if len(s) == 13 {
				sec = n / 1000
			}
			if sec >= 978307200 && sec <= 4102444800 {
				return "", false
			}
		}
	}
	i := 0
	if s[0] == '-' {
		i++
		if len(s) == 1 {
			return "", false
		}
	}
	intStart := i
	for i < len(s) && s[i] >= '0' && s[i] <= '9' {
		i++
	}
	if i == intStart || i-intStart > 1 && s[intStart] == '0' {
		return "", false
	}
	digits := i - intStart
	if i < len(s) && s[i] == '.' {
		i++
		fracStart := i
		for i < len(s) && s[i] >= '0' && s[i] <= '9' {
			i++
		}
		if i == fracStart {
			return "", false
		}
		digits += i - fracStart
	}
	if i < len(s) && (s[i] == 'e' || s[i] == 'E') {
		i++
		if i < len(s) && (s[i] == '+' || s[i] == '-') {
			i++
		}
		expStart := i
		for i < len(s) && s[i] >= '0' && s[i] <= '9' {
			i++
		}
		if i == expStart {
			return "", false
		}
	}
	if i != len(s) || digits > 19 {
		return "", false
	}
	return s, true
}

func allDigits(s string) bool {
	for i := 0; i < len(s); i++ {
		if s[i] < '0' || s[i] > '9' {
			return false
		}
	}
	return s != ""
}

func canonicalEmailDomain(s string) (string, bool) {
	at := strings.IndexByte(s, '@')
	if at <= 0 || at != strings.LastIndexByte(s, '@') ||
		strings.ContainsAny(s, " \t\r\n<>\"'") {
		return "", false
	}
	domain := s[at+1:]
	if !strings.Contains(domain, ".") ||
		strings.HasPrefix(domain, ".") ||
		strings.HasSuffix(domain, ".") {
		return "", false
	}
	lower := strings.ToLower(domain)
	if lower == domain {
		return "", false
	}
	return s[:at+1] + lower, true
}

var xmlEntityRe = regexp.MustCompile(
	`&(?:amp|lt|gt|quot|apos|#\d{1,7}|#[xX][0-9a-fA-F]{1,6});`)

func decodeXMLEntities(s string) string {
	return xmlEntityRe.ReplaceAllStringFunc(s, func(m string) string {
		switch m {
		case "&amp;":
			return "&"
		case "&lt;":
			return "<"
		case "&gt;":
			return ">"
		case "&quot;":
			return `"`
		case "&apos;":
			return "'"
		}
		body := m[2 : len(m)-1]
		var n int64
		var err error
		if body[0] == 'x' || body[0] == 'X' {
			n, err = strconv.ParseInt(body[1:], 16, 32)
		} else {
			n, err = strconv.ParseInt(body, 10, 32)
		}
		if err != nil || n <= 0 || n > 0x10FFFF ||
			n >= 0xD800 && n <= 0xDFFF {
			return m
		}
		return string(rune(n))
	})
}
