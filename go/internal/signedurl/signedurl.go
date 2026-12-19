// Package signedurl is the presigned-URL lifetime
// inventory over recorded traffic: bearer URLs whose
// signature makes whoever holds the link authorised, and
// whose expiry is the only thing that ever revokes it.
//
// Why its own module rather than folded into apicost or
// safetypolicy: a long-lived presigned URL is neither a
// resource-consumption shape (apicost) nor a secret the
// client sent to the wrong place (safetypolicy's
// secret_in_url) — it is a capability the server minted,
// usually observed in a response body, and its risk axis
// is lifetime, which neither module measures.
//
// A URL is inventoried when its query carries a
// signature-shaped parameter (X-Amz-Signature,
// X-Goog-Signature, Signature, sig, Tencent
// q-signature, Akamai hdnea/hdnts/__token__, …; a SAML
// redirect-binding Signature is a message signature, not
// a capability, and stays quiet). URLs are read
// from the request URL and from absolute URLs embedded
// in response bodies (where download links are minted).
// Lifetime is computed only when the recording itself
// proves it, deterministically, with no wall clock:
//
//   - duration expiry: X-Amz-Expires / X-Goog-Expires /
//     expires_in (seconds) is the lifetime directly.
//   - paired timestamps: X-Amz-Date with an epoch
//     Expires, Azure SAS st with se, iat with exp,
//     Tencent q-sign-time, or Akamai token st/exp give
//     lifetime as their difference (millisecond-scale
//     epochs read as milliseconds; duplicates prove the
//     longest window).
//   - epoch expiry alone (Expires=1893456000) proves
//     nothing about lifetime — recordings carry no
//     timestamp — so it is inventoried as unjudgeable,
//     never guessed against "now".
//   - no expiry parameter at all beside a signature is
//     its own verdict: nothing in the URL ever expires it
//     (server-side revocation may still exist).
//
// Verdicts by proven lifetime: over LongLivedThreshold
// (7 days) is loud, over ExtendedThreshold (24h) is
// included quiet, at or under it is inventoried quiet.
//
// A verdict is a signal, never a finding: the recording
// cannot show whether the signature is actually checked,
// whether the object is public anyway, or whether the
// link was minted for a public artefact. Guardrails:
// pure and offline, inputs never mutated, and values
// never recorded — an entry keeps scheme://host only
// (no path: object keys can be sensitive), the expiry
// parameter name, and the lifetime in seconds. Signature
// values are never kept or printed.
package signedurl

import (
	"crypto/sha256"
	"encoding/hex"
	"fmt"
	"math"
	"net"
	"net/url"
	"regexp"
	"sort"
	"strconv"
	"strings"
	"time"
	"unicode"
	"unicode/utf8"

	"github.com/juraijmughal378-png/b0la-hunt3r/go/internal/models"
)

// Deterministic lifetime thresholds, in seconds.
const (
	ExtendedThreshold  = 24 * 60 * 60
	LongLivedThreshold = 7 * 24 * 60 * 60
)

// Verdicts, in reporting (severity) order.
const (
	VerdictLongLived   = "signed_url_long_lived"
	VerdictNoExpiry    = "signed_url_no_expiry"
	VerdictExtended    = "signed_url_extended_lifetime"
	VerdictUnjudgeable = "signed_url_expiry_unjudgeable"
	VerdictShortLived  = "signed_url_short_lived"
)

// signatureParams are normalised query names that mark a
// presigned URL. Normalisation lowercases and drops
// "_", "-" and ".".
var signatureParams = map[string]bool{
	"xamzsignature": true, "xgoogsignature": true,
	"signature": true, "sig": true,
	// Tencent COS and Akamai token-auth shapes
	// (2026-12-19).
	"qsignature": true, "hdnea": true, "hdnts": true,
}

// weakSignatureParams mark a presigned URL only beside an
// expiry parameter: a bare token= in a URL is a session
// token shape (another module's surface), while
// token=…&expires_in=… is a minted download link (wave 41).
var weakSignatureParams = map[string]bool{
	"token": true, "sign": true, "authkey": true,
	"hmac": true,
}

// durationParams carry lifetime in seconds directly.
var durationParams = map[string]bool{
	"xamzexpires": true, "xgoogexpires": true,
	"expiresin": true,
}

// epochParams carry an absolute expiry instant.
var epochParams = map[string]bool{
	"expires": true, "exp": true, "expiry": true, "se": true,
}

var urlRe = regexp.MustCompile(`(?i)https?://[^\s"'<>\\)\]]+`)

// relativeURLRe finds path-relative URLs carrying a query
// string in a response body; observe() still requires a
// signature parameter, so ordinary links stay quiet.
var relativeURLRe = regexp.MustCompile(`/[^\s"'<>\\)\]]*\?[^\s"'<>\\)\]]+`)

// Entry is one (method, scheme://host, expiry parameter)
// inventory row. MaxLifetimeSeconds is 0 when no lifetime
// could be proven. No path, signature or other value is
// recorded.
type Entry struct {
	Method             string // method of the containing exchange
	Endpoint           string // scheme://host of the signed URL; no path
	Verdict            string
	Param              string // expiry parameter name; "" when none
	Identities         []string
	Hits               int
	Statuses           []int
	MaxLifetimeSeconds int64
}

// Detail explains the entry in one sentence, value-free.
// Hand-built entries are scrubbed the same way Analyze
// scrubs recorded ones: a secret-shaped method, identity,
// endpoint host label or parameter never prints verbatim.
func (e Entry) Detail() string {
	param := displayParam(e.Param)
	where := fmt.Sprintf("%s exchange carried a presigned URL for %s",
		cleanMethod(e.Method), displayEndpoint(e.Endpoint))
	seen := fmt.Sprintf("%d hit(s), identities %s, statuses %s; signature and path not recorded",
		e.Hits, strings.Join(displayIdentities(e.Identities), ", "), joinStatuses(e.Statuses))
	fix := "fix if confirmed: mint presigned URLs with minutes-scale expiry, scope them to one object and method, and prefer authenticated download routes for private data"
	switch e.Verdict {
	case VerdictLongLived:
		return fmt.Sprintf("%s with proven lifetime up to %d seconds via %q, over the %d-second threshold (%s) — signal only: whoever holds the link is authorised until it expires; %s",
			where, e.MaxLifetimeSeconds, param, LongLivedThreshold, seen, fix)
	case VerdictNoExpiry:
		return fmt.Sprintf("%s with a signature but no expiry parameter (%s) — signal only: nothing in the URL expires it, though server-side revocation may exist; %s",
			where, seen, fix)
	case VerdictExtended:
		return fmt.Sprintf("%s with proven lifetime up to %d seconds via %q, over the %d-second threshold (%s) — signal only; %s",
			where, e.MaxLifetimeSeconds, param, ExtendedThreshold, seen, fix)
	case VerdictUnjudgeable:
		return fmt.Sprintf("%s with expiry parameter %q but no issue time in the recording, so lifetime cannot be proven offline (%s) — inventoried, not guessed",
			where, param, seen)
	case VerdictShortLived:
		return fmt.Sprintf("%s with proven lifetime up to %d seconds via %q (%s) — inventoried quiet",
			where, e.MaxLifetimeSeconds, param, seen)
	default:
		return fmt.Sprintf("%s; lifetime could not be judged from the recording (%s)", where, seen)
	}
}

func joinStatuses(statuses []int) string {
	parts := make([]string, 0, len(statuses))
	for _, s := range statuses {
		parts = append(parts, strconv.Itoa(s))
	}
	return strings.Join(parts, ", ")
}

type observation struct {
	endpoint string
	param    string
	lifetime int64
	proven   bool
	noExpiry bool
}

// Analyze inventories presigned URLs in request URLs and
// response bodies, loudest verdict first.
func Analyze(exchanges []models.Exchange) []Entry {
	type agg struct {
		entry      Entry
		identities map[string]bool
		statuses   map[int]bool
		proven     bool
		noExpiry   bool
	}
	groups := map[string]*agg{}
	for _, ex := range exchanges {
		method := cleanMethod(ex.Method)
		candidates := []string{ex.URL}
		body := strings.NewReplacer(
			"&amp;", "&", "&AMP;", "&", "&#38;", "&",
			"&#x26;", "&", "&#X26;", "&",
			`\/`, "/", `\u0026`, "&",
			`\u003d`, "=", `\u003D`, "=",
		).Replace(ex.ResponseBody)
		candidates = append(candidates, urlRe.FindAllString(body, -1)...)
		// Relative presigned links minted in a body
		// ("/download?sig=…&expires_in=…"). A match whose
		// preceding byte is alphanumeric or a dot is the
		// path tail of an absolute URL already collected.
		for _, loc := range relativeURLRe.FindAllStringIndex(body, -1) {
			if loc[0] > 0 {
				prev := body[loc[0]-1]
				if prev == '.' || prev == '/' || prev == ':' ||
					(prev >= 'a' && prev <= 'z') || (prev >= 'A' && prev <= 'Z') ||
					(prev >= '0' && prev <= '9') {
					continue
				}
			}
			candidates = append(candidates, body[loc[0]:loc[1]])
		}
		seen := map[string]bool{}
		for _, candidate := range candidates {
			ob, ok := observe(candidate)
			if !ok {
				continue
			}
			// The same URL repeated in one body is one hit.
			// Dedupe by hash: the candidate carries the
			// signature value and must not be retained.
			sum := sha256.Sum256([]byte(candidate))
			dedupe := ob.endpoint + "\x00" + ob.param + "\x00" + hex.EncodeToString(sum[:])
			if seen[dedupe] {
				continue
			}
			seen[dedupe] = true
			key := method + "\x00" + ob.endpoint + "\x00" + ob.param
			a, exists := groups[key]
			if !exists {
				a = &agg{entry: Entry{Method: method, Endpoint: ob.endpoint, Param: ob.param},
					identities: map[string]bool{}, statuses: map[int]bool{}}
				groups[key] = a
			}
			a.entry.Hits++
			if label := cleanIdentity(ex.IdentityLabel); label != "" {
				a.identities[label] = true
			}
			a.statuses[ex.Status] = true
			if ob.proven {
				a.proven = true
				if ob.lifetime > a.entry.MaxLifetimeSeconds {
					a.entry.MaxLifetimeSeconds = ob.lifetime
				}
			}
			if ob.noExpiry {
				a.noExpiry = true
			}
		}
	}
	out := []Entry{}
	for _, a := range groups {
		e := a.entry
		e.Identities = sortedKeys(a.identities)
		e.Statuses = sortedStatuses(a.statuses)
		switch {
		case a.proven && e.MaxLifetimeSeconds > LongLivedThreshold:
			e.Verdict = VerdictLongLived
		case a.noExpiry:
			e.Verdict = VerdictNoExpiry
		case a.proven && e.MaxLifetimeSeconds > ExtendedThreshold:
			e.Verdict = VerdictExtended
		case a.proven:
			e.Verdict = VerdictShortLived
		default:
			e.Verdict = VerdictUnjudgeable
		}
		out = append(out, e)
	}
	sort.Slice(out, func(i, j int) bool {
		if rank(out[i].Verdict) != rank(out[j].Verdict) {
			return rank(out[i].Verdict) < rank(out[j].Verdict)
		}
		if out[i].Method != out[j].Method {
			return out[i].Method < out[j].Method
		}
		if out[i].Endpoint != out[j].Endpoint {
			return out[i].Endpoint < out[j].Endpoint
		}
		return out[i].Param < out[j].Param
	})
	return out
}

func rank(verdict string) int {
	switch verdict {
	case VerdictLongLived:
		return 0
	case VerdictNoExpiry:
		return 1
	case VerdictExtended:
		return 2
	case VerdictUnjudgeable:
		return 3
	default:
		return 4
	}
}

// observe judges one candidate URL. ok is false when it
// carries no signature-shaped parameter.
func observe(raw string) (observation, bool) {
	parsed, err := url.Parse(strings.TrimRight(raw, ".,;"))
	if err != nil {
		return observation{}, false
	}
	// A relative presigned URL ("/download?sig=…") has no
	// host to record; an opaque scheme:path is not a
	// presigned URL shape (wave 41).
	if parsed.Host == "" && (parsed.Scheme != "" || parsed.Path == "") {
		return observation{}, false
	}
	// Semicolon separators and percent-encoded separators
	// (%26/%3D) carry the same parameters to many servers;
	// url.ParseQuery would drop semicolon pairs entirely
	// (wave 41). A semicolon only separates when a
	// parameter name follows: Tencent q-sign-time carries
	// "start;end" inside one value (2026-12-19).
	parsed.RawQuery = strings.NewReplacer(
		"%26", "&", "%3D", "=", "%3d", "=").Replace(parsed.RawQuery)
	parsed.RawQuery = replaceSemicolonSeparators(parsed.RawQuery)
	query := parsed.Query()
	// Parameters are judged in sorted (name, value) order:
	// query maps iterate randomly, and a URL can carry
	// several expiry parameters (or several spellings of
	// one), so map order must never decide the verdict
	// (wave-8 review).
	type qparam struct{ norm, name, value string }
	params := []qparam{}
	signed, weakSigned, hasExpiry := false, false, false
	for name, values := range query {
		norm := normalise(name)
		for _, value := range values {
			if strings.TrimSpace(value) != "" {
				// An empty expiry value is no expiry
				// parameter at all (2026-12-19), just as
				// an empty signature is no signature.
				if durationParams[norm] || epochParams[norm] {
					hasExpiry = true
				}
				if signatureParams[norm] {
					signed = true
				}
				if weakSignatureParams[norm] {
					weakSigned = true
				}
				// Akamai __token__ carries its expiry
				// inside the token value
				// (st=…~exp=…~hmac=…).
				if norm == "token" {
					if _, _, ok := akamaiWindow(value); ok {
						hasExpiry = true
					}
				}
				// A SAML redirect-binding Signature is a
				// message signature, not a bearer
				// capability (2026-12-19).
				if norm == "samlrequest" || norm == "samlresponse" ||
					norm == "sigalg" {
					return observation{}, false
				}
			}
			params = append(params, qparam{norm, canonicalParam(norm, name), value})
		}
	}
	if !signed && !(weakSigned && hasExpiry) {
		return observation{}, false
	}
	sort.Slice(params, func(i, j int) bool {
		if params[i].name != params[j].name {
			return params[i].name < params[j].name
		}
		return params[i].value < params[j].value
	})
	// valuesOf collects every value of one normalised
	// parameter: duplicates are judged by the longest
	// provable lifetime, never by map or string order
	// (2026-12-19, extending the wave-8 duration rule).
	valuesOf := func(norms ...string) []qparam {
		var out []qparam
		for _, p := range params {
			for _, norm := range norms {
				if p.norm == norm {
					out = append(out, p)
				}
			}
		}
		return out
	}
	ob := observation{}
	switch {
	case parsed.Host != "" && parsed.Scheme != "":
		ob.endpoint = strings.ToLower(parsed.Scheme) + "://" + normaliseHost(parsed.Scheme, parsed.Host)
	case parsed.Host != "":
		ob.endpoint = "//" + normaliseHost(parsed.Scheme, parsed.Host)
	default:
		// Relative link: the path is never recorded.
		ob.endpoint = "(relative)"
	}
	// Duration expiry proves lifetime directly; when
	// several are present the longest proven lifetime
	// wins (ties keep the smallest parameter name).
	for _, p := range params {
		if !durationParams[p.norm] {
			continue
		}
		n, err := strconv.ParseInt(strings.TrimSpace(p.value), 10, 64)
		if err != nil && isAllDigits(strings.TrimSpace(p.value)) {
			n, err = math.MaxInt64, nil
		}
		if err == nil && n >= 0 {
			if !ob.proven || n > ob.lifetime {
				ob.param, ob.lifetime, ob.proven = p.name, n, true
			}
		}
	}
	if ob.proven {
		return ob, true
	}
	// Paired timestamps: iat + exp epoch pair, X-Amz-Date
	// / X-Goog-Date + epoch Expires, Azure SAS st + se,
	// Tencent q-sign-time start;end, Akamai token
	// st/exp. An expiry before its issue time proves no
	// lifetime: fall through to unjudgeable (wave 41).
	// epochWindow proves the longest window between any
	// issue value and any expiry value.
	epochWindow := func(issues, expiries []qparam) (string, int64, bool) {
		best, param, proven := int64(0), "", false
		for _, exp := range expiries {
			epoch, ok := epochSeconds(exp.value)
			if !ok {
				continue
			}
			for _, iss := range issues {
				issued, ok := epochSeconds(iss.value)
				if !ok || epoch < issued {
					continue
				}
				life := epoch - issued
				if issued < 0 && epoch > math.MaxInt64+issued {
					life = math.MaxInt64
				}
				if !proven || life > best {
					best, param, proven = life, exp.name, true
				}
			}
		}
		return param, best, proven
	}
	if param, life, ok := epochWindow(valuesOf("iat"), valuesOf("exp")); ok {
		ob.param, ob.lifetime, ob.proven = param, life, true
		return ob, true
	}
	// X-Amz-Date / X-Goog-Date issue instants, as epoch
	// qparams so the same window rule applies.
	var dateIssues []qparam
	for _, d := range valuesOf("xamzdate", "xgoogdate") {
		if issued, err := time.Parse("20060102T150405Z", strings.TrimSpace(d.value)); err == nil {
			dateIssues = append(dateIssues, qparam{d.norm, d.name,
				strconv.FormatInt(issued.Unix(), 10)})
		}
	}
	if param, life, ok := epochWindow(dateIssues, valuesOf("expires")); ok {
		ob.param, ob.lifetime, ob.proven = param, life, true
		return ob, true
	}
	// Azure SAS st + se (RFC3339; zone-less spellings are
	// read as UTC, as Azure emits both).
	parseSAS := func(value string) (time.Time, bool) {
		value = strings.TrimSpace(value)
		for _, layout := range []string{time.RFC3339, "2006-01-02T15:04:05", "2006-01-02"} {
			if parsedTime, err := time.Parse(layout, value); err == nil {
				return parsedTime, true
			}
		}
		return time.Time{}, false
	}
	{
		best, param, proven := int64(0), "", false
		for _, se := range valuesOf("se") {
			end, ok := parseSAS(se.value)
			if !ok {
				continue
			}
			for _, st := range valuesOf("st") {
				start, ok := parseSAS(st.value)
				if !ok || end.Before(start) {
					continue
				}
				life := int64(end.Sub(start).Seconds())
				if !proven || life > best {
					best, param, proven = life, se.name, true
				}
			}
		}
		if proven {
			ob.param, ob.lifetime, ob.proven = param, best, true
			return ob, true
		}
	}
	// Tencent q-sign-time / q-key-time "start;end".
	for _, p := range valuesOf("qsigntime", "qkeytime") {
		startText, endText, found := strings.Cut(strings.TrimSpace(p.value), ";")
		if !found {
			continue
		}
		start, ok1 := epochSeconds(startText)
		end, ok2 := epochSeconds(endText)
		if ok1 && ok2 && end >= start {
			if life := end - start; !ob.proven || life > ob.lifetime {
				ob.param, ob.lifetime, ob.proven = p.name, life, true
			}
		}
	}
	if ob.proven {
		return ob, true
	}
	// Akamai token st/exp window; an exp with no st is
	// inventoried unjudgeable under "exp".
	akamaiExpOnly := false
	for _, p := range valuesOf("token", "hdnea", "hdnts") {
		start, end, ok := akamaiWindow(p.value)
		if !ok {
			continue
		}
		if start >= 0 && end >= start {
			if life := end - start; !ob.proven || life > ob.lifetime {
				ob.param, ob.lifetime, ob.proven = "exp", life, true
			}
		} else {
			akamaiExpOnly = true
		}
	}
	if ob.proven {
		return ob, true
	}
	// Any expiry parameter without a provable lifetime;
	// smallest parameter name, deterministically. Empty
	// values do not count (2026-12-19).
	for _, p := range params {
		if (epochParams[p.norm] || durationParams[p.norm]) &&
			strings.TrimSpace(p.value) != "" {
			ob.param = p.name
			return ob, true
		}
	}
	if akamaiExpOnly {
		ob.param = "exp"
		return ob, true
	}
	ob.noExpiry = true
	return ob, true
}

// normalise folds a query parameter name for matching:
// case, separators, padding, fullwidth and lookalike
// spellings of one name are one parameter (2026-12-19).
func normalise(name string) string {
	var b strings.Builder
	for _, r := range name {
		r = foldLookalike(r)
		if isFormatRune(r) || unicode.IsSpace(r) {
			continue
		}
		switch r {
		case '_', '-', '.':
			continue
		}
		b.WriteRune(unicode.ToLower(r))
	}
	return b.String()
}

func sortedKeys(set map[string]bool) []string {
	out := make([]string, 0, len(set))
	for k := range set {
		out = append(out, k)
	}
	sort.Strings(out)
	return out
}

func sortedStatuses(set map[int]bool) []int {
	out := make([]int, 0, len(set))
	for s := range set {
		out = append(out, s)
	}
	sort.Ints(out)
	return out
}

func isAllDigits(s string) bool {
	if s == "" {
		return false
	}
	for _, r := range s {
		if r < '0' || r > '9' {
			return false
		}
	}
	return true
}

// epochSeconds parses an epoch expiry/issue value.
// Values at millisecond scale (>= 1e11, the year 5138 in
// seconds) are read as milliseconds, as JS-minted links
// carry them; an all-digits value beyond int64 clamps,
// as durations already did (2026-12-19).
func epochSeconds(value string) (int64, bool) {
	value = strings.TrimSpace(value)
	n, err := strconv.ParseInt(value, 10, 64)
	if err != nil {
		if isAllDigits(value) {
			return math.MaxInt64, true
		}
		return 0, false
	}
	// Millisecond scale only inside the plausible
	// millisecond range: a seconds epoch at MaxInt64
	// scale keeps the pinned overflow clamp.
	if n >= 100_000_000_000 && n < 100_000_000_000_000 {
		n /= 1000
	}
	return n, true
}

// akamaiWindow reads an Akamai token-auth value
// (st=…~exp=…~acl=…~hmac=…). ok requires the hmac field
// and a parseable exp; start is -1 when st is absent.
func akamaiWindow(value string) (start, end int64, ok bool) {
	start, end = -1, 0
	hasHMAC := false
	for _, field := range strings.Split(value, "~") {
		name, fieldValue, found := strings.Cut(field, "=")
		if !found {
			continue
		}
		switch strings.ToLower(strings.TrimSpace(name)) {
		case "hmac":
			hasHMAC = strings.TrimSpace(fieldValue) != ""
		case "exp":
			if epoch, parsed := epochSeconds(fieldValue); parsed {
				end, ok = epoch, true
			}
		case "st":
			if epoch, parsed := epochSeconds(fieldValue); parsed {
				start = epoch
			}
		}
	}
	return start, end, ok && hasHMAC
}

// replaceSemicolonSeparators turns ";" into "&" only
// where a parameter name follows, so a semicolon inside
// a value (Tencent q-sign-time "start;end") survives.
func replaceSemicolonSeparators(rawQuery string) string {
	var b strings.Builder
	for i := 0; i < len(rawQuery); i++ {
		if rawQuery[i] != ';' {
			b.WriteByte(rawQuery[i])
			continue
		}
		rest := rawQuery[i+1:]
		j := 0
		for j < len(rest) && (isAlnumByte(rest[j]) ||
			rest[j] == '_' || rest[j] == '-' || rest[j] == '.') {
			j++
		}
		if j > 0 && j < len(rest) && rest[j] == '=' &&
			!isDigitByte(rest[0]) {
			b.WriteByte('&')
		} else {
			// Value-internal semicolon: percent-encode
			// it, or url.ParseQuery drops the pair.
			b.WriteString("%3B")
		}
	}
	return b.String()
}

func isDigitByte(c byte) bool { return c >= '0' && c <= '9' }

func isAlnumByte(c byte) bool {
	return isDigitByte(c) || (c >= 'a' && c <= 'z') || (c >= 'A' && c <= 'Z')
}

// foldLookalike folds fullwidth and common Cyrillic /
// Greek lookalike letters to the Latin letter they
// imitate (the shadow/exposure house rule).
func foldLookalike(r rune) rune {
	switch {
	case r >= '\uff01' && r <= '\uff5e':
		return r - 0xfee0
	case r == '\u3000':
		return ' '
	}
	switch r {
	case '\u0430', '\u03b1':
		return 'a'
	case '\u0435', '\u03b5':
		return 'e'
	case '\u043e', '\u03bf':
		return 'o'
	case '\u0440', '\u03c1':
		return 'p'
	case '\u0441':
		return 'c'
	case '\u0445', '\u03c7':
		return 'x'
	case '\u0443':
		return 'y'
	case '\u043a', '\u03ba':
		return 'k'
	case '\u0456', '\u03b9':
		return 'i'
	case '\u0455':
		return 's'
	case '\u03bd':
		return 'v'
	case '\u03c9':
		return 'w'
	case '\u03c4':
		return 't'
	case '\u0410':
		return 'A'
	case '\u0412':
		return 'B'
	case '\u0415':
		return 'E'
	case '\u041a':
		return 'K'
	case '\u041c':
		return 'M'
	case '\u041d':
		return 'H'
	case '\u041e':
		return 'O'
	case '\u0420':
		return 'P'
	case '\u0421':
		return 'C'
	case '\u0422':
		return 'T'
	case '\u0425':
		return 'X'
	}
	return r
}

// isFormatRune reports control/format characters that
// must never ride into a report or split an identity:
// ASCII controls, Unicode format (Cf: zero-width, bidi,
// soft hyphen, BOM, tags), variation selectors and the
// combining grapheme joiner.
func isFormatRune(r rune) bool {
	return r < 0x20 || r == 0x7f || unicode.Is(unicode.Cf, r) ||
		(r >= 0xfe00 && r <= 0xfe0f) || r == 0x034f
}

// foldStrip folds lookalikes and drops format/control
// characters, keeping ordinary spacing for Fields.
func foldStrip(s string) string {
	return strings.Map(func(r rune) rune {
		if isFormatRune(r) && !unicode.IsSpace(r) {
			return -1
		}
		return foldLookalike(r)
	}, s)
}

// secretPrefixes are credential shapes that must never
// print, however they were labelled (shadow house rule).
var secretPrefixes = []string{
	"sk-", "sk_live", "rk_live", "ghp_", "gho_", "ghu_",
	"ghs_", "ghr_", "github_pat_", "xoxb-", "xoxp-",
	"xoxa-", "xoxr-", "xoxs-", "-----begin",
}

func hasSecretPrefix(s string) bool {
	lowered := strings.ToLower(s)
	for _, prefix := range secretPrefixes {
		if strings.HasPrefix(lowered, prefix) {
			return true
		}
	}
	if len(s) >= 16 {
		for _, prefix := range []string{"akia", "asia", "aiza"} {
			if strings.HasPrefix(lowered, prefix) {
				return true
			}
		}
	}
	return false
}

// containsSecretShape reports whether a credential shape
// appears anywhere in s, not only as the whole string.
func containsSecretShape(s string) bool {
	lowered := strings.ToLower(s)
	for _, prefix := range secretPrefixes {
		if strings.Contains(lowered, prefix) {
			return true
		}
	}
	for _, prefix := range []string{"akia", "asia", "aiza"} {
		for i := strings.Index(lowered, prefix); i >= 0; {
			rest := s[i+len(prefix):]
			run := 0
			for run < len(rest) && isAlnumByte(rest[run]) {
				run++
			}
			if len(prefix)+run >= 16 {
				return true
			}
			next := strings.Index(lowered[i+1:], prefix)
			if next < 0 {
				break
			}
			i += 1 + next
		}
	}
	for _, field := range strings.FieldsFunc(s, func(r rune) bool {
		return unicode.IsSpace(r) || strings.ContainsRune(`/:\|,;`, r)
	}) {
		if hasSecretPrefix(field) || models.IsTokenPathSegment(field) {
			return true
		}
	}
	return false
}

func redactedWithHash(s string) string {
	sum := sha256.Sum256([]byte(s))
	return "{redacted}~" + hex.EncodeToString(sum[:4])
}

// cleanIdentity normalises an identity label for grouping
// and display: lookalike/format/case spellings fold to
// one identity; secret-shaped, email-shaped or over-long
// labels display redacted with a hash suffix so distinct
// labels stay distinct (2026-12-19).
func cleanIdentity(label string) string {
	if strings.HasPrefix(label, "{redacted}") {
		return label
	}
	cleaned := strings.Join(strings.Fields(foldStrip(label)), " ")
	cleaned = strings.ToLower(cleaned)
	if cleaned == "" {
		return ""
	}
	if containsSecretShape(cleaned) || utf8.RuneCountInString(cleaned) > 64 {
		return redactedWithHash(cleaned)
	}
	return cleaned
}

func displayIdentities(identities []string) []string {
	out := []string{}
	seen := map[string]bool{}
	for _, identity := range identities {
		cleaned := cleanIdentity(identity)
		if cleaned == "" || seen[cleaned] {
			continue
		}
		seen[cleaned] = true
		out = append(out, cleaned)
	}
	return out
}

// cleanMethod normalises a recorded method: fullwidth
// folds, the first field wins, letters/digits/hyphen
// only. A credential recorded as (or glued to) the
// method, or an over-long method, redacts whole
// (2026-12-19). Real methods top out at
// VERSION-CONTROL (15 chars).
func cleanMethod(raw string) string {
	if raw == "{redacted}" {
		return raw
	}
	if containsSecretShape(raw) {
		return "{redacted}"
	}
	fields := strings.Fields(foldStrip(raw))
	if len(fields) == 0 {
		return ""
	}
	method := strings.Map(func(r rune) rune {
		r = unicode.ToUpper(r)
		if (r >= 'A' && r <= 'Z') || (r >= '0' && r <= '9') || r == '-' {
			return r
		}
		return -1
	}, fields[0])
	if len(method) > 16 {
		return "{redacted}"
	}
	return method
}

// displayParam scrubs a parameter name for Detail.
func displayParam(param string) string {
	cleaned := strings.Join(strings.Fields(foldStrip(param)), " ")
	if cleaned == "" {
		return ""
	}
	if containsSecretShape(cleaned) || utf8.RuneCountInString(cleaned) > 64 {
		return "{redacted}"
	}
	return cleaned
}

// displayEndpoint scrubs an endpoint for Detail: only
// scheme://host survives, host labels judged as in
// normaliseHost.
func displayEndpoint(endpoint string) string {
	endpoint = strings.TrimSpace(foldStrip(endpoint))
	if endpoint == "(relative)" || endpoint == "{redacted}" {
		return endpoint
	}
	if scheme, rest, found := strings.Cut(endpoint, "://"); found {
		host := rest
		if i := strings.IndexAny(host, "/?#"); i >= 0 {
			host = host[:i]
		}
		return strings.ToLower(scheme) + "://" + normaliseHost(scheme, host)
	}
	if strings.HasPrefix(endpoint, "//") {
		host := endpoint[2:]
		if i := strings.IndexAny(host, "/?#"); i >= 0 {
			host = host[:i]
		}
		return "//" + normaliseHost("", host)
	}
	if containsSecretShape(endpoint) {
		return "{redacted}"
	}
	return normaliseHost("", endpoint)
}

// normaliseHost canonicalises a host for grouping and
// display: lowercased, lookalikes folded, trailing dots
// dropped, leading-zero ports numeric-normalised and
// dropped when scheme-default, IP spellings canonical
// (loopback folds to localhost), token-shaped labels
// redacted (wave 41; extended 2026-12-19).
func normaliseHost(scheme, host string) string {
	host = strings.ToLower(strings.TrimSpace(foldStrip(host)))
	port := ""
	if h, p, err := net.SplitHostPort(host); err == nil {
		host, port = h, p
	} else if strings.HasPrefix(host, "[") && strings.HasSuffix(host, "]") {
		host = host[1 : len(host)-1]
	}
	host = strings.TrimRight(host, ".")
	if ip := net.ParseIP(host); ip != nil {
		if ip.IsLoopback() {
			host = "localhost"
		} else if ip4 := ip.To4(); ip4 != nil {
			host = ip4.String()
		} else {
			host = "[" + ip.String() + "]"
		}
	} else {
		labels := strings.Split(host, ".")
		for i, label := range labels {
			judged := label
			if decoded, err := url.PathUnescape(label); err == nil {
				judged = decoded
			}
			if label != "{redacted}" &&
				(containsSecretShape(judged) || models.IsTokenPathSegment(judged)) {
				labels[i] = "{redacted}"
			}
		}
		host = strings.Join(labels, ".")
	}
	if port != "" && isAllDigits(port) {
		port = strings.TrimLeft(port, "0")
		if port == "" {
			port = "0"
		}
		if (strings.EqualFold(scheme, "http") && port == "80") ||
			(strings.EqualFold(scheme, "https") && port == "443") {
			port = ""
		}
	}
	if port != "" {
		return host + ":" + port
	}
	return host
}

// canonicalParam gives one display name per normalised
// parameter so spelling variants group into one entry.
func canonicalParam(norm, name string) string {
	switch norm {
	case "xamzexpires":
		return "X-Amz-Expires"
	case "xgoogexpires":
		return "X-Goog-Expires"
	case "expiresin":
		return "expires_in"
	case "expires":
		return "Expires"
	case "se":
		return "se"
	case "exp":
		return "exp"
	case "expiry":
		return "expiry"
	case "qsigntime":
		return "q-sign-time"
	case "qkeytime":
		return "q-key-time"
	}
	return name
}
