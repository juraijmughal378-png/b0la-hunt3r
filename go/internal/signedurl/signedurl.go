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
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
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
	// Alibaba OSS V4 (review 2026-12-28b).
	"xosssignature": true,
}

// weakSignatureParams mark a presigned URL only beside an
// expiry parameter: a bare token= in a URL is a session
// token shape (another module's surface), while
// token=…&expires_in=… is a minted download link (wave 41).
var weakSignatureParams = map[string]bool{
	"token": true, "sign": true, "authkey": true,
	"hmac": true,
	// imgix s=, JWT/access-token spellings (wave 32).
	"s": true, "jwt": true, "accesstoken": true,
	// nginx secure_link md5= and hash=/auth= CDN
	// spellings beside an expiry (review 2026-12-28).
	"md5": true, "hash": true, "auth": true,
}

// durationParams carry lifetime in seconds directly.
var durationParams = map[string]bool{
	"xamzexpires": true, "xgoogexpires": true,
	"expiresin": true, "ttl": true,
	"validfor": true, "expiresafter": true,
	"lifetime": true, "maxage": true,
	"xossexpires": true,
	// Unit-naming duration spellings (2026-12-29b).
	"expiresinseconds": true, "ttlseconds": true,
	"validityseconds": true,
}

// epochParams carry an absolute expiry instant.
var epochParams = map[string]bool{
	"expires": true, "exp": true, "expiry": true, "se": true,
	"expiresat": true, "expiration": true, "validuntil": true,
	"expire": true, "expireat": true, "validto": true,
	"deadline": true, "notafter": true, "until": true,
	// Epoch spellings (2026-12-29b).
	"expireson": true, "expirydate": true,
}

var urlRe = regexp.MustCompile(`(?i)https?://[^\s"'<>\\)\]]+`)

// relativeURLRe finds path-relative URLs carrying a query
// string in a response body; observe() still requires a
// signature parameter, so ordinary links stay quiet.
var relativeURLRe = regexp.MustCompile(`/[^\s"'<>\\)\]]*\?[^\s"'<>\\)\]]+`)

// bareRelativeURLRe finds dot-relative, bare-relative and
// query-only links in a body ("../download?sig=…",
// "download?sig=…", "?sig=…&expires_in=…", wave 6);
// observe() still requires a signature parameter.
var bareRelativeURLRe = regexp.MustCompile(`(?:\.\.?/)?[A-Za-z0-9][A-Za-z0-9._~%/-]*\?[^\s"'<>\\)\]]+|\?[A-Za-z0-9][^\s"'<>\\)\]]*`)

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
		clampHits(e.Hits), strings.Join(displayIdentities(e.Identities), ", "),
		joinStatuses(dedupeStatuses(e.Statuses)))
	fix := "fix if confirmed: mint presigned URLs with minutes-scale expiry, scope them to one object and method, and prefer authenticated download routes for private data"
	// A verdict the proven lifetime contradicts is not
	// repeated as fact (review 2026-12-26).
	verdict := e.Verdict
	switch {
	case verdict == VerdictLongLived && e.MaxLifetimeSeconds <= LongLivedThreshold:
		verdict = ""
	case verdict == VerdictExtended && e.MaxLifetimeSeconds <= ExtendedThreshold:
		verdict = ""
	case verdict == VerdictShortLived && e.MaxLifetimeSeconds > ExtendedThreshold:
		verdict = ""
	}
	switch verdict {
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
		// A presigned URL carried in a request body is
		// the same bearer capability (review
		// 2026-12-28); absolute URLs only, a relative
		// path in a request body names no host.
		candidates = append(candidates,
			urlRe.FindAllString(perfReplacer1.Replace(ex.RequestBody), -1)...)
		body := perfReplacer1.Replace(ex.ResponseBody)
		candidates = append(candidates, urlRe.FindAllString(body, -1)...)
		// Relative presigned links minted in a body
		// ("/download?sig=…&expires_in=…"). A match whose
		// preceding byte is alphanumeric or a dot is the
		// path tail of an absolute URL already collected.
		for _, loc := range append(relativeURLRe.FindAllStringIndex(body, -1),
			bareRelativeURLRe.FindAllStringIndex(body, -1)...) {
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
	parsed, err := url.Parse(strings.TrimRight(raw, ".,;*}`|"))
	if err != nil {
		return observation{}, false
	}
	// A relative presigned URL ("/download?sig=…") has no
	// host to record; an opaque scheme:path is not a
	// presigned URL shape (wave 41).
	if parsed.Host == "" && (parsed.Scheme != "" || (parsed.Path == "" && parsed.RawQuery == "")) {
		return observation{}, false
	}
	// Semicolon separators and percent-encoded separators
	// (%26/%3D) carry the same parameters to many servers;
	// url.ParseQuery would drop semicolon pairs entirely
	// (wave 41). A semicolon only separates when a
	// parameter name follows: Tencent q-sign-time carries
	// "start;end" inside one value (2026-12-19).
	// Fragment-carried parameters (#sig=…&expires_in=…)
	// are the same capability in SPA download links
	// (wave 32).
	if frag := parsed.Fragment; strings.Contains(frag, "=") {
		if i := strings.Index(frag, "?"); i >= 0 {
			frag = frag[i+1:]
		}
		if parsed.RawQuery != "" {
			parsed.RawQuery += "&"
		}
		parsed.RawQuery += frag
	}
	parsed.RawQuery = perfReplacer2.Replace(parsed.RawQuery)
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
	strongSigned, samlMarker := false, false
	hasPolicy, hasKeyPair := false, false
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
				// Tencent window, Qiniu e=<epoch> beside
				// token=, and CloudFront Policy+Key-Pair-Id
				// all carry expiry a weak signature can
				// pair with (wave 6).
				if norm == "qsigntime" || norm == "qkeytime" {
					hasExpiry = true
				}
				if norm == "e" {
					if _, ok := epochSeconds(value); ok {
						hasExpiry = true
					}
				}
				if norm == "policy" {
					hasPolicy = true
				}
				if norm == "keypairid" {
					hasKeyPair = true
				}
				if signatureParams[norm] {
					signed = true
					if norm != "signature" && norm != "sig" {
						strongSigned = true
					}
				}
				// A JWT riding as token=/jwt= carries
				// its expiry in its claims (wave 32).
				if weakSignatureParams[norm] {
					if _, _, _, hasExp := jwtClaims(value); hasExp {
						hasExpiry = true
					}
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
					samlMarker = true
				}
			}
			params = append(params, qparam{norm, canonicalParam(norm, name), value})
		}
	}
	if hasPolicy && hasKeyPair {
		hasExpiry = true
	}
	// SAML suppression applies to the generic message
	// signature only; a cloud signature beside a stray
	// SigAlg is still a presigned URL (wave 32).
	if samlMarker && !strongSigned {
		return observation{}, false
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
	// Every mechanism that proves a lifetime is
	// considered; the longest proven lifetime wins across
	// mechanisms too, not only within one (wave 6). Ties
	// keep the earlier mechanism / smallest parameter
	// name, deterministically.
	consider := func(param string, life int64) {
		if !ob.proven || life > ob.lifetime {
			ob.param, ob.lifetime, ob.proven = param, life, true
		}
	}
	// Duration expiry proves lifetime directly; when
	// several are present the longest proven lifetime
	// wins (ties keep the smallest parameter name).
	for _, p := range params {
		if !durationParams[p.norm] {
			continue
		}
		n, ok := parseDurationValue(p.value)
		// A ttl at epoch scale is an instant, not a
		// duration; it stays unjudgeable (wave 32).
		if ok && p.norm == "ttl" && n >= 1_000_000_000 {
			continue
		}
		if ok && n >= 0 {
			consider(p.name, n)
		}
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
			epoch, ok := epochSecondsISO(exp.value)
			if !ok {
				continue
			}
			for _, iss := range issues {
				issued, ok := epochSecondsISO(iss.value)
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
	// Any issue-instant spelling pairs with any epoch
	// expiry spelling: iat/issued_at/valid_from/nbf/st
	// beside exp/Expires/expiry/expires_at/… proves the
	// same window whichever names the minter chose.
	epochExpiries := valuesOf("exp", "expires", "expiry", "se",
		"expiresat", "expiration", "validuntil",
		"expire", "expireat", "validto", "deadline",
		"notafter", "until", "expireson", "expirydate")
	if param, life, ok := epochWindow(
		valuesOf("iat", "issuedat", "validfrom", "nbf", "st"),
		epochExpiries); ok {
		consider(param, life)
	}
	// X-Amz-Date / X-Goog-Date issue instants, as epoch
	// qparams so the same window rule applies.
	var dateIssues []qparam
	for _, d := range valuesOf("xamzdate", "xgoogdate") {
		if issued, ok := parseIssueDate(d.value); ok {
			dateIssues = append(dateIssues, qparam{d.norm, d.name,
				strconv.FormatInt(issued.Unix(), 10)})
		}
	}
	if param, life, ok := epochWindow(dateIssues, epochExpiries); ok {
		consider(param, life)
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
			consider(param, best)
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
			consider(p.name, end-start)
		}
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
			consider("exp", end-start)
		} else {
			akamaiExpOnly = true
		}
	}
	// JWT claims window: exp-iat proven from the token
	// itself; exp alone is unjudgeable below (wave 32).
	jwtExpOnly := false
	for _, p := range params {
		if !weakSignatureParams[p.norm] {
			continue
		}
		iat, exp, hasIat, hasExp := jwtClaims(p.value)
		if hasExp && hasIat && exp >= iat {
			consider("exp", exp-iat)
		} else if hasExp {
			jwtExpOnly = true
		}
	}
	// CloudFront custom policy: DateGreaterThan and
	// DateLessThan epoch bounds prove the window
	// (wave 32).
	if hasPolicy && hasKeyPair {
		for _, p := range valuesOf("policy") {
			if start, end, ok := cloudFrontPolicyWindow(p.value); ok && end >= start {
				consider("Policy", end-start)
			}
		}
	}
	if ob.proven {
		return ob, true
	}
	// Any expiry parameter without a provable lifetime;
	// smallest parameter name, deterministically. Empty
	// values do not count (2026-12-19).
	for _, p := range params {
		if strings.TrimSpace(p.value) == "" {
			continue
		}
		expiryShaped := epochParams[p.norm] || durationParams[p.norm] ||
			p.norm == "qsigntime" || p.norm == "qkeytime" ||
			(p.norm == "policy" && hasKeyPair)
		if p.norm == "e" {
			_, expiryShaped = epochSeconds(p.value)
		}
		if expiryShaped {
			ob.param = p.name
			return ob, true
		}
	}
	if akamaiExpOnly || jwtExpOnly {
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
		r = foldDisguisedRune(foldLookalike(r))
		if isFormatRune(r) || unicode.IsSpace(r) {
			continue
		}
		switch r {
		case '_', '-', '.', '[', ']':
			// sig[]=… is the same parameter (wave 6).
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
	} else if n >= 100_000_000_000_000 && n < 100_000_000_000_000_000 {
		// Microsecond scale (wave 6): reading it as
		// seconds invents a millennia-long lifetime.
		n /= 1_000_000
	}
	return n, true
}

// epochSecondsISO is epochSeconds plus ISO-8601 spellings
// (iat/exp minted as timestamps, wave 6).
func epochSecondsISO(value string) (int64, bool) {
	if n, ok := epochSeconds(value); ok {
		return n, true
	}
	value = strings.TrimSpace(value)
	for _, layout := range []string{time.RFC3339, "2006-01-02T15:04:05", "2006-01-02"} {
		if parsedTime, err := time.Parse(layout, value); err == nil {
			return parsedTime.Unix(), true
		}
	}
	return 0, false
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
		// Duplicated fields prove the longest window,
		// as duplicated parameters do (wave 6): earliest
		// st, latest exp, any non-empty hmac.
		switch strings.ToLower(strings.TrimSpace(name)) {
		case "hmac":
			hasHMAC = hasHMAC || strings.TrimSpace(fieldValue) != ""
		case "exp":
			if epoch, parsed := epochSeconds(fieldValue); parsed && (!ok || epoch > end) {
				end, ok = epoch, true
			}
		case "st":
			if epoch, parsed := epochSeconds(fieldValue); parsed && (start < 0 || epoch < start) {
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
	"whsec_", "npm_", "hf_", "glpat-", "pypi-",
	"dop_v1_", "shpat_", "xoxe-",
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
	// Only the exact generated form passes through: a
	// credential glued behind a "{redacted}" prefix is a
	// secret, not a redaction (lane AK 2026-12-30).
	if isGeneratedRedactedLabel(label) {
		return label
	}
	cleaned := strings.Join(strings.Fields(foldStrip(label)), " ")
	cleaned = strings.ToLower(cleaned)
	if cleaned == "" {
		return ""
	}
	if containsSecretShape(cleaned) || identityLeakShaped(cleaned) ||
		utf8.RuneCountInString(cleaned) > 64 {
		return redactedWithHash(cleaned)
	}
	return cleaned
}

// isGeneratedRedactedLabel reports the exact label shape
// redactedWithHash generates ({redacted}~ + 8 hex digits).
func isGeneratedRedactedLabel(label string) bool {
	const prefix = "{redacted}~"
	if !strings.HasPrefix(label, prefix) ||
		len(label) != len(prefix)+8 {
		return false
	}
	for _, c := range label[len(prefix):] {
		if !(c >= '0' && c <= '9' || c >= 'a' && c <= 'f') {
			return false
		}
	}
	return true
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
	fields := strings.Fields(foldDisguisedLetters(foldStrip(raw)))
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
	endpoint = strings.TrimSpace(foldHostText(endpoint))
	if endpoint == "(relative)" || endpoint == "{redacted}" {
		return endpoint
	}
	if scheme, rest, found := strings.Cut(endpoint, "://"); found {
		scheme = strings.ToLower(scheme)
		if scheme == "" || containsSecretShape(scheme) {
			return "{redacted}"
		}
		for i, r := range scheme {
			ok := (r >= 'a' && r <= 'z') ||
				(i > 0 && ((r >= '0' && r <= '9') || r == '+' || r == '-' || r == '.'))
			if !ok {
				return "{redacted}"
			}
		}
		host := rest
		if i := strings.IndexAny(host, "/?#"); i >= 0 {
			host = host[:i]
		}
		if i := strings.LastIndex(host, "@"); i >= 0 {
			host = host[i+1:]
		}
		return scheme + "://" + normaliseHost(scheme, host)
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
	host = strings.ToLower(strings.TrimSpace(foldHostText(host)))
	port := ""
	if h, p, err := net.SplitHostPort(host); err == nil {
		host, port = h, p
	} else if strings.HasPrefix(host, "[") && strings.HasSuffix(host, "]") {
		host = host[1 : len(host)-1]
	}
	host = strings.TrimRight(host, ".")
	if ip := parseLooseIPv4(host); ip != nil {
		host = ip.String()
	}
	if ip := net.ParseIP(host); ip != nil {
		if ip.IsLoopback() {
			host = "localhost"
		} else if ip4 := ip.To4(); ip4 != nil {
			host = ip4.String()
		} else {
			host = "[" + ip.String() + "]"
		}
	} else {
		// Punycode and unicode spellings of one host
		// group together (review 2026-12-26).
		host = decodePunycodeHosts(host)
		labels := strings.Split(host, ".")
		for i, label := range labels {
			judged := label
			if decoded, err := url.PathUnescape(label); err == nil {
				judged = decoded
			}
			if label != "{redacted}" &&
				(containsSecretShape(judged) || models.IsTokenPathSegment(judged) ||
					(len(judged) >= 16 && models.FoldPathSegment(judged) != judged)) {
				labels[i] = "{redacted}"
			}
		}
		host = strings.Join(labels, ".")
	}
	if port != "" && !isAllDigits(port) {
		// A non-numeric port in a hand-built endpoint
		// never prints verbatim (wave 6).
		port = "{redacted}"
	} else if port != "" {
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
	case "e":
		return "e"
	case "policy":
		return "Policy"
	case "ttl":
		return "ttl"
	case "expiresat":
		return "expires_at"
	case "expiration":
		return "expiration"
	case "validuntil":
		return "valid_until"
	case "expire":
		return "expire"
	case "expireat":
		return "expire_at"
	case "validto":
		return "valid_to"
	case "expiresinseconds":
		return "expires_in_seconds"
	case "ttlseconds":
		return "ttl_seconds"
	case "validityseconds":
		return "validity_seconds"
	case "expireson":
		return "expires_on"
	case "expirydate":
		return "expiry_date"
	}
	return name
}

// parseDurationValue reads a duration expiry: plain
// seconds, float seconds (3600.0) and unit spellings
// (30d, 24h, 15m, 90s, 2w) some minters emit (wave 32),
// plus millisecond/minute/year units and ISO-8601
// durations (P30D, PT1H30M). An all-digits value beyond
// int64 clamps.
func parseDurationValue(value string) (int64, bool) {
	value = strings.TrimSpace(value)
	if value == "" {
		return 0, false
	}
	if life, ok := parseISO8601Duration(value); ok {
		return life, true
	}
	multiplier := float64(1)
	lower := strings.ToLower(value)
	switch {
	case strings.HasSuffix(lower, "ms"):
		multiplier, value = 0.001, value[:len(value)-2]
	case strings.HasSuffix(lower, "min"):
		multiplier, value = 60, value[:len(value)-3]
	default:
		switch value[len(value)-1] {
		case 's', 'S':
			value = value[:len(value)-1]
		case 'm', 'M':
			multiplier, value = 60, value[:len(value)-1]
		case 'h', 'H':
			multiplier, value = 3600, value[:len(value)-1]
		case 'd', 'D':
			multiplier, value = 86400, value[:len(value)-1]
		case 'w', 'W':
			multiplier, value = 604800, value[:len(value)-1]
		case 'y', 'Y':
			multiplier, value = 365*86400, value[:len(value)-1]
		}
	}
	value = strings.TrimSpace(value)
	if isAllDigits(value) && multiplier == 1 {
		n, err := strconv.ParseInt(value, 10, 64)
		if err != nil {
			return math.MaxInt64, true
		}
		return n, true
	}
	f, err := strconv.ParseFloat(value, 64)
	if err != nil || f < 0 || math.IsNaN(f) || math.IsInf(f, 0) {
		return 0, false
	}
	seconds := f * multiplier
	if seconds >= float64(math.MaxInt64) {
		return math.MaxInt64, true
	}
	return int64(seconds), true
}

// parseISO8601Duration reads P[n]W / P[n]DT[n]H[n]M[n]S
// durations. Calendar months/years are not fixed lengths
// and stay unjudgeable; weeks and days are.
func parseISO8601Duration(value string) (int64, bool) {
	if len(value) < 3 || (value[0] != 'P' && value[0] != 'p') {
		return 0, false
	}
	rest := value[1:]
	var total float64
	seen := false
	inTime := false
	for len(rest) > 0 {
		if rest[0] == 'T' || rest[0] == 't' {
			if inTime {
				return 0, false
			}
			inTime = true
			rest = rest[1:]
			if rest == "" {
				return 0, false
			}
			continue
		}
		i := 0
		for i < len(rest) && (isDigitByte(rest[i]) || rest[i] == '.') {
			i++
		}
		if i == 0 || i >= len(rest) {
			return 0, false
		}
		n, err := strconv.ParseFloat(rest[:i], 64)
		if err != nil || n < 0 {
			return 0, false
		}
		var mult float64
		switch unit := rest[i]; {
		case !inTime && (unit == 'W' || unit == 'w'):
			mult = 604800
		case !inTime && (unit == 'D' || unit == 'd'):
			mult = 86400
		case inTime && (unit == 'H' || unit == 'h'):
			mult = 3600
		case inTime && (unit == 'M' || unit == 'm'):
			mult = 60
		case inTime && (unit == 'S' || unit == 's'):
			mult = 1
		default:
			return 0, false
		}
		total += n * mult
		seen = true
		rest = rest[i+1:]
	}
	if !seen {
		return 0, false
	}
	if total >= float64(math.MaxInt64) {
		return math.MaxInt64, true
	}
	return int64(total), true
}

// parseIssueDate reads X-Amz-Date / X-Goog-Date in the
// compact SigV4 spelling and ISO-8601 variants.
func parseIssueDate(value string) (time.Time, bool) {
	value = strings.TrimSpace(value)
	for _, layout := range []string{
		"20060102T150405Z", time.RFC3339,
		"2006-01-02T15:04:05", "2006-01-02",
	} {
		if parsed, err := time.Parse(layout, value); err == nil {
			return parsed, true
		}
	}
	return time.Time{}, false
}

// jwtClaims reads iat/exp from a JWT payload without
// recording any claim value beyond the two instants.
// Only the three-part base64url shape counts.
func jwtClaims(value string) (iat, exp int64, hasIat, hasExp bool) {
	parts := strings.Split(strings.TrimSpace(value), ".")
	if len(parts) != 3 {
		return 0, 0, false, false
	}
	payload, err := base64.RawURLEncoding.DecodeString(parts[1])
	if err != nil {
		if payload, err = base64.URLEncoding.DecodeString(parts[1]); err != nil {
			return 0, 0, false, false
		}
	}
	// Duplicate iat/exp keys (2026-12-29c): a map decode is
	// last-wins, but duplicated parameters prove the longest
	// window, so every occurrence is read — earliest iat,
	// latest exp.
	dec := json.NewDecoder(strings.NewReader(string(payload)))
	dec.UseNumber()
	tok, err := dec.Token()
	if err != nil {
		return 0, 0, false, false
	}
	if d, ok := tok.(json.Delim); !ok || d != '{' {
		return 0, 0, false, false
	}
	claim := func(v any) (int64, bool) {
		var n float64
		switch v := v.(type) {
		case json.Number:
			parsed, err := v.Float64()
			if err != nil {
				return 0, false
			}
			n = parsed
		case string:
			// Some minters stringify NumericDate claims.
			parsed, err := strconv.ParseFloat(strings.TrimSpace(v), 64)
			if err != nil {
				return 0, false
			}
			n = parsed
		default:
			return 0, false
		}
		if math.IsNaN(n) || math.IsInf(n, 0) {
			return 0, false
		}
		// Millisecond- and microsecond-scale claims read
		// as such, as epoch parameters already do;
		// reading them as seconds invents a 1000x (or
		// 1e6x, review 2026-12-29) lifetime.
		if n >= 100_000_000_000 && n < 100_000_000_000_000 {
			n /= 1000
		} else if n >= 100_000_000_000_000 && n < 100_000_000_000_000_000 {
			n /= 1_000_000
		}
		return int64(n), true
	}
	for dec.More() {
		ktok, err := dec.Token()
		if err != nil {
			return 0, 0, false, false
		}
		key, _ := ktok.(string)
		var raw any
		if err := dec.Decode(&raw); err != nil {
			return 0, 0, false, false
		}
		// Nested values decode as maps with float64 leaves;
		// only top-level scalar iat/exp are judged, as before.
		if f, ok := raw.(float64); ok {
			raw = json.Number(strconv.FormatFloat(f, 'g', -1, 64))
		}
		switch key {
		case "iat":
			if v, ok := claim(raw); ok && (!hasIat || v < iat) {
				iat, hasIat = v, true
			}
		case "exp":
			if v, ok := claim(raw); ok && (!hasExp || v > exp) {
				exp, hasExp = v, true
			}
		}
	}
	return iat, exp, hasIat, hasExp
}

// cloudFrontPolicyWindow extracts the DateGreaterThan /
// DateLessThan AWS:EpochTime bounds from a CloudFront
// custom policy, in standard or CloudFront's own
// base64 alphabet (-, _, ~ for +, =, /).
func cloudFrontPolicyWindow(value string) (start, end int64, ok bool) {
	value = strings.TrimSpace(value)
	candidates := []string{value,
		perfReplacer3.Replace(value)}
	var decoded []byte
	for _, candidate := range candidates {
		for _, enc := range []*base64.Encoding{
			base64.StdEncoding, base64.RawStdEncoding,
			base64.URLEncoding, base64.RawURLEncoding,
		} {
			if raw, err := enc.DecodeString(candidate); err == nil {
				decoded = raw
				break
			}
		}
		if decoded != nil {
			break
		}
	}
	if decoded == nil {
		return 0, 0, false
	}
	var doc any
	if err := json.Unmarshal(decoded, &doc); err != nil {
		return 0, 0, false
	}
	// Bounds pair within one Condition object: combining
	// the earliest start of one statement with the latest
	// end of another invents a window no statement grants
	// (lane AK 2026-12-30). The longest single-condition
	// window wins.
	var walk func(node any)
	walk = func(node any) {
		switch typed := node.(type) {
		case map[string]any:
			condStart, hasStart := epochBound(typed["DateGreaterThan"])
			condEnd, hasEnd := epochBound(typed["DateLessThan"])
			if hasStart && hasEnd && condEnd >= condStart &&
				(!ok || condEnd-condStart > end-start) {
				start, end, ok = condStart, condEnd, true
			}
			for _, child := range typed {
				walk(child)
			}
		case []any:
			for _, child := range typed {
				walk(child)
			}
		}
	}
	walk(doc)
	return start, end, ok
}

func epochBound(node any) (int64, bool) {
	inner, isMap := node.(map[string]any)
	if !isMap {
		return 0, false
	}
	n, isNum := inner["AWS:EpochTime"].(float64)
	return int64(n), isNum
}

// parseLooseIPv4 reads inet_aton spellings (2130706433,
// 0177.0.0.1, 0x7f.1, 127.1) so they group with the
// canonical address (wave 32). A single small decimal
// label stays a hostname.
func parseLooseIPv4(host string) net.IP {
	parts := strings.Split(host, ".")
	if len(parts) > 4 {
		return nil
	}
	values := make([]uint64, len(parts))
	loose := len(parts) > 1
	for i, part := range parts {
		if part == "" || strings.Contains(part, "_") {
			return nil
		}
		v, err := strconv.ParseUint(part, 0, 64)
		if err != nil {
			return nil
		}
		values[i] = v
		if strings.HasPrefix(strings.ToLower(part), "0x") ||
			(len(part) > 1 && part[0] == '0') {
			loose = true
		}
	}
	if !loose && values[0] <= 255 {
		return nil
	}
	for _, v := range values[:len(values)-1] {
		if v > 255 {
			return nil
		}
	}
	last := values[len(values)-1]
	if last >= uint64(1)<<(8*(5-len(values))) {
		return nil
	}
	ip := make(net.IP, 4)
	for i, v := range values[:len(values)-1] {
		ip[i] = byte(v)
	}
	for i := 3; i >= len(values)-1; i-- {
		ip[i] = byte(last)
		last >>= 8
	}
	return ip
}

// Hoisted constant replacers (2026-12-23 stress
// profile): building a strings.Replacer per call
// allocated ~2GB per 10k-exchange Collect roll-up;
// a Replacer is safe for concurrent use, so build once.
var perfReplacer1 = strings.NewReplacer("&amp;", "&", "&AMP;", "&", "&#38;", "&",
	"&#x26;", "&", "&#X26;", "&",
	`\/`, "/", `\u0026`, "&",
	`\u003d`, "=", `\u003D`, "=")
var perfReplacer2 = strings.NewReplacer("%26", "&", "%3D", "=", "%3d", "=")
var perfReplacer3 = strings.NewReplacer("-", "+", "_", "=", "~", "/")
