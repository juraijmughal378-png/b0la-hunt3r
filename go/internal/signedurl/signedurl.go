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
// X-Goog-Signature, Signature, sig, …). URLs are read
// from the request URL and from absolute URLs embedded
// in response bodies (where download links are minted).
// Lifetime is computed only when the recording itself
// proves it, deterministically, with no wall clock:
//
//   - duration expiry: X-Amz-Expires / X-Goog-Expires /
//     expires_in (seconds) is the lifetime directly.
//   - paired timestamps: X-Amz-Date with an epoch
//     Expires, or Azure SAS st with se, give lifetime as
//     their difference.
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
	"net/url"
	"regexp"
	"sort"
	"strconv"
	"strings"
	"time"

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
}

// weakSignatureParams mark a presigned URL only beside an
// expiry parameter: a bare token= in a URL is a session
// token shape (another module's surface), while
// token=…&expires_in=… is a minted download link (wave 41).
var weakSignatureParams = map[string]bool{
	"token": true, "sign": true, "authkey": true,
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

var urlRe = regexp.MustCompile(`https?://[^\s"'<>\\)\]]+`)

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
func (e Entry) Detail() string {
	where := fmt.Sprintf("%s exchange carried a presigned URL for %s", e.Method, e.Endpoint)
	seen := fmt.Sprintf("%d hit(s), identities %s, statuses %s; signature and path not recorded",
		e.Hits, strings.Join(e.Identities, ", "), joinStatuses(e.Statuses))
	fix := "fix if confirmed: mint presigned URLs with minutes-scale expiry, scope them to one object and method, and prefer authenticated download routes for private data"
	switch e.Verdict {
	case VerdictLongLived:
		return fmt.Sprintf("%s with proven lifetime up to %d seconds via %q, over the %d-second threshold (%s) — signal only: whoever holds the link is authorised until it expires; %s",
			where, e.MaxLifetimeSeconds, e.Param, LongLivedThreshold, seen, fix)
	case VerdictNoExpiry:
		return fmt.Sprintf("%s with a signature but no expiry parameter (%s) — signal only: nothing in the URL expires it, though server-side revocation may exist; %s",
			where, seen, fix)
	case VerdictExtended:
		return fmt.Sprintf("%s with proven lifetime up to %d seconds via %q, over the %d-second threshold (%s) — signal only; %s",
			where, e.MaxLifetimeSeconds, e.Param, ExtendedThreshold, seen, fix)
	case VerdictUnjudgeable:
		return fmt.Sprintf("%s with expiry parameter %q but no issue time in the recording, so lifetime cannot be proven offline (%s) — inventoried, not guessed",
			where, e.Param, seen)
	case VerdictShortLived:
		return fmt.Sprintf("%s with proven lifetime up to %d seconds via %q (%s) — inventoried quiet",
			where, e.MaxLifetimeSeconds, e.Param, seen)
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
		method := strings.ToUpper(strings.TrimSpace(stripControl(ex.Method)))
		method = strings.Map(func(r rune) rune {
			if (r >= 'A' && r <= 'Z') || r == '-' {
				return r
			}
			return -1
		}, method)
		candidates := []string{ex.URL}
		body := strings.NewReplacer("&amp;", "&", `\/`, "/", `\u0026`, "&").Replace(ex.ResponseBody)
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
	// (wave 41).
	parsed.RawQuery = strings.NewReplacer(
		";", "&", "%26", "&", "%3D", "=", "%3d", "=").Replace(parsed.RawQuery)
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
		if durationParams[norm] || epochParams[norm] {
			hasExpiry = true
		}
		for _, value := range values {
			if strings.TrimSpace(value) != "" {
				if signatureParams[norm] {
					signed = true
				}
				if weakSignatureParams[norm] {
					weakSigned = true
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
	first := func(norm string) (qparam, bool) {
		for _, p := range params {
			if p.norm == norm {
				return p, true
			}
		}
		return qparam{}, false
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
	// Paired timestamps: X-Amz-Date / X-Goog-Date + epoch
	// Expires, iat + exp epoch pair, or Azure SAS st + se.
	// An expiry before its issue time proves no lifetime:
	// fall through to unjudgeable (wave 41).
	if exp, ok := first("exp"); ok {
		if iat, ok := first("iat"); ok {
			issued, err1 := strconv.ParseInt(strings.TrimSpace(iat.value), 10, 64)
			epoch, err2 := strconv.ParseInt(strings.TrimSpace(exp.value), 10, 64)
			if err1 == nil && err2 == nil && epoch >= issued {
				ob.param, ob.proven = exp.name, true
				ob.lifetime = epoch - issued
				if issued < 0 && epoch > math.MaxInt64+issued {
					ob.lifetime = math.MaxInt64
				}
				return ob, true
			}
		}
	}
	if exp, ok := first("expires"); ok {
		date, hasDate := first("xamzdate")
		if !hasDate {
			date, hasDate = first("xgoogdate")
		}
		if hasDate {
			if issued, err := time.Parse("20060102T150405Z", date.value); err == nil {
				epoch, err := strconv.ParseInt(strings.TrimSpace(exp.value), 10, 64)
				if err != nil && isAllDigits(strings.TrimSpace(exp.value)) {
					epoch, err = math.MaxInt64, nil
				}
				if err == nil &&
					epoch >= issued.Unix() {
					ob.param, ob.proven = exp.name, true
					ob.lifetime = epoch - issued.Unix()
					if issued.Unix() < 0 && epoch > math.MaxInt64+issued.Unix() {
						ob.lifetime = math.MaxInt64
					}
					return ob, true
				}
			}
		}
	}
	if se, ok := first("se"); ok {
		if st, ok := first("st"); ok {
			start, err1 := time.Parse(time.RFC3339, st.value)
			end, err2 := time.Parse(time.RFC3339, se.value)
			if err1 == nil && err2 == nil && !end.Before(start) {
				ob.param, ob.proven = se.name, true
				ob.lifetime = int64(end.Sub(start).Seconds())
				return ob, true
			}
		}
	}
	// Any expiry parameter without a provable lifetime;
	// smallest parameter name, deterministically.
	for _, p := range params {
		if epochParams[p.norm] || durationParams[p.norm] {
			ob.param = p.name
			return ob, true
		}
	}
	ob.noExpiry = true
	return ob, true
}

func normalise(name string) string {
	lowered := strings.ToLower(name)
	lowered = strings.ReplaceAll(lowered, "_", "")
	lowered = strings.ReplaceAll(lowered, "-", "")
	lowered = strings.ReplaceAll(lowered, ".", "")
	return lowered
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

func stripControl(s string) string {
	return strings.Map(func(r rune) rune {
		if r < 0x20 || r == 0x7f {
			return -1
		}
		return r
	}, s)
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

// normaliseHost lowercases the host, drops a trailing dot
// and drops the port only when it is the scheme's default
// (wave 41).
func normaliseHost(scheme, host string) string {
	host = strings.ToLower(strings.TrimSpace(host))
	if i := strings.LastIndex(host, ":"); i >= 0 && !strings.HasSuffix(host, "]") {
		port := host[i+1:]
		if (strings.EqualFold(scheme, "http") && port == "80") ||
			(strings.EqualFold(scheme, "https") && port == "443") {
			host = host[:i]
		}
	}
	return strings.TrimSuffix(host, ".")
}

// cleanIdentity normalises an identity label for grouping
// and display (wave 41).
func cleanIdentity(label string) string {
	return strings.TrimSpace(stripControl(label))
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
	}
	return name
}
