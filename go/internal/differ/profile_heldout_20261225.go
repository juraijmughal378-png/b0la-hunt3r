package differ

// Held-out probing round (2026-12-25, Lane C): new dynamic
// shapes that legitimately rotate between fetches of one
// object, and new private shapes the existing masks were
// swallowing. The dangerous direction was fixed first:
//
//   - volatile *_at/*_count masked any scalar, so prose
//     under meet_at/word_count, a failed_login_count and a
//     schedule starts_at/due_at all compared equal;
//   - secret/session segment matching masked content
//     compounds (token_balance, secret_recipe, pin_location,
//     otp_attempts_remaining, password_notes, csrf_notes);
//   - profile labels masked notes compounds
//     (hostname_notes, utm_source_notes);
//   - whole-value shape masking merged an appointment /
//     deadline ISO time, a hex owner and an epoch-shaped
//     balance/amount;
//   - text ISO/RFC masking merged appointment times;
//   - cache-buster parameters masked empty-vs-present and
//     prose values (?ts=alice-diary);
//   - relative-time masking merged record recency
//     ("diagnosed 5 days ago" vs "500 days ago");
//   - timing labels masked prose (duration_ms: "alice diary").
//
// Dynamic additions, each with private controls in the
// pinned tests: vendor request IDs (x-amz-id-2, x-amz-cf-id,
// x-azure-ref, sentry-trace, x-cloud-trace-context,
// apigw-requestid, x-vercel-id), *_seconds / *_time_ms /
// context-bound *_duration timing fields (numeric values
// only), captcha widget response tokens (g-recaptcha /
// h-captcha / cf-turnstile), Server-Timing dur= values,
// X-Cache/CF-Cache-Status enum values, Azure SAS se/st
// expiry parameters, cursor/utm/cache-buster parameters
// inside JSON string URLs, and numeric data-timestamp /
// data-server-time HTML attributes. Profile equality stays
// triage only, never proof; ProfileAuto gains only the
// false-equal guards and the captcha secret names, which
// are credential-shaped in every profile.

import (
	"regexp"
	"strconv"
	"strings"
	"unicode/utf8"
)

// contentTailSnake reports whether the last segment of a
// snake name names content about a thing rather than the
// thing's rotating value: notes/description/comment prose,
// and the value words balance/price/amount/recipe/flavour/
// dish/location/remaining/attempts that turned secret
// compounds into content (token_balance, secret_recipe,
// pin_location, otp_attempts_remaining). It extends
// isMetadataSnake, so secret/session classification refuses
// these names; the same tail refuses HTML secret-field
// masking and profile rotation labels.
func contentTailSnake(snake string) bool {
	last := snake
	if i := strings.LastIndexByte(snake, '_'); i >= 0 {
		last = snake[i+1:]
	}
	switch last {
	case "note", "notes", "description", "comment", "comments",
		"balance", "price", "amount", "recipe", "flavor",
		"flavour", "dish", "location", "remaining", "attempts":
		return true
	}
	return false
}

// volatileValueMasks reports whether a scalar under a
// volatile (*_at/*_count/timestamp/views/…) name is shaped
// like the rotating value the name promises. Numbers always
// mask. A string masks only when it is a single token or a
// recognisable time/count spelling (ISO, RFC 1123, epoch,
// date, display date, relative label, grouped number):
// prose with spaces ("alice home street" under meet_at,
// "alice secret diary words" under word_count) is content
// the label was hiding, not a timestamp or a counter.
func volatileValueMasks(child any) bool {
	s, ok := child.(string)
	if !ok {
		return isMaskableScalar(child)
	}
	trimmed := strings.TrimSpace(s)
	if trimmed == "" {
		return false
	}
	if !strings.ContainsAny(trimmed, " \t\r\n") {
		return true // single token: epoch, ISO, count, t1, …
	}
	if isoTimeRe.MatchString(trimmed) && validISOTime(trimmed) {
		return true
	}
	// Space before the UTC offset ("2026-12-24 10:15:00
	// +05:00") is the same timestamp spelling.
	if isoSpaceOffsetRe.MatchString(trimmed) &&
		validISOTime(trimmed) {
		return true
	}
	if rfc1123Re.MatchString(trimmed) && validRFC1123(trimmed) {
		return true
	}
	// Display/relative spellings carry spaces legitimately:
	// "24 Dec 2026, 10:15 PKT", "2 minutes ago",
	// "Thu, 24 Dec 2026 05:15:00 GMT" (RFC above).
	if displayTimeShape(trimmed) || relativeTimeShape(trimmed) {
		return true
	}
	return false
}

var (
	displayDateShapeRe = regexp.MustCompile(
		`(?i)^\d{1,2}\s+(?:jan|feb|mar|apr|may|jun|jul|aug|sep|oct|nov|dec)[a-z]*\s+\d{4}(?:,?\s+\d{1,2}:\d{2}(?::\d{2})?(?:\s*(?:am|pm))?(?:\s+[A-Z]{2,5})?)?$` +
			`|^\d{1,2}/\d{1,2}/\d{4}(?:\s+\d{1,2}:\d{2}(?::\d{2})?(?:\s*(?:am|pm))?)?$`)
	isoSpaceOffsetRe = regexp.MustCompile(
		`^\d{4}-\d{2}-\d{2}[Tt ]\d{2}:\d{2}(:\d{2}(\.\d+)?)?\s+([Zz]|[+-]\d{2}(:?\d{2})?)$`)
	relativeShapeRe = regexp.MustCompile(
		`(?i)^(?:\d+\s*(?:seconds?|minutes?|hours?|days?|weeks?|months?|years?)\s+ago|just\s+now)$`)
)

func displayTimeShape(s string) bool { return displayDateShapeRe.MatchString(s) }
func relativeTimeShape(s string) bool {
	return relativeShapeRe.MatchString(s)
}

// volatileNameRefused reports whether a *_at/*_count name
// is schedule or security state rather than fetch
// bookkeeping, whatever its value shape: starts_at/due_at
// name when the private thing happens, and
// failed_login_count / otp_attempt_count name how close an
// account is to lockout. Engagement counters (view_count)
// and bookkeeping times (created_at, fetched_at) keep
// masking.
func volatileNameRefused(snake string) bool {
	// Lane S perf: segment switch instead of a variadic
	// want list (slice allocation + linear compares per
	// *_at/*_count field). Same token sets as before.
	if strings.HasSuffix(snake, "_at") {
		for start := 0; ; {
			end := len(snake)
			if sep := strings.IndexByte(snake[start:], '_'); sep >= 0 {
				end = start + sep
			}
			switch snake[start:end] {
			case "start", "starts", "begin", "begins", "end",
				"ends", "due", "scheduled", "appointment",
				"meeting", "deadline", "birth", "born", "departure",
				"arrival",
				// Account-state times (2026-12-26):
				// last_login_at / password_changed_at
				// name security events, renews_at an
				// entitlement, paid/charged/refunded/
				// shipped/delivered/cancelled a record
				// event — none rotates per fetch.
				"login", "password", "renews", "renewal",
				"paid", "charged", "refunded", "shipped",
				"delivered", "cancelled", "canceled",
				"suspended", "banned":
				return true
			}
			if end == len(snake) {
				return false
			}
			start = end + 1
		}
	}
	if strings.HasSuffix(snake, "_count") {
		for start := 0; ; {
			end := len(snake)
			if sep := strings.IndexByte(snake[start:], '_'); sep >= 0 {
				end = start + sep
			}
			switch snake[start:end] {
			case "failed", "failure", "failures", "attempt",
				"attempts", "lockout", "otp", "login",
				"password", "auth", "banned", "suspended",
				// Private/account-state counters
				// (2026-12-26): unread mail, active
				// sessions, credits/points/coins and
				// quota/seats/devices are the account's
				// state, not engagement noise.
				"unread", "session", "sessions", "credits",
				"credit", "points", "coins", "balance", "quota",
				"seats", "seat", "devices",
				// Private/account-state counters
				// (2026-12-30): salary, admin/
				// permission/role/owner and
				// order/transaction/payment/
				// invoice/document/notification
				// counts name the account's
				// state, not engagement noise.
				"salary", "admin", "permission",
				"permissions", "role", "roles", "owner",
				"private", "secret", "order", "orders",
				"transaction", "transactions",
				"payment", "payments", "invoice",
				"invoices", "document", "documents",
				"notification", "notifications",
				// Usage counters (lane BB 2026-12-30):
				// request/trace/span counts are the
				// account's metered usage, not
				// engagement noise like view_count.
				"request", "requests", "trace",
				// Lane C: token/remaining counts are
				// entitlement state, not engagement.
				"token", "tokens", "remaining",
				"traces", "span", "spans":
				return true
			}
			if end == len(snake) {
				return false
			}
			start = end + 1
		}
	}
	return false
}

// scheduleContextBefore reports whether the text just
// before position p names a schedule (appointment,
// meeting, deadline, due, starts/ends, departure, arrival,
// birth, check-in/out), so an ISO/RFC time there is the
// private event time, not fetch bookkeeping. The lookback
// is short and word-tokenised: "residue" does not trip
// "due", and a keyword pages earlier does not refuse a
// later served-at timestamp.
func scheduleContextBefore(s string, p int) bool {
	start := p - 48
	if start < 0 {
		start = 0
	}
	// Lane S perf (2026-12-25): allocation-free form of
	// the original ToLower + FieldsFunc scan, which ran
	// per timestamp match in a large text body. Word
	// characters are exactly the runes strings.ToLower
	// maps into [a-z]: ASCII letters and K (Kelvin, lowers
	// to k) and İ (lowers to i). ſ and accented letters
	// stay separators, as before.
	window := s[start:p]
	for i := 0; i < len(window); {
		c := window[i]
		if !(c >= 'a' && c <= 'z' || c >= 'A' && c <= 'Z' ||
			c >= 0x80) {
			i++
			continue
		}
		// One word: [a-z] after folding, counted in runes.
		j, runes := i, 0
		for j < len(window) {
			cj := window[j]
			if cj < 0x80 {
				if !(cj >= 'a' && cj <= 'z' ||
					cj >= 'A' && cj <= 'Z') {
					break
				}
				j++
				runes++
				continue
			}
			r, size := utf8.DecodeRuneInString(window[j:])
			if r != 'K' && r != 'İ' {
				break
			}
			j += size
			runes++
		}
		if runes == 0 {
			// A non-Kelvin multibyte rune: separator.
			_, size := utf8.DecodeRuneInString(window[i:])
			i += size
			continue
		}
		switch runes {
		case 3, 4, 5, 6, 7, 8, 9, 11:
			for _, want := range []string{
				"appointment", "meeting", "deadline",
				"scheduled", "schedule", "due", "starts",
				"ends", "departure", "arrival", "birth",
				"checkin", "checkout",
			} {
				if len(want) == runes &&
					matchScheduleAt(window, i, want) {
					return true
				}
			}
		}
		i = j
	}
	for i := 0; i < len(window); i++ {
		if window[i] != 'c' && window[i] != 'C' {
			continue
		}
		if matchScheduleAt(window, i, "check-in") ||
			matchScheduleAt(window, i, "check-out") {
			return true
		}
	}
	return false
}

// matchScheduleAt reports whether s[i:] begins with want
// (lowercase ASCII, may contain '-') under strings.ToLower
// folding: ASCII case, K→k and İ→i are the only runes
// ToLower maps into [a-z].
func matchScheduleAt(s string, i int, want string) bool {
	j := i
	for k := 0; k < len(want); k++ {
		if j >= len(s) {
			return false
		}
		c := s[j]
		if c < 0x80 {
			if c >= 'A' && c <= 'Z' {
				c += 'a' - 'A'
			}
			if c != want[k] {
				return false
			}
			j++
			continue
		}
		r, size := utf8.DecodeRuneInString(s[j:])
		var folded byte
		switch r {
		case 'K':
			folded = 'k'
		case 'İ':
			folded = 'i'
		default:
			return false
		}
		if folded != want[k] {
			return false
		}
		j += size
	}
	return true
}

// numericString reports whether s is a plain number
// spelling (optional sign, digits, one decimal point,
// optional exponent): the only string shape a timing
// measurement legitimately takes.
func numericString(s string) bool {
	s = strings.TrimSpace(s)
	if s == "" {
		return false
	}
	_, err := strconv.ParseFloat(s, 64)
	if err != nil {
		return false
	}
	// ParseFloat also accepts hex floats, Inf and NaN;
	// a timing value is none of those.
	for i := 0; i < len(s); i++ {
		c := s[i]
		if !(c >= '0' && c <= '9' || c == '.' || c == 'e' ||
			c == 'E' || c == '+' || c == '-') {
			return false
		}
	}
	return true
}

// timingValueMasks: a timing field masks only a numeric
// value. Prose under duration_ms is content the label was
// hiding, exactly as prose under meet_at was.
func timingValueMasks(child any) bool {
	switch v := child.(type) {
	case string:
		// A unit-suffixed measurement string ("12ms"
		// under elapsedMs, lane BB 2026-12-30) masks on
		// the same numeric-only terms; prose stays.
		return numericString(v) || timingUnitString(v)
	default:
		return isMaskableScalar(child)
	}
}

// timingUnitString reports whether s is a plain number
// carrying a time-unit suffix (12ms, 1.5 seconds, 900us).
func timingUnitString(s string) bool {
	s = strings.TrimSpace(s)
	for _, unit := range []string{
		"milliseconds", "millisecond", "millis",
		"microseconds", "microsecond", "micros",
		"nanoseconds", "nanosecond", "nanos",
		"seconds", "second", "secs", "sec",
		"ms", "us", "µs", "ns", "s",
	} {
		if len(s) > len(unit) &&
			strings.EqualFold(s[len(s)-len(unit):], unit) {
			return numericString(
				strings.TrimSpace(s[:len(s)-len(unit)]))
		}
	}
	return false
}

// cacheBusterValueMasks reports whether a cache-buster
// parameter value is shaped like one: non-empty and
// carrying a digit (epoch ts/_ values, hex-ish cb/rnd
// tokens). An empty value is a state distinct from a
// present one, and a digit-free word (?ts=alice-diary) is
// content. A digit-free random token stays a reported
// difference — the safe direction.
func cacheBusterValueMasks(value string) bool {
	if value == "" {
		return false
	}
	for i := 0; i < len(value); i++ {
		if value[i] >= '0' && value[i] <= '9' {
			return true
		}
	}
	return false
}

// captchaResponseSnake reports whether a field name is a
// captcha widget's response-token field. The exact vendor
// names only: captcha_answer is a user's answer (content),
// and a bare captcha field can be the challenge itself.
func captchaResponseSnake(snake string) bool {
	switch snake {
	case "g_recaptcha_response", "h_captcha_response",
		"cf_turnstile_response", "recaptcha_response",
		"turnstile_response":
		return true
	}
	return false
}

// htmlFieldName extracts the name= attribute value from an
// HTML tag fragment match, quoted or unquoted, or "".
var htmlNameAttrRe = regexp.MustCompile(
	`(?i)\bname\s*=\s*(?:"([^"]*)"|'([^']*)'|([^\s>"']+))`)

func htmlFieldName(match string) string {
	groups := htmlNameAttrRe.FindStringSubmatch(match)
	if groups == nil {
		return ""
	}
	for _, g := range groups[1:] {
		if g != "" {
			return g
		}
	}
	return ""
}

// htmlSecretFieldRefused reports whether an HTML field
// whose name merely contains a secret marker is really a
// content field (password_notes, token_balance): the same
// content-tail guard as JSON classification.
func htmlSecretFieldRefused(match string) bool {
	name := htmlFieldName(match)
	return name != "" && contentTailSnake(snakeKey(name))
}

var (
	// Captcha widget response tokens carried as textarea
	// content (h-captcha) rather than a value= attribute.
	captchaTextareaRe = regexp.MustCompile(
		`(?is)(<textarea\b[^>]*\bname\s*=\s*["'](?:g-recaptcha-response|h-captcha-response|cf-turnstile-response)["'][^>]*>)[^<]*(</textarea\s*>)`)
	// Vendor request-ID assignments in prose/headers-as-text.
	// Exact names only; a -notes suffix cannot match because
	// the separator must follow the name directly.
	vendorRequestIDAssignRe = regexp.MustCompile(
		`(?i)(["']?(?:x-amz-id-2|x-amz-cf-id|x-azure-ref|sentry-trace|x-cloud-trace-context|apigw-requestid|x-vercel-id|x-datadog-parent-id|x-b3-parentspanid|ot-tracer-traceid|ot-tracer-spanid|x-instana-t|x-instana-s|elastic-apm-traceparent)["']?\s*[:=]\s*)(?:"[^"]*"|'[^']*'|[^\s,;&}\]<"']+)`)
	// Server-Timing header: only dur= numbers rotate; metric
	// names and desc= text are content.
	serverTimingRe    = regexp.MustCompile(`(?i)\bserver-timing\s*:[^\r\n]*`)
	serverTimingDurRe = regexp.MustCompile(
		`(?i)(\bdur\s*=\s*)\d+(?:\.\d+)?`)
	// Cache-status headers: enum values only, so
	// "X-Cache: alice" stays content.
	cacheStatusRe = regexp.MustCompile(
		`(?i)\b(x-cache|cf-cache-status)(\s*[:=]\s*)(?:HIT|MISS|DYNAMIC|BYPASS|EXPIRED|STALE|REVALIDATED|UPDATING)\b`)
	// Azure SAS expiry/start parameters: ISO-shaped values
	// only (percent-encoded colons accepted), so ?se=alice
	// stays content. sig= already masks as a secret.
	azureSASParamRe = regexp.MustCompile(
		`(?i)([?&](?:se|st)=)\d{4}-\d{2}-\d{2}T\d{2}(?:%3A|:)\d{2}(?:%3A|:)\d{2}(?:\.\d+)?(?:Z|%2B\d{2}(?:%3A|:)\d{2}|[+-]\d{2}(?:%3A|:)\d{2})?`)
	// Numeric server-clock attributes in HTML. The name
	// list is exact; data-appointment-time is content, and
	// a prose value does not match the numeric shape.
	dataClockAttrRe = regexp.MustCompile(
		`(?i)(\bdata-(?:timestamp|server-time|generated-at|fetched-at)\s*=\s*["'])(?:\d{9,}(?:\.\d+)?|\d{4}-\d{2}-\d{2}[Tt ]\d{2}:\d{2}(?::\d{2}(?:\.\d+)?)?(?:[Zz]|[+-]\d{2}:?\d{2})?)(["'])`)
)

// maskHeldoutText applies the 2026-12-25 text-shaped
// dynamic masks inside one canary-free segment.
func maskHeldoutText(s string) string {
	out := vendorRequestIDAssignRe.ReplaceAllString(s, "${1}"+MaskRequestID)
	out = serverTimingRe.ReplaceAllStringFunc(out, func(line string) string {
		return serverTimingDurRe.ReplaceAllString(line, "${1}"+MaskElapsed)
	})
	out = cacheStatusRe.ReplaceAllString(out, "${1}${2}"+MaskVolatile)
	out = azureSASParamRe.ReplaceAllString(out, "${1}"+MaskTime)
	return out
}

// maskJSONStringURLParams masks rotating URL parameters
// (cursor, utm_*, cache-buster) inside a JSON string
// value — a "next": "/items?cursor=…" href rotates exactly
// as the same href in HTML does. Query-position anchors and
// the existing value guards are the safety property: prose
// assignments (utm_campaign=spring with no ?/&) and
// cursor_notes= stay content, and canary markers are never
// masked.
func maskJSONStringURLParams(s string) string {
	if !strings.ContainsAny(s, "?&") {
		return s
	}
	return mapCanarySegments(s, func(segment string) string {
		out := maskCursorAssignments(segment)
		out = utmParamRe.ReplaceAllStringFunc(out, func(match string) string {
			eq := strings.IndexByte(match, '=')
			return strings.ToLower(match[:eq+1]) + MaskTracking
		})
		out = replaceCacheBusters(out)
		return out
	})
}

// replaceCacheBusters masks cache-buster parameter values
// that are shaped like cache-busters (see
// cacheBusterValueMasks); empty and digit-free values stay.
func replaceCacheBusters(s string) string {
	out := cacheBustRe.ReplaceAllStringFunc(s, func(match string) string {
		eq := strings.IndexByte(match, '=')
		if eq < 0 || !cacheBusterValueMasks(match[eq+1:]) {
			return match
		}
		return match[:eq+1] + MaskVolatile
	})
	// Asset ?v= version parameters (2026-12-26), on the
	// HTML profile's asset-path-only terms.
	return replaceAssetVersionParams(out)
}

// maskXMLISOTimes masks ISO times in XML element text,
// except in schedule context: <appointment>2026-…</appointment>
// is the private event time (2026-12-25), mirroring the
// text profile's schedule guard.
func maskXMLISOTimes(s string) string {
	locs := textISOTimeRe.FindAllStringIndex(s, -1)
	if len(locs) == 0 {
		return s
	}
	var out strings.Builder
	pos := 0
	for _, loc := range locs {
		match := s[loc[0]:loc[1]]
		out.WriteString(s[pos:loc[0]])
		if validISOTime(match) && !scheduleContextBefore(s, loc[0]) {
			out.WriteString(MaskTime)
		} else {
			out.WriteString(match)
		}
		pos = loc[1]
	}
	out.WriteString(s[pos:])
	return out.String()
}
