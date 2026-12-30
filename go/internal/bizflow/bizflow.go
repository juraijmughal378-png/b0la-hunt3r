// Package bizflow is the sensitive business-flow
// inventory over recorded traffic: OWASP API6:2023
// (Unrestricted Access to Sensitive Business Flows) as
// seen from traffic alone.
//
// Business-logic flaws have no wrong line of code: every
// request is well-formed, every input passes validation,
// nothing throws — yet the outcome breaks a rule the
// business assumed always holds ("a coupon can be
// redeemed once"). OWASP's testing guide is blunt that
// this class "cannot be detected by a vulnerability
// scanner", and the 2026 guides agree: scanners miss
// double-redeem races, client-trusted pricing, skippable
// multi-step workflows, reusable reset tokens and
// negative quantities, because the traffic is legitimate
// by every technical measure. What a tool can do offline
// is inventory the flows and flag the shapes that make
// abuse cheap — which is what this module does.
//
// Flows are recognised from path-segment tokens
// (segments split on "-" and "_", exact token match —
// never substring, so "compromise" does not match
// "promo"):
//   - money: checkout, purchase, buy, pay, payment,
//     billing, refund, coupon, voucher, promo, redeem,
//     reward, loyalty, transfer, payout, withdraw
//   - identity: reset, forgot, register, signup,
//     invite, verify, otp
//   - scarcity/automation: booking, reserve,
//     reservation, appointment, vote, review, export,
//     subscribe
//
// One-time-shaped flows (coupon, redeem, refund, reset,
// verify, otp) are the ones where repetition is itself
// the abuse shape.
//
// Signals per (host, flow, method, template): the same
// path on two hosts is two flow spaces, so repetition,
// identity spread and step traces never merge across
// hosts into a fabricated signal.
//   - bizflow_sensitive_flow: the flow exists in the
//     recording (inventory, quiet).
//   - bizflow_repeated_use: one identity hit the same
//     flow endpoint 5+ times — automation-shaped. Loud
//     for one-time flows, quiet otherwise. The entry
//     notes whether the repeated bodies were identical
//     (a client retry loop is the legitimate shape) or
//     varied, judged by body hash — hashes only, bodies
//     never recorded (2026-12-11 Gemini panel review).
//   - bizflow_distributed_use: the same flow endpoint
//     was hit by 5+ distinct identities with no single
//     identity reaching the repeat threshold — the
//     distributed shape (a botnet stays under every
//     per-identity limit). Loud for one-time flows,
//     quiet otherwise (2026-12-11 Gemini panel review).
//     Recordings carry no timestamps, so rate cannot be
//     judged — identity spread is the only evidence.
//   - bizflow_client_priced: a money flow's request
//     body carries a price-shaped key (price, total,
//     amount, subtotal, discount, currency, cost, fee)
//     on a state-mutating request (POST/PUT/PATCH/
//     DELETE) — the client-trusted pricing shape. Key
//     names only, never values. Loud. Read-only methods
//     are excluded: an estimate/quote endpoint
//     legitimately accepts price-shaped keys to
//     calculate, not to charge (2026-12-11 Gemini panel
//     review).
//   - bizflow_negative_quantity: a state-mutating
//     request to any flow carries a quantity-shaped key
//     (quantity, qty, units, count) with a JSON number
//     at or below zero —
//     the negative-quantity credit shape. The field
//     name and the shape (negative/zero) are recorded;
//     the literal number is not. Loud.
//   - bizflow_step_skip: a later step of a known chain
//     (cart → checkout → payment → confirm;
//     forgot → reset) was served (2xx) to an identity
//     whose trace shows no earlier step of the chain,
//     while another identity's trace does show the
//     earlier step — so the step exists in the
//     recording and this identity skipped it. Loud.
//     A reset reached from an emailed link is the
//     legitimate shape; the signal says so.
//
// A verdict is a signal, never a finding: repetition
// may be a legitimate retry loop, a price key may be
// echoed back and ignored server-side, and a skipped
// step may be a resumed session. Confirmation needs
// the misuse cases run live (replay with edited prices
// and quantities, concurrent coupon redemption, direct
// step calls) and the Week 4 oracle.
//
// Guardrails: pure and offline, recorded exchanges
// only, no network I/O, inputs never mutated. Values
// are never recorded — only flow names, templates,
// field names, shapes, identities and counts.
package bizflow

import (
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"net/url"
	"regexp"
	"sort"
	"strconv"
	"strings"
	"unicode"

	"github.com/juraijmughal378-png/b0la-hunt3r/go/internal/models"
)

// wsStripReplacer strips ASCII whitespace; hoisted
// (2026-12-21 speed) so the replacer trie is built
// once, not per call. Replacer is concurrency-safe.
var wsStripReplacer = strings.NewReplacer("\t", "", "\n", "", "\r", "")

var (
	uuidRe     = regexp.MustCompile(`^[0-9a-fA-F]{8}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{12}$`)
	objectIDRe = regexp.MustCompile(`^[0-9a-fA-F]{24}$`)
	numericRe  = regexp.MustCompile(`^\d+$`)
)

// Verdicts, in reporting (severity) order.
const (
	VerdictClientPriced   = "bizflow_client_priced"
	VerdictNegativeQty    = "bizflow_negative_quantity"
	VerdictStepSkip       = "bizflow_step_skip"
	VerdictRepeatedUse    = "bizflow_repeated_use"
	VerdictDistributedUse = "bizflow_distributed_use"
	VerdictSensitiveFlow  = "bizflow_sensitive_flow"
)

// RepeatedThreshold is the per-identity hit count that
// makes a flow endpoint automation-shaped.
const RepeatedThreshold = 5

// DistributedThreshold is the distinct-identity count
// that makes a flow endpoint distributed-shaped.
const DistributedThreshold = 5

// flowOf maps a path token to its flow name and class.
// class "money" | "identity" | "automation".
var flowOf = map[string][2]string{
	"checkout": {"checkout", "money"}, "purchase": {"purchase", "money"},
	"buy": {"purchase", "money"}, "pay": {"payment", "money"},
	"payment": {"payment", "money"}, "billing": {"payment", "money"},
	"refund": {"refund", "money"}, "coupon": {"coupon", "money"},
	"voucher": {"coupon", "money"}, "promo": {"coupon", "money"},
	"redeem": {"coupon", "money"}, "reward": {"coupon", "money"},
	"loyalty": {"coupon", "money"}, "transfer": {"transfer", "money"},
	"payout": {"transfer", "money"}, "withdraw": {"transfer", "money"},
	// Money in/out and stored-value spellings, the
	// login endpoint (credential-stuffing target) and
	// book-now (2026-12-29).
	"deposit": {"transfer", "money"}, "cashout": {"transfer", "money"},
	"topup": {"transfer", "money"}, "giftcard": {"coupon", "money"},
	"login": {"login", "identity"}, "signin": {"login", "identity"},
	"book":  {"booking", "automation"},
	"reset": {"password-reset", "identity"}, "forgot": {"password-reset", "identity"},
	"register": {"registration", "identity"}, "signup": {"registration", "identity"},
	"invite": {"registration", "identity"}, "registration": {"registration", "identity"},
	"verify": {"verification", "identity"}, "verification": {"verification", "identity"},
	"otp":     {"verification", "identity"},
	"booking": {"booking", "automation"}, "reserve": {"booking", "automation"},
	"reservation": {"booking", "automation"}, "appointment": {"booking", "automation"},
	"vote": {"voting", "automation"}, "voting": {"voting", "automation"},
	"review": {"review", "automation"},
	"export": {"export", "automation"}, "subscribe": {"subscription", "automation"},
	"subscription": {"subscription", "automation"},
}

// oneTimeFlows are flows where repetition is itself the
// abuse shape (a coupon redeemed twice, a reset reused).
var oneTimeFlows = map[string]bool{
	"coupon": true, "refund": true,
	"password-reset": true, "verification": true,
}

// priceKeys are request-body keys that make a money
// flow client-priced when the client supplies them on a
// state-mutating request. Read-only methods (GET/HEAD)
// are excluded: an estimate/quote endpoint legitimately
// accepts price-shaped keys to calculate, not to charge
// (2026-12-11 Gemini panel review).
var priceKeys = map[string]bool{
	"price": true, "total": true, "amount": true,
	"subtotal": true, "discount": true, "currency": true,
	"cost": true, "fee": true,
	// Client-priced label variants (2026-12-29b), exact
	// lowered spellings only; totalPrice/unit_price stay
	// pinned quiet.
	"grandtotal": true, "grand_total": true,
	"totalamount": true, "total_amount": true,
	"amountdue": true, "amount_due": true,
	"ordertotal": true, "finalprice": true,
	"netamount": true, "grossamount": true,
	"balancedue": true, "chargeamount": true,
	"payableamount": true,
}

// mutatingMethods are the verbs under which a
// client-supplied price key is a pricing shape at all.
var mutatingMethods = map[string]bool{
	"POST": true, "PUT": true, "PATCH": true, "DELETE": true,
}

// quantityKeys are request-body keys whose numeric value
// decides the negative-quantity shape.
var quantityKeys = map[string]bool{
	"quantity": true, "qty": true, "units": true, "count": true,
}

// chains are ordered multi-step flows. A later step
// served with no earlier step in the same identity's
// trace is the step-skip shape.
var chains = map[string][]string{
	"purchase":       {"cart", "checkout", "payment", "confirm"},
	"password-reset": {"forgot", "reset"},
}

// chainStepToken folds a flow token to the chain step it
// names: flowOf maps pay/billing to the payment flow, so
// they are the payment step too — matching the literal
// "payment" token only let a served /pay skip the
// step-skip signal (review 2026-12-28c).
func chainStepToken(tok string) string {
	if tok == "pay" || tok == "billing" {
		return "payment"
	}
	return tok
}

// normalizeLabel collapses an identity label's
// whitespace, dropping zero-width/format characters and
// blanking controls, so padded spellings aggregate and
// no label can inject Detail lines. The full label is
// kept: "alice smith" and "alice jones" are two
// identities, and folding to the first field merged
// them into a fabricated repeat (2026-12-23 review).
func normalizeLabel(label string) string {
	label = strings.Map(func(r rune) rune {
		if unicode.IsControl(r) || r == 0x2028 || r == 0x2029 {
			return ' '
		}
		// Every format character (bidi overrides and
		// isolates, word joiner, Arabic letter mark,
		// zero-width marks) is dropped: a label must not
		// reorder or hide Detail text when printed.
		if unicode.Is(unicode.Cf, r) {
			return -1
		}
		if r >= 0xff01 && r <= 0xff5e {
			return r - 0xfee0
		}
		return foldExtraLetter(r)
	}, label)
	return strings.Join(strings.Fields(label), " ")
}

// displayIdentity renders an identity for reports:
// email-shaped and token-shaped labels are identifiers,
// not names, and fold to {redacted} (sibling workflow /
// actionlevel rule). The internal identity stays
// distinct, so counting is unaffected.
func displayIdentity(identity string) string {
	redact := false
	if i := strings.Index(identity, "@"); i > 0 && i < len(identity)-1 {
		redact = true
	}
	if reviewSecretShaped(identity) || reviewCredentialPair(identity) ||
		strings.ContainsAny(identity, ",;") {
		redact = true
	}
	if models.IsTokenPathSegment(identity) ||
		(len(identity) >= 16 && models.FoldPathSegment(identity) != identity) {
		redact = true
	}
	if !redact {
		return identity
	}
	// A short hash keeps distinct redacted identities
	// distinct records: five email identities must not
	// collapse to one in a distributed-use count.
	sum := sha256.Sum256([]byte(identity))
	return "{redacted}~" + hex.EncodeToString(sum[:4])
}

func displayIdentities(set map[string]bool) []string {
	seen := map[string]bool{}
	out := []string{}
	for id := range set {
		d := displayIdentity(id)
		if !seen[d] {
			seen[d] = true
			out = append(out, d)
		}
	}
	sort.Strings(out)
	return out
}

// hostOf renders the grouping host: lower-cased, empty
// labels dropped, the scheme's default port dropped and
// leading-zero ports normalised, userinfo never
// included. "" for a relative URL (unknown host groups
// separately). A token-shaped label never reaches a
// report; the key keeps the real host so two token
// subdomains stay two flow spaces.
func hostOf(rawURL string) (display, key string) {
	parsed, err := url.Parse(normalizeRawURL(rawURL))
	if err != nil {
		return "", ""
	}
	hostname := strings.ToLower(parsed.Hostname())
	// Punycode/unicode and inet_aton loopback spellings
	// are one flow space (2026-12-26).
	hostname = decodePunycodeHosts(hostname)
	if hostname == "127.0.0.1" || atonLoopback(hostname) {
		hostname = "localhost"
	}
	if !strings.Contains(hostname, ":") {
		labels := []string{}
		for _, label := range strings.Split(hostname, ".") {
			if label != "" {
				labels = append(labels, label)
			}
		}
		hostname = strings.Join(labels, ".")
	}
	if hostname == "" {
		return "", ""
	}
	displayHost := hostname
	if !strings.Contains(hostname, ":") {
		labels := strings.Split(hostname, ".")
		for i, label := range labels {
			if reviewSecretShaped(label) || models.IsTokenPathSegment(label) ||
				(len(label) >= 16 && models.FoldPathSegment(label) != label) {
				labels[i] = "{redacted}"
			}
		}
		displayHost = strings.Join(labels, ".")
	}
	if strings.Contains(hostname, ":") {
		hostname = "[" + hostname + "]"
		displayHost = hostname
	}
	port := parsed.Port()
	if port != "" {
		if n, err := strconv.Atoi(port); err == nil {
			port = strconv.Itoa(n)
			if (strings.EqualFold(parsed.Scheme, "http") && n == 80) ||
				(strings.EqualFold(parsed.Scheme, "https") && n == 443) {
				port = ""
			}
		}
	}
	if port == "" {
		return displayHost, hostname
	}
	return displayHost + ":" + port, hostname + ":" + port
}

// normalizeMethod upper-cases a method and drops all
// whitespace/control characters inside it.
func normalizeMethod(method string) string {
	method = strings.Map(func(r rune) rune {
		if unicode.IsSpace(r) || r < 0x20 || r == 0x7f {
			return -1
		}
		return r
	}, method)
	return strings.ToUpper(method)
}

func isIDShaped(segment string) bool {
	return numericRe.MatchString(segment) ||
		uuidRe.MatchString(segment) ||
		objectIDRe.MatchString(segment)
}

func isSuccess(status int) bool {
	return status >= 200 && status < 300
}

// tokens splits a path segment into matchable tokens:
// matrix parameters dropped, then split on "-", "_",
// "." and camelCase humps, lowercased, with a trailing
// plural "s" and trailing digits folded (coupons,
// verifyOtp, checkout.json and otp2 all tokenise to
// their flow word; substring lookalikes still never
// match).
func tokens(segment string) []string {
	if i := strings.Index(segment, ";"); i >= 0 {
		segment = segment[:i]
	}
	// Math/fullwidth spellings tokenise as the word they
	// spell (2026-12-26).
	segment = strings.Map(func(r rune) rune {
		if r >= 0xff01 && r <= 0xff5e {
			return r - 0xfee0
		}
		return foldExtraLetter(r)
	}, segment)
	var spaced strings.Builder
	runes := []rune(segment)
	for i, r := range runes {
		if i > 0 && unicode.IsUpper(r) &&
			(unicode.IsLower(runes[i-1]) || unicode.IsDigit(runes[i-1]) ||
				(unicode.IsUpper(runes[i-1]) && i+1 < len(runes) && unicode.IsLower(runes[i+1]))) {
			spaced.WriteByte('-')
		}
		spaced.WriteRune(r)
	}
	parts := strings.FieldsFunc(strings.ToLower(spaced.String()), func(r rune) bool {
		return r == '-' || r == '_' || r == '.'
	})
	out := parts[:0]
	for _, part := range parts {
		part = strings.TrimRight(part, "0123456789")
		if len(part) > 3 && strings.HasSuffix(part, "s") {
			part = part[:len(part)-1]
		}
		if part != "" {
			out = append(out, part)
		}
	}
	return out
}

// templateOf collapses ID-shaped segments of a URL path
// to {id} and folds token-shaped segments, so one entry
// covers every object of a flow endpoint.
// normalizeRawURL applies the spellings browsers and
// servers fold before routing: tab/CR/LF vanish and, for
// http(s), backslashes are path separators. Flow
// detection and templating must agree on the path, or a
// flow reached as /api\checkout is templated as
// /api/checkout yet never inventoried.
func normalizeRawURL(rawURL string) string {
	rawURL = wsStripReplacer.Replace(rawURL)
	lower := strings.ToLower(rawURL)
	if strings.HasPrefix(lower, "http:") || strings.HasPrefix(lower, "https:") {
		rawURL = strings.ReplaceAll(rawURL, "\\", "/")
	}
	return rawURL
}

func templateOf(rawURL string) string {
	rawURL = normalizeRawURL(rawURL)
	parsed, err := url.Parse(rawURL)
	if err != nil {
		return "/"
	}
	segments := []string{}
	for _, seg := range strings.Split(parsed.Path, "/") {
		if i := strings.Index(seg, ";"); i >= 0 {
			seg = seg[:i] // matrix params are never recorded
		}
		seg = strings.Map(func(r rune) rune {
			if r < 0x20 || r == 0x7f {
				return -1
			}
			if r >= 0xff01 && r <= 0xff5e {
				return r - 0xfee0
			}
			return foldExtraLetter(r)
		}, seg)
		switch seg {
		case "", ".":
		case "..":
			if len(segments) > 0 {
				segments = segments[:len(segments)-1]
			}
		default:
			if isIDShaped(seg) || reviewIDSuffixSegment(seg) {
				segments = append(segments, "{id}")
			} else if i := strings.Index(seg, "="); i >= 0 {
				// name=value: the value half is never
				// route structure (id=1001,
				// access_token=... printed verbatim
				// before the 2026-12-23 review).
				name := seg[:i]
				if name == "" || models.FoldPathSegment(name) != name {
					segments = append(segments, "{redacted}")
				} else {
					segments = append(segments, name+"={redacted}")
				}
			} else if reviewSecretShaped(seg) {
				segments = append(segments, "{redacted}")
			} else {
				segments = append(segments, models.FoldPathSegment(seg))
			}
		}
	}
	return "/" + strings.Join(segments, "/")
}

// flowTokens returns the flow tokens present in a URL
// path, in path order, deduplicated.
func flowTokens(rawURL string) []string {
	parsed, err := url.Parse(normalizeRawURL(rawURL))
	if err != nil {
		return nil
	}
	seen := map[string]bool{}
	out := []string{}
	for _, seg := range strings.Split(parsed.Path, "/") {
		// Separator spellings (check-out, sign-up) are
		// deliberately not flows (pinned): tokens match
		// exactly, never joined.
		for _, tok := range tokens(seg) {
			_, isFlow := flowOf[tok]
			if (isFlow || tok == "cart" || tok == "confirm") && !seen[tok] {
				seen[tok] = true
				out = append(out, tok)
			}
		}
	}
	return out
}

// bodyKeys walks a request body and returns the
// price-shaped keys present, the quantity-shaped keys
// with a non-positive number (field name + shape), and
// whether the body parsed at all. JSON is walked
// duplicate-key-aware (parsers disagree on first vs
// last, so every occurrence is judged). Key names only;
// values are never
// returned. The walk bound is 4 levels (pinned).
func bodyKeys(body string) (prices []string, quantities map[string]string, ok bool) {
	quantities = map[string]string{}
	trimmed := strings.TrimSpace(strings.TrimPrefix(strings.TrimSpace(body), "\ufeff"))
	if trimmed == "" {
		return nil, quantities, false
	}
	// Price/quantity keys are exact (case-insensitive):
	// totalPrice and unit_price are lookalikes that stay
	// quiet, and a quantity must be a JSON number — a
	// string "-5" is not the negative-quantity shape
	// (both pinned).
	record := func(key, scalar string, isNumber bool) {
		key = strings.Map(func(r rune) rune {
			if r >= 0xff01 && r <= 0xff5e {
				return r - 0xfee0
			}
			return foldExtraLetter(r)
		}, key)
		lowered := strings.ToLower(key)
		if priceKeys[lowered] {
			prices = append(prices, lowered)
		}
		if isNumber && quantityKeys[lowered] {
			// ErrRange still yields ±Inf/0 with the right
			// sign: -1e999 is a negative quantity even
			// though it overflows float64.
			if f, err := strconv.ParseFloat(strings.TrimSpace(scalar), 64); err == nil ||
				errors.Is(err, strconv.ErrRange) {
				if f < 0 {
					quantities[lowered] = "negative"
				} else if f == 0 && quantities[lowered] != "negative" {
					quantities[lowered] = "zero"
				}
			}
		}
	}
	if trimmed[0] == '{' || trimmed[0] == '[' {
		dec := json.NewDecoder(strings.NewReader(trimmed))
		dec.UseNumber()
		if err := walkDupValue(dec, 0, record); err != nil {
			return nil, quantities, false
		}
		if dec.More() {
			return nil, quantities, false
		}
		if _, err := dec.Token(); err == nil {
			return nil, quantities, false
		}
		sort.Strings(prices)
		return prices, quantities, true
	}
	// Non-JSON bodies are not priced (pinned scope):
	// form fields are another inventory's shape.
	return nil, quantities, false
}

// walkDupValue consumes one JSON value from dec,
// recording scalar object fields, duplicate keys
// included, to the 4-level walk bound.
func walkDupValue(dec *json.Decoder, depth int, record func(key, scalar string, isNumber bool)) error {
	tok, err := dec.Token()
	if err != nil {
		return err
	}
	delim, isDelim := tok.(json.Delim)
	if !isDelim {
		return nil
	}
	switch delim {
	case '{':
		for dec.More() {
			keyTok, err := dec.Token()
			if err != nil {
				return err
			}
			key, _ := keyTok.(string)
			if depth > 4 {
				if err := skipDupValue(dec); err != nil {
					return err
				}
				continue
			}
			// Peek the value: scalars record, containers
			// recurse. Decode into RawMessage to tell.
			var raw json.RawMessage
			if err := dec.Decode(&raw); err != nil {
				return err
			}
			trimmed := strings.TrimSpace(string(raw))
			if len(trimmed) > 0 && (trimmed[0] == '{' || trimmed[0] == '[') {
				// The key itself is present even when its
				// value is a container ({"price":{"value":5}},
				// {"total":[4999]}): record it as a
				// non-number so price keys count while
				// quantity keys still require a number.
				record(key, "", false)
				sub := json.NewDecoder(strings.NewReader(trimmed))
				sub.UseNumber()
				if err := walkDupValue(sub, depth+1, record); err != nil {
					return err
				}
				continue
			}
			// null/true/false supply no price-shaped
			// value at all ({"price":null} is the client
			// declining to price, not pricing), and an
			// empty string prices nothing either.
			if trimmed == "null" || trimmed == "true" || trimmed == "false" {
				continue
			}
			var str string
			if json.Unmarshal(raw, &str) == nil {
				if strings.TrimSpace(str) != "" {
					record(key, str, false)
				}
			} else {
				record(key, trimmed, true)
			}
		}
		_, err := dec.Token()
		return err
	case '[':
		for dec.More() {
			if depth > 4 {
				if err := skipDupValue(dec); err != nil {
					return err
				}
				continue
			}
			if err := walkDupValue(dec, depth+1, record); err != nil {
				return err
			}
		}
		_, err := dec.Token()
		return err
	}
	return nil
}

func skipDupValue(dec *json.Decoder) error {
	var raw json.RawMessage
	return dec.Decode(&raw)
}

// IsOneTime reports whether the flow is one-time-shaped
// (a coupon redeemed twice, a reset reused): repetition
// of such a flow is loud in the signals roll-up, while
// repetition of other flows is quiet.
func IsOneTime(flow string) bool {
	return oneTimeFlows[flow]
}

// Entry is one business-flow inventory row.
type Entry struct {
	Host       string // canonical grouping host, "" when unknown
	Flow       string // flow name, e.g. "checkout"
	Class      string // "money" | "identity" | "automation"
	Template   string
	Method     string
	Verdict    string
	Field      string // price/quantity key name, "" when none
	Shape      string // "negative"/"zero" for quantities, "" otherwise
	Step       string // step token for step-skip, "" otherwise
	RetryShape string // "identical"/"varied" request bodies, repeated-use only
	Identities []string
	Hits       int
	Statuses   []int
}

// Detail explains the entry in one sentence, value-free.
// Every rendered field is control/format-flattened and
// identity labels are display-redacted, so a hand-built
// entry cannot inject lines or leak an email/token label
// any more than a recorded one can.
func (e Entry) Detail() string {
	clean := func(v string) string {
		return strings.TrimSpace(strings.Map(func(r rune) rune {
			if unicode.IsControl(r) || unicode.Is(unicode.Cf, r) {
				return ' '
			}
			return r
		}, v))
	}
	identities := []string{}
	seenID := map[string]bool{}
	for _, id := range e.Identities {
		id = clean(strings.ReplaceAll(displayIdentity(id), ",", " "))
		if id == "" || seenID[id] {
			continue
		}
		seenID[id] = true
		identities = append(identities, id)
	}
	identityList := strings.Join(identities, ", ")
	if identityList == "" {
		identityList = "none"
	}
	e.Method, e.Template, e.Flow = clean(e.Method), clean(e.Template), clean(e.Flow)
	e.Field, e.Shape, e.Step, e.RetryShape = clean(e.Field), clean(e.Shape), clean(e.Step), clean(e.RetryShape)
	// Hand-built fields scrub like recorded ones: ID
	// segments fold, secret host labels/fields redact
	// (review 2026-12-26).
	if strings.HasPrefix(e.Template, "/") {
		e.Template = templateOf(e.Template)
	}
	if reviewSecretShaped(e.Field) || reviewCredentialPair(e.Field) {
		e.Field = "{redacted}"
	}
	// Method/flow/step are vocabulary in Analyze output; a
	// hand-built secret in any of them must not print (wave5).
	for _, field := range []*string{&e.Method, &e.Flow, &e.Step} {
		if reviewSecretShaped(*field) || reviewCredentialPair(*field) {
			*field = "{redacted}"
		}
	}
	if e.Host != "" {
		host := clean(e.Host)
		labels := strings.Split(host, ".")
		for i, label := range labels {
			if reviewSecretShaped(label) || models.IsTokenPathSegment(label) {
				labels[i] = "{redacted}"
			}
		}
		e.Template = strings.Join(labels, ".") + e.Template
	}
	hits := e.Hits
	if hits < 0 {
		hits = 0
	}
	statuses := []int{}
	for _, s := range dedupeInts(e.Statuses) {
		if s >= 100 && s <= 599 {
			statuses = append(statuses, s)
		}
	}
	seen := fmt.Sprintf("%d hit(s), identities %s, statuses %s",
		hits, identityList, joinStatuses(statuses))
	// Evidence guards (review 2026-12-28): a verdict whose
	// own evidence fields are absent (no price field, an
	// unknown quantity shape, no step, no retry shape or
	// identity) must not assert its claim.
	unsupported := e.Verdict == VerdictClientPriced &&
		(e.Field == "" || e.Field == "{redacted}" || hits <= 0) ||
		e.Verdict == VerdictNegativeQty &&
			(e.Field == "" || e.Field == "{redacted}" || hits <= 0 ||
				e.Shape != "negative" && e.Shape != "zero") ||
		e.Verdict == VerdictStepSkip &&
			(e.Step == "" || len(identities) == 0 || hits <= 0) ||
		e.Verdict == VerdictRepeatedUse && e.Hits >= RepeatedThreshold &&
			(len(identities) == 0 ||
				e.RetryShape != "identical" && e.RetryShape != "varied") ||
		e.Verdict == VerdictDistributedUse &&
			len(identities) >= DistributedThreshold && hits < len(identities)
	if unsupported {
		return fmt.Sprintf("%s %s is a %s flow (%s) — inventoried quiet: a sensitive business flow the audit should cover with misuse cases (edited prices, concurrent redemption, direct step calls)",
			e.Method, e.Template, e.Flow, seen)
	}
	if e.Verdict == VerdictRepeatedUse && e.Hits < RepeatedThreshold ||
		e.Verdict == VerdictDistributedUse && len(identities) < DistributedThreshold {
		return fmt.Sprintf("%s %s is a %s flow (%s) — inventoried quiet: the recorded counts are below the repeated/distributed threshold",
			e.Method, e.Template, e.Flow, seen)
	}
	switch e.Verdict {
	case VerdictClientPriced:
		return fmt.Sprintf("%s %s is a %s flow whose request body carries price key %q (%s) — signal only: the client supplies a price-shaped value the server must recompute, not trust; fix if confirmed: price, discount and currency on the server from item IDs and quantities, in integer minor units",
			e.Method, e.Template, e.Flow, e.Field, seen)
	case VerdictNegativeQty:
		return fmt.Sprintf("%s %s is a %s flow whose request body carries quantity key %q with a %s number (%s) — signal only: a zero or negative quantity can turn a basket total into a credit; fix if confirmed: validate quantities server-side (positive integers within bounds) and recompute totals",
			e.Method, e.Template, e.Flow, e.Field, e.Shape, seen)
	case VerdictStepSkip:
		return fmt.Sprintf("%s %s served the %q step of the %s flow with no earlier step in this identity's trace, while another identity's trace shows the earlier step (%s) — signal only: a multi-step flow may be skippable (a reset reached from an emailed link is the legitimate shape); fix if confirmed: keep workflow state server-side and allow only listed transitions",
			e.Method, e.Template, e.Step, e.Flow, seen)
	case VerdictRepeatedUse:
		return fmt.Sprintf("%s %s is a %s flow hit %d times by each listed identity with %s request bodies (%s) — signal only: repetition at this rate is automation-shaped for a one-time flow (identical bodies may be a client retry loop — check idempotency keys before treating it as abuse); fix if confirmed: limit the flow per account and per instrument, with cooldowns and abuse monitoring",
			e.Method, e.Template, e.Flow, e.Hits, e.RetryShape, seen)
	case VerdictDistributedUse:
		return fmt.Sprintf("%s %s is a %s flow hit by %d distinct identities with no single identity reaching the repeat threshold (%s) — signal only: the spread across identities is the distributed-automation shape (a botnet stays under every per-identity limit); recordings carry no timestamps so rate cannot be judged; fix if confirmed: limit the flow per account and per instrument, correlate identities by device/payment linkage, and monitor aggregate velocity",
			e.Method, e.Template, e.Flow, len(identities), seen)
	default:
		return fmt.Sprintf("%s %s is a %s flow (%s) — inventoried quiet: a sensitive business flow the audit should cover with misuse cases (edited prices, concurrent redemption, direct step calls)",
			e.Method, e.Template, e.Flow, seen)
	}
}

func joinStatuses(statuses []int) string {
	parts := make([]string, 0, len(statuses))
	for _, s := range statuses {
		parts = append(parts, fmt.Sprintf("%d", s))
	}
	return strings.Join(parts, ", ")
}

// Analyze inventories sensitive business flows in the
// recordings: one entry per (flow, method, template)
// with its loudest verdict, plus step-skip entries per
// identity, loudest verdict first, then flow, then
// template.
func Analyze(exchanges []models.Exchange) []Entry {
	// fieldAgg is the evidence for one price/quantity
	// field: only the exchanges that actually carried
	// the field, so a priced hit by one identity is not
	// attributed to every identity that touched the flow.
	type fieldAgg struct {
		hits       int
		identities map[string]bool
		statuses   map[int]bool
	}
	type agg struct {
		host       string
		class      string
		identities map[string]bool
		statuses   map[int]bool
		hits       int
		perIdent   map[string]int
		perIdentSt map[string]map[int]bool
		prices     map[string]*fieldAgg
		quantities map[string]string
		qtyStats   map[string]*fieldAgg
		bodyHashes map[string]map[string]bool // identity -> distinct request-body hashes (retry shape)
	}
	groups := map[string]*agg{}
	// Per-identity chain steps observed, and per-chain
	// which identities served a later step.
	type stepSeen struct {
		identity     string
		host         string
		hostKey      string
		present      map[string]bool // step token -> seen in this identity's trace
		presentAt    map[string]int  // step token -> first trace index seen
		served       map[string]bool // step token -> served (2xx) in this identity's trace
		servedAt     map[string]int  // step token -> first trace index served
		servedTempl  map[string]string
		servedMethod map[string]string
		servedHits   map[string]int
		servedStatus map[string]map[int]bool
	}
	identSteps := map[string]*stepSeen{}
	// chain -> step -> named identities that showed it.
	// Step-skip proof needs another named identity: the
	// same identity's later earlier-step, or an
	// unlabelled trace that could be the same person,
	// proves nothing (and Detail claims another identity).
	chainStepIdents := map[string]map[string]map[string]bool{}
	for traceIdx, ex := range exchanges {
		// Chain steps are tracked for every exchange,
		// whether or not it is a recognised flow.
		toks := flowTokens(ex.URL)
		identity := normalizeLabel(ex.IdentityLabel)
		host, hostKey := hostOf(ex.URL)
		// Step traces are per (host, identity): a cart on
		// one host does not un-skip a checkout on another,
		// and another host's earlier step proves nothing.
		st, ok := identSteps[hostKey+"\x00"+identity]
		if !ok {
			st = &stepSeen{identity: identity, host: host, hostKey: hostKey,
				present: map[string]bool{}, presentAt: map[string]int{},
				served: map[string]bool{}, servedAt: map[string]int{},
				servedTempl: map[string]string{}, servedMethod: map[string]string{},
				servedHits: map[string]int{}, servedStatus: map[string]map[int]bool{}}
			identSteps[hostKey+"\x00"+identity] = st
		}
		for chain, steps := range chains {
			for _, step := range steps {
				for _, tok := range toks {
					if chainStepToken(tok) != step {
						continue
					}
					if !st.present[chain+"\x00"+step] {
						st.presentAt[chain+"\x00"+step] = traceIdx
					}
					st.present[chain+"\x00"+step] = true
					if isSuccess(ex.Status) {
						key := chain + "\x00" + step
						if !st.served[key] {
							st.servedAt[key] = traceIdx
						}
						st.served[key] = true
						st.servedHits[key]++
						if st.servedStatus[key] == nil {
							st.servedStatus[key] = map[int]bool{}
						}
						st.servedStatus[key][ex.Status] = true
						if _, seen := st.servedTempl[key]; !seen {
							st.servedTempl[key] = templateOf(ex.URL)
							st.servedMethod[key] = normalizeMethod(ex.Method)
						}
					}
					if identity != "" {
						chainKey := chain + "\x00" + hostKey
						if chainStepIdents[chainKey] == nil {
							chainStepIdents[chainKey] = map[string]map[string]bool{}
						}
						if chainStepIdents[chainKey][step] == nil {
							chainStepIdents[chainKey][step] = map[string]bool{}
						}
						chainStepIdents[chainKey][step][identity] = true
					}
				}
			}
		}
		if len(toks) == 0 {
			continue
		}
		// One exchange can carry several flow tokens
		// (e.g. /checkout/coupon); attribute it to each
		// flow once — two tokens of the same flow (coupon
		// + redeem) must not double-count one hit.
		method := normalizeMethod(ex.Method)
		template := templateOf(ex.URL)
		prices, quantities, _ := bodyKeys(ex.RequestBody)
		seenFlows := map[string]bool{}
		for _, tok := range toks {
			if _, isFlow := flowOf[tok]; !isFlow {
				continue // chain-only step (cart/confirm)
			}
			flow, class := flowOf[tok][0], flowOf[tok][1]
			if seenFlows[flow] {
				continue
			}
			seenFlows[flow] = true
			key := hostKey + "\x00" + flow + "\x00" + method + "\x00" + template
			a, ok := groups[key]
			if !ok {
				a = &agg{host: host, class: class, identities: map[string]bool{},
					statuses: map[int]bool{}, perIdent: map[string]int{},
					perIdentSt: map[string]map[int]bool{},
					prices:     map[string]*fieldAgg{}, quantities: map[string]string{},
					qtyStats:   map[string]*fieldAgg{},
					bodyHashes: map[string]map[string]bool{}}
				groups[key] = a
			}
			a.hits++
			if identity != "" {
				a.identities[identity] = true
			}
			a.statuses[ex.Status] = true
			a.perIdent[identity]++
			if a.perIdentSt[identity] == nil {
				a.perIdentSt[identity] = map[int]bool{}
			}
			a.perIdentSt[identity][ex.Status] = true
			sum := sha256.Sum256([]byte(ex.RequestBody))
			if a.bodyHashes[identity] == nil {
				a.bodyHashes[identity] = map[string]bool{}
			}
			a.bodyHashes[identity][hex.EncodeToString(sum[:])] = true
			if mutatingMethods[method] {
				// Negative quantity is an abuse shape on
				// any mutating flow (booking seats,
				// export count), not only money flows;
				// client pricing stays money-only.
				for field, shape := range quantities {
					if shape == "negative" || a.quantities[field] == "" {
						a.quantities[field] = shape
					}
					if a.qtyStats[field] == nil {
						a.qtyStats[field] = &fieldAgg{identities: map[string]bool{}, statuses: map[int]bool{}}
					}
					fa := a.qtyStats[field]
					fa.hits++
					if identity != "" {
						fa.identities[identity] = true
					}
					fa.statuses[ex.Status] = true
				}
			}
			if class == "money" && mutatingMethods[method] {
				seenPrice := map[string]bool{}
				for _, p := range prices {
					if seenPrice[p] {
						continue // duplicate/nested key: one hit
					}
					seenPrice[p] = true
					if a.prices[p] == nil {
						a.prices[p] = &fieldAgg{identities: map[string]bool{}, statuses: map[int]bool{}}
					}
					fa := a.prices[p]
					fa.hits++
					if identity != "" {
						fa.identities[identity] = true
					}
					fa.statuses[ex.Status] = true
				}
			}
		}
	}
	out := []Entry{}
	for key, a := range groups {
		parts := strings.SplitN(key, "\x00", 4)
		flow, method, template := parts[1], parts[2], parts[3]
		base := Entry{
			Host: a.host,
			Flow: flow, Class: a.class, Template: template, Method: method,
			Identities: displayIdentities(a.identities), Statuses: sortedStatuses(a.statuses),
			Hits: a.hits,
		}
		// Loudest first: client-priced, negative quantity,
		// repeated use, then the inventory entry.
		if len(a.prices) > 0 {
			priceFields := make([]string, 0, len(a.prices))
			for field := range a.prices {
				priceFields = append(priceFields, field)
			}
			sort.Strings(priceFields)
			for _, field := range priceFields {
				e := cloneEntry(base)
				e.Verdict = VerdictClientPriced
				e.Field = field
				fa := a.prices[field]
				e.Hits = fa.hits
				e.Identities = displayIdentities(fa.identities)
				e.Statuses = sortedStatuses(fa.statuses)
				out = append(out, e)
			}
		}
		for _, field := range sortedStringKeys(a.quantities) {
			e := cloneEntry(base)
			e.Verdict = VerdictNegativeQty
			e.Field = field
			e.Shape = a.quantities[field]
			if fa := a.qtyStats[field]; fa != nil {
				e.Hits = fa.hits
				e.Identities = displayIdentities(fa.identities)
				e.Statuses = sortedStatuses(fa.statuses)
			}
			out = append(out, e)
		}
		maxRepeat := 0
		repeatIdentities := []string{}
		for ident, n := range a.perIdent {
			if ident == "" {
				continue // unlabelled hits are not one identity
			}
			if n > maxRepeat {
				maxRepeat = n
				repeatIdentities = []string{ident}
			} else if n == maxRepeat && maxRepeat >= RepeatedThreshold {
				repeatIdentities = append(repeatIdentities, ident)
			}
		}
		sort.Strings(repeatIdentities)
		if maxRepeat >= RepeatedThreshold {
			e := cloneEntry(base)
			e.Verdict = VerdictRepeatedUse
			e.Hits = maxRepeat
			repSet := map[string]bool{}
			for _, ident := range repeatIdentities {
				if ident != "" {
					repSet[ident] = true
				}
			}
			e.Identities = displayIdentities(repSet)
			repStatuses := map[int]bool{}
			for _, ident := range repeatIdentities {
				for st := range a.perIdentSt[ident] {
					repStatuses[st] = true
				}
			}
			e.Statuses = sortedStatuses(repStatuses)
			// Retry shape is judged on the repeating
			// identities' bodies only: another identity's
			// different body does not make a retry loop
			// varied.
			distinct := map[string]bool{}
			for _, ident := range repeatIdentities {
				for h := range a.bodyHashes[ident] {
					distinct[h] = true
				}
			}
			if len(distinct) <= 1 {
				e.RetryShape = "identical"
			} else {
				e.RetryShape = "varied"
			}
			out = append(out, e)
		} else if len(a.identities) >= DistributedThreshold {
			// Distributed shape: many identities, none
			// repeated enough to trip the per-identity
			// threshold on its own.
			e := cloneEntry(base)
			e.Verdict = VerdictDistributedUse
			out = append(out, e)
		}
		e := cloneEntry(base)
		e.Verdict = VerdictSensitiveFlow
		out = append(out, e)
	}
	// Step-skip entries: per identity, per chain, the
	// first later step served with no earlier step in
	// that identity's trace, where the earlier step
	// exists in another identity's trace.
	for _, st := range identSteps {
		identity := st.identity
		if identity == "" {
			continue // an unlabelled trace proves no skip
		}
		for chain, steps := range chains {
			for j := 1; j < len(steps); j++ {
				if !st.served[chain+"\x00"+steps[j]] {
					continue
				}
				earlier := false
				for i := 0; i < j; i++ {
					// The earlier step must not follow
					// the served later step in the trace:
					// a cart visited after checkout does
					// not un-skip it, but a nested route
					// carrying both tokens (/cart/checkout)
					// shows the earlier step in the same
					// exchange and is not a skip.
					if st.present[chain+"\x00"+steps[i]] &&
						st.presentAt[chain+"\x00"+steps[i]] <= st.servedAt[chain+"\x00"+steps[j]] {
						earlier = true
						break
					}
				}
				if earlier {
					continue
				}
				// The earlier step must exist in another
				// named identity's trace.
				proven := false
				for i := 0; i < j && !proven; i++ {
					for other := range chainStepIdents[chain+"\x00"+st.hostKey][steps[i]] {
						if other != identity {
							proven = true
							break
						}
					}
				}
				if !proven {
					continue
				}
				// Find the flow name and class for the chain.
				flow := chain
				class := "money"
				if chain == "password-reset" {
					class = "identity"
				}
				key := chain + "\x00" + steps[j]
				out = append(out, Entry{
					Host: st.host,
					Flow: flow, Class: class,
					Template:   st.servedTempl[key],
					Method:     st.servedMethod[key],
					Verdict:    VerdictStepSkip,
					Step:       steps[j],
					Identities: []string{displayIdentity(identity)},
					Hits:       st.servedHits[key],
					Statuses:   sortedStatuses(st.servedStatus[key]),
				})
				break
			}
		}
	}
	sort.Slice(out, func(i, j int) bool {
		if rank(out[i].Verdict) != rank(out[j].Verdict) {
			return rank(out[i].Verdict) < rank(out[j].Verdict)
		}
		if out[i].Flow != out[j].Flow {
			return out[i].Flow < out[j].Flow
		}
		if out[i].Host != out[j].Host {
			return out[i].Host < out[j].Host
		}
		if out[i].Template != out[j].Template {
			return out[i].Template < out[j].Template
		}
		if out[i].Field != out[j].Field {
			return out[i].Field < out[j].Field
		}
		if out[i].Method != out[j].Method {
			return out[i].Method < out[j].Method
		}
		if out[i].Step != out[j].Step {
			return out[i].Step < out[j].Step
		}
		return strings.Join(out[i].Identities, ",") < strings.Join(out[j].Identities, ",")
	})
	return out
}

func rank(verdict string) int {
	switch verdict {
	case VerdictClientPriced:
		return 0
	case VerdictNegativeQty:
		return 1
	case VerdictStepSkip:
		return 2
	case VerdictRepeatedUse:
		return 3
	case VerdictDistributedUse:
		return 4
	default:
		return 5
	}
}

func sortedStringKeys(m map[string]string) []string {
	out := make([]string, 0, len(m))
	for k := range m {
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

func cloneEntry(e Entry) Entry {
	e.Identities = append([]string{}, e.Identities...)
	e.Statuses = append([]int{}, e.Statuses...)
	return e
}
