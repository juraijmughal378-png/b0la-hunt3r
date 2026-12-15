// Package piileak is the excessive-data-exposure
// inventory over recorded traffic: OWASP API3:2023
// (Broken Object Property Level Authorization) as seen
// from served response bodies.
//
// The failure is a design habit, not a bug in one line:
// an endpoint serialises a whole backend object and
// lets the client filter what it shows. Anyone reading
// raw traffic sees the hidden fields — email addresses,
// phone numbers, tokens, internal IDs, roles — and the
// 2026 cases keep proving it: a deals platform's
// login-or-signup endpoint returned full name, email,
// user ID and referral code for a phone number with no
// OTP and no login at all (a pre-auth PII leak and a
// user-enumeration oracle in one call), and Gravity
// SMTP CVE-2026-4020 exposed API keys via a single
// request across 100,000 WordPress sites. Upstream's
// 2026 wording is that this is the outbound blind
// spot: gateways inspect what comes in, not what the
// backend gives out, so a legitimate authenticated call
// can still leak PII, payment tokens and internal
// metadata. WSTG-APIT-03 tells testers to look for
// exactly these fields: passwordHash, apiKey, ssn,
// internalId, role, isAdmin.
//
// This module inventories what served responses
// actually carry, per (method, template, field/shape):
//   - piileak_secret_field: the response carries a
//     field whose name is a secret (password, password
//     hash, API key, private key, CVV, card number,
//     SSN, bank account, IBAN). Loud: a secret should
//     never be serialised into a response at all.
//   - piileak_pii_field: the response carries a field
//     whose name is personal data (email, phone,
//     address, date of birth, passport, national ID,
//     salary, role, admin flag, auth token). Quiet
//     inventory: the field may legitimately belong to
//     the caller, but its presence is the first thing
//     an excessive-exposure review needs to see.
//   - piileak_pii_value_shape: a string value matches
//     a PII shape (email, phone, credit-card number
//     passing the Luhn check, SSN, IBAN) under a
//     field name that is not itself sensitive. Loud
//     for card/SSN shapes, quiet for email/phone.
//     This catches the case where the field was
//     renamed but the data is the same.
//
// Values are NEVER recorded: Detail carries the field
// name, the shape name, and counts only. A card number
// is judged by the Luhn check on the string in memory
// and then dropped; no value, hash or fragment of it
// is kept. Only served successes (2xx) count, only
// JSON bodies are walked (depth capped at 8, node
// count capped at 10,000 so a pathological body cannot
// hang the scan), and only string values are
// shape-checked. A verdict is a signal, never a
// finding: an email field in a response to its own
// owner is normal, and a token field on a login
// endpoint is by design. Confirmation needs the
// operator to check whether the field belongs to the
// caller and whether the UI ever displays it — and,
// for cross-identity cases, the Week 4 oracle.
//
// Guardrails: pure and offline, recorded exchanges
// only, no network I/O, inputs never mutated.
package piileak

import (
	"fmt"
	"net/url"
	"regexp"
	"sort"
	"strconv"
	"strings"

	"github.com/juraijmughal378-png/b0la-hunt3r/go/internal/jsonx"
	"github.com/juraijmughal378-png/b0la-hunt3r/go/internal/models"
)

// Verdicts emitted by Analyze.
const (
	VerdictSecretField = "piileak_secret_field"
	VerdictPIIField    = "piileak_pii_field"
	VerdictPIIValue    = "piileak_pii_value_shape"
)

// secretFields are field names that should never be
// serialised into a response. Matched case-insensitively
// on the exact lowercased name, and on snake/camel
// splits (so "passwordHash" and "password_hash" match).
var secretFields = map[string]bool{
	"password": true, "passwordhash": true, "passwd": true,
	"pwd": true, "apikey": true, "apisecret": true,
	"secret": true, "clientsecret": true, "privatekey": true,
	"cvv": true, "cvc": true, "cardnumber": true,
	"creditcard": true, "ssn": true, "socialsecurity": true,
	"bankaccount": true, "accountnumber": true, "iban": true,
}

// piiFields are field names carrying personal data.
// Their presence is inventory, not an accusation.
var piiFields = map[string]bool{
	"email": true, "emailaddress": true, "phone": true,
	"phonenumber": true, "mobile": true, "mobilenumber": true,
	"address": true, "streetaddress": true, "dob": true,
	"dateofbirth": true, "birthdate": true,
	"passport": true, "passportnumber": true, "nationalid": true,
	"salary": true, "income": true, "role": true,
	"isadmin": true, "accesstoken": true, "refreshtoken": true,
	"authtoken": true, "token": true, "internalid": true,
}

var (
	emailRe = regexp.MustCompile(`^[A-Za-z0-9._%+\-]+@[A-Za-z0-9.\-]+\.[A-Za-z]{2,}$`)
	phoneRe = regexp.MustCompile(`^\+?\(?[0-9][0-9\s\-()]{7,13}[0-9]$`)
	ssnRe   = regexp.MustCompile(`^\d{3}-\d{2}-\d{4}$`)
	ibanRe  = regexp.MustCompile(`^[A-Z]{2}\d{2}[A-Z0-9]{11,30}$`)
)

const (
	maxWalkDepth = 8
	maxWalkNodes = 10000
)

// Entry is one exposure signal for one (method,
// template, field/shape) triple.
type Entry struct {
	Template   string
	Method     string
	Verdict    string
	Field      string // field name as recorded, "" for value shapes
	Shape      string // "email" | "phone" | "card" | "ssn" | "iban"
	Loud       bool   // card/SSN/IBAN shapes and secret fields are loud
	Identities []string
	Hits       int
	Statuses   []int
}

// Detail explains the entry in one sentence, value-free.
func (e Entry) Detail() string {
	seen := fmt.Sprintf("%d hit(s), identities %s, statuses %s",
		e.Hits, strings.Join(e.Identities, ", "), joinStatuses(e.Statuses))
	switch e.Verdict {
	case VerdictSecretField:
		return fmt.Sprintf("served responses carry a secret field %q; %s", e.Field, seen)
	case VerdictPIIField:
		return fmt.Sprintf("served responses carry a personal-data field %q; %s", e.Field, seen)
	case VerdictPIIValue:
		return fmt.Sprintf("served responses carry %s-shaped values; %s", e.Shape, seen)
	}
	return seen
}

func joinStatuses(statuses []int) string {
	parts := make([]string, len(statuses))
	for i, s := range statuses {
		parts[i] = strconv.Itoa(s)
	}
	return strings.Join(parts, ",")
}

// Analyze inventories PII/secret shapes in served
// response bodies.
func Analyze(exchanges []models.Exchange) []Entry {
	type key struct {
		method, template, verdict, field, shape string
	}
	byKey := map[key]*Entry{}
	add := func(method, template, verdict, field, shape string, loud bool, e models.Exchange) {
		k := key{method, template, verdict, field, shape}
		en, ok := byKey[k]
		if !ok {
			en = &Entry{Template: template, Method: method, Verdict: verdict, Field: field, Shape: shape, Loud: loud}
			byKey[k] = en
		}
		en.Hits++
		if !contains(en.Identities, e.IdentityLabel) {
			en.Identities = append(en.Identities, e.IdentityLabel)
		}
		if !containsInt(en.Statuses, e.Status) {
			en.Statuses = append(en.Statuses, e.Status)
		}
	}

	for _, e := range exchanges {
		if e.Status < 200 || e.Status > 299 {
			continue
		}
		if strings.TrimSpace(e.ResponseBody) == "" {
			continue
		}
		v, err := jsonx.Parse([]byte(e.ResponseBody))
		if err != nil {
			continue
		}
		template := templateOf(e.URL)
		nodes := 0
		walk(v, 0, &nodes, func(field string, value string) {
			switch {
			case fieldMatches(field, secretFields):
				add(strings.ToUpper(e.Method), template, VerdictSecretField, field, "", true, e)
			case fieldMatches(field, piiFields):
				add(strings.ToUpper(e.Method), template, VerdictPIIField, field, "", false, e)
			default:
				if shape, loud := valueShape(value); shape != "" {
					add(strings.ToUpper(e.Method), template, VerdictPIIValue, "", shape, loud, e)
				}
			}
		})
	}

	out := make([]Entry, 0, len(byKey))
	for _, en := range byKey {
		sort.Strings(en.Identities)
		sort.Ints(en.Statuses)
		out = append(out, *en)
	}
	sort.Slice(out, func(i, j int) bool {
		if out[i].Template != out[j].Template {
			return out[i].Template < out[j].Template
		}
		if out[i].Method != out[j].Method {
			return out[i].Method < out[j].Method
		}
		if out[i].Verdict != out[j].Verdict {
			return out[i].Verdict < out[j].Verdict
		}
		if out[i].Field != out[j].Field {
			return out[i].Field < out[j].Field
		}
		return out[i].Shape < out[j].Shape
	})
	return out
}

// walk visits every (field name, string value) pair in a
// parsed JSON value. Array elements carry the field name
// of their parent. Depth and node count are capped so a
// pathological body cannot hang the scan. The callback
// receives field names and values; values are never
// stored by the caller.
func walk(v any, depth int, nodes *int, fn func(field, value string)) {
	if depth > maxWalkDepth || *nodes > maxWalkNodes {
		return
	}
	*nodes++
	switch t := v.(type) {
	case *jsonx.Object:
		for _, k := range t.Keys {
			walkField(t.Values[k], k, depth, nodes, fn)
		}
	case jsonx.Object:
		for _, k := range t.Keys {
			walkField(t.Values[k], k, depth, nodes, fn)
		}
	case []any:
		for _, item := range t {
			walk(item, depth+1, nodes, fn)
		}
	case string:
		fn("", t)
	}
}

func walkField(v any, field string, depth int, nodes *int, fn func(field, value string)) {
	switch t := v.(type) {
	case string:
		fn(field, t)
	case *jsonx.Object, jsonx.Object, []any:
		// Named container: recurse, keeping the field
		// name for the strings inside it.
		walkNamed(t, field, depth+1, nodes, fn)
	default:
		// Non-string scalar: field-name inventory still
		// applies (isAdmin:true, salary:95000).
		fn(field, "")
	}
}

// walkNamed recurses into a container whose values
// belong to the named field.
func walkNamed(v any, field string, depth int, nodes *int, fn func(field, value string)) {
	if depth > maxWalkDepth || *nodes > maxWalkNodes {
		return
	}
	*nodes++
	switch t := v.(type) {
	case *jsonx.Object:
		for _, k := range t.Keys {
			walkField(t.Values[k], k, depth, nodes, fn)
		}
	case jsonx.Object:
		for _, k := range t.Keys {
			walkField(t.Values[k], k, depth, nodes, fn)
		}
	case []any:
		for _, item := range t {
			if s, ok := item.(string); ok {
				fn(field, s)
			} else {
				walk(item, depth+1, nodes, fn)
			}
		}
	}
}

// normaliseField lowercases a field name and strips
// separators, so "passwordHash", "password_hash" and
// "password-hash" all normalise to "passwordhash".
func normaliseField(field string) string {
	field = strings.ToLower(field)
	field = strings.ReplaceAll(field, "_", "")
	field = strings.ReplaceAll(field, "-", "")
	return field
}

// valueShape classifies a string value by PII shape.
// It returns the shape name and whether the shape is a
// loud one (card/SSN — data that should never appear
// under a generic field name). Email/phone shapes are
// quiet. A value that matches nothing returns ("", false).
func valueShape(value string) (string, bool) {
	if emailRe.MatchString(value) {
		return "email", false
	}
	if ssnRe.MatchString(value) {
		return "ssn", true
	}
	if ibanRe.MatchString(value) {
		return "iban", true
	}
	if isCardNumber(value) {
		return "card", true
	}
	if isPhoneNumber(value) {
		return "phone", false
	}
	return "", false
}

// isCardNumber reports whether value is 13–19 digits
// (spaces/dashes allowed) passing the Luhn check.
func isCardNumber(value string) bool {
	digits := ""
	for _, r := range value {
		switch {
		case r >= '0' && r <= '9':
			digits += string(r)
		case r == ' ' || r == '-':
		default:
			return false
		}
	}
	if len(digits) < 13 || len(digits) > 19 {
		return false
	}
	return luhnValid(digits)
}

// luhnValid is the Luhn checksum over a digit string.
func luhnValid(digits string) bool {
	sum := 0
	double := false
	for i := len(digits) - 1; i >= 0; i-- {
		d := int(digits[i] - '0')
		if double {
			d *= 2
			if d > 9 {
				d -= 9
			}
		}
		sum += d
		double = !double
	}
	return sum%10 == 0
}

// isPhoneNumber reports whether value looks like a phone
// number: 10–15 digits, optional leading +, separators
// allowed. Short digit strings (IDs, counts) do not match.
func isPhoneNumber(value string) bool {
	if !phoneRe.MatchString(value) {
		return false
	}
	digits := 0
	for _, r := range value {
		if r >= '0' && r <= '9' {
			digits++
		}
	}
	return digits >= 10 && digits <= 15
}

// templateOf collapses ID-shaped segments of a URL path
// to {id} and folds token-shaped segments, so one entry
// covers every object of an endpoint.
func templateOf(rawURL string) string {
	parsed, err := url.Parse(rawURL)
	if err != nil {
		return "/"
	}
	segments := []string{}
	for _, seg := range strings.Split(parsed.Path, "/") {
		if seg == "" {
			continue
		}
		if isIDShaped(seg) {
			segments = append(segments, "{id}")
		} else {
			segments = append(segments, models.FoldPathSegment(seg))
		}
	}
	return "/" + strings.Join(segments, "/")
}

// isIDShaped reports whether a segment looks like an
// object identifier: a UUID, a 24-hex ObjectId, or a
// plain number.
func isIDShaped(seg string) bool {
	return uuidRe.MatchString(seg) || objectIDRe.MatchString(seg) || numericRe.MatchString(seg)
}

var (
	uuidRe     = regexp.MustCompile(`^[0-9a-fA-F]{8}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{12}$`)
	objectIDRe = regexp.MustCompile(`^[0-9a-fA-F]{24}$`)
	numericRe  = regexp.MustCompile(`^\d+$`)
)

func contains(list []string, want string) bool {
	for _, s := range list {
		if s == want {
			return true
		}
	}
	return false
}

func containsInt(list []int, want int) bool {
	for _, n := range list {
		if n == want {
			return true
		}
	}
	return false
}

// fieldMatches matches exact normalised names and
// prefixed forms where a sensitive token is one split
// part: user_password, dbPassword, userEmail.
func fieldMatches(field string, set map[string]bool) bool {
	if set[normaliseField(field)] {
		return true
	}
	// Split on separators and camel humps.
	parts := []string{}
	var cur strings.Builder
	runes := []rune(field)
	for i, r := range runes {
		if r == '_' || r == '-' || r == '.' {
			if cur.Len() > 0 {
				parts = append(parts, strings.ToLower(cur.String()))
				cur.Reset()
			}
			continue
		}
		if r >= 'A' && r <= 'Z' && i > 0 && cur.Len() > 0 {
			parts = append(parts, strings.ToLower(cur.String()))
			cur.Reset()
		}
		cur.WriteRune(r)
	}
	if cur.Len() > 0 {
		parts = append(parts, strings.ToLower(cur.String()))
	}
	for i := range parts {
		joined := ""
		for j := i; j < len(parts); j++ {
			joined += parts[j]
			if set[joined] {
				return true
			}
		}
	}
	return false
}
