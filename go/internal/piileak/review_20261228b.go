package piileak

import (
	"regexp"
	"strings"
)

// Wave AK second pass (2026-12-28).

var (
	// A JWT: three base64url segments, the header
	// segment opening with the eyJ every JSON header
	// encodes to. Ordinary dotted versions/text do not
	// match.
	jwtRe = regexp.MustCompile(
		`eyJ[A-Za-z0-9_-]{8,}\.[A-Za-z0-9_-]{8,}\.[A-Za-z0-9_-]{8,}`)
	// A private-key PEM block (RSA/EC/OPENSSH/PGP
	// spellings); public-key and certificate blocks
	// are public material and never match.
	privateKeyPEMRe = regexp.MustCompile(
		`-----begin [a-z0-9 ]*private key( block)?-----`)
	embeddedEmailRe = regexp.MustCompile(
		`[A-Za-z0-9._%+\-]+@[A-Za-z0-9.\-]+\.[A-Za-z]{2,}`)
	embeddedSSNRe = regexp.MustCompile(
		`(?:^|[^0-9])(\d{3}[- .]\d{2}[- .]\d{4})(?:[^0-9]|$)`)
	embeddedCardRe = regexp.MustCompile(
		`[0-9][0-9 .\-/]{11,40}[0-9]`)
)

// secretValueShape reports a credential-shaped value
// under any field name: a provider key shape, a
// private-key PEM, or a JWT. Renaming the field does
// not rename the data, exactly as the card/SSN shapes
// already assume. Only the shape name is ever kept.
func secretValueShape(value string) bool {
	folded := foldText(value)
	if jwtRe.MatchString(folded) {
		return true
	}
	lowered := strings.ToLower(folded)
	return privateKeyPEMRe.MatchString(lowered) ||
		secretShapeRe.MatchString(lowered)
}

// embeddedValueShape finds a validated PII shape inside
// free text: an address, an issued-range SSN, a
// checksum-valid IBAN or a Luhn-valid card surrounded by
// a sentence is the same data as the whole-value shape.
// Loud shapes win over the quiet address. The scan
// window is bounded; the same checksum/range validation
// keeps lookalikes (invalid Luhn, 666 area, masked
// forms, bad IBAN mod-97) quiet.
func embeddedValueShape(value string) (string, bool) {
	v := strings.TrimSpace(foldText(value))
	if len(v) > 8192 {
		v = v[:8192]
	}
	for _, m := range embeddedSSNRe.FindAllStringSubmatch(v, -1) {
		if isSSN(m[1]) {
			return "ssn", true
		}
	}
	if embeddedIBAN(v) {
		return "iban", true
	}
	for _, m := range embeddedCardRe.FindAllString(v, -1) {
		if isCardNumber(strings.TrimSpace(m)) {
			return "card", true
		}
	}
	for _, m := range embeddedEmailRe.FindAllString(v, -1) {
		if isEmail(strings.TrimRight(m, ".")) {
			return "email", false
		}
	}
	return "", false
}

// embeddedIBAN finds a checksum-valid IBAN inside free
// text, compact or in printed four-character groups
// (lane L, 2026-12-29): a candidate must open with the
// country-plus-check-digits shape, following groups are
// short alphanumeric fields only, and isIBAN's mod-97
// check decides, so lookalike sentences stay quiet.
func embeddedIBAN(v string) bool {
	fields := strings.FieldsFunc(v, func(r rune) bool {
		return strings.ContainsRune(" \t\n\r,;()[]{}\"'<>", r)
	})
	trim := func(s string) string {
		return strings.Trim(s, ".,:;!?\"'()[]{}<>")
	}
	alnum := func(s string) bool {
		if s == "" {
			return false
		}
		for i := 0; i < len(s); i++ {
			c := s[i]
			if !(c >= '0' && c <= '9' || c >= 'a' && c <= 'z' ||
				c >= 'A' && c <= 'Z' || c == '-') {
				return false
			}
		}
		return true
	}
	for i, field := range fields {
		field = trim(field)
		if j := strings.LastIndexAny(field, "=:"); j >= 0 {
			field = field[j+1:]
		}
		if len(field) < 4 || !alnum(field) ||
			!(field[0] >= 'A' && field[0] <= 'Z' || field[0] >= 'a' && field[0] <= 'z') ||
			!(field[1] >= 'A' && field[1] <= 'Z' || field[1] >= 'a' && field[1] <= 'z') ||
			field[2] < '0' || field[2] > '9' || field[3] < '0' || field[3] > '9' {
			continue
		}
		if isIBAN(field) {
			return true
		}
		joined, compact := field, len(strings.ReplaceAll(field, "-", ""))
		for _, next := range fields[i+1:] {
			next = trim(next)
			if len(next) > 4 || !alnum(next) {
				break
			}
			joined += " " + next
			compact += len(next)
			if compact > 34 {
				break
			}
			if compact >= 15 && isIBAN(joined) {
				return true
			}
		}
	}
	return false
}

// classifyValue is directValueShape plus the secret
// and embedded shapes, so every layer valueShape
// unwraps (plain, base64, hex) judges the same way.
func classifyValue(value string) (string, bool) {
	if shape, loud := directValueShape(value); shape != "" {
		return shape, loud
	}
	if secretValueShape(value) {
		return "secret", true
	}
	return embeddedValueShape(value)
}
