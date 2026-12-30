package models

import (
	"encoding/json"
	"log/slog"
	"regexp"
	"strconv"
	"strings"
)

// Secret-bearing rendering (lane T, 2026-12-25).
//
// Identity already had String/GoString/MarshalJSON, but
// YAML marshaling exported its cookies verbatim and a
// label/role smuggling the credential re-exported it.
// SessionValue, Exchange and HeaderRecord had no
// rendering guard at all: %v/%+v/%#v, JSON, YAML and
// slog all printed the raw session value, URL userinfo/
// query credentials, request/response bodies (login
// passwords, session tokens) and any sensitive header
// value a foreign record smuggled in.
//
// The renderings below follow the OwnedObject/Finding
// precedent (marker_redaction.go): String/GoString/
// MarshalJSON/MarshalText/MarshalYAML/LogValue, one-way
// by design — storage is unchanged, the recorder still
// serialises exchanges through its own exchangeRecord
// shape and the identities loader still parses its YAML
// node tree; neither depends on these types' default
// marshaling (verified: no production consumer marshals
// Identity/SessionValue/Exchange/HeaderRecord directly).

// scrubSecretValues replaces every occurrence of each
// secret (and its whitespace/;-separated parts, so a
// label carrying just the token half of "Bearer <token>"
// is caught) in s.
func scrubSecretValues(s string, secrets ...string) string {
	for _, secret := range secrets {
		if secret == "" {
			continue
		}
		s = replaceFoldASCII(s, secret, "<redacted>")
		s = maskUnitSpelling(s, secret, "<redacted>")
		for _, part := range strings.FieldsFunc(secret, func(r rune) bool {
			return r == ' ' || r == '\t' || r == ';' || r == ','
		}) {
			if len(part) >= 4 {
				s = replaceFoldASCII(s, part, "<redacted>")
				s = maskUnitSpelling(s, part, "<redacted>")
			}
		}
		// Punctuation-glued sub-parts are the same secret
		// halved: the signature segment of a JWT, the
		// value half of "session=<value>". Only long or
		// digit+letter parts qualify, so ordinary words
		// inside a hyphenated secret stay readable
		// (review 2026-12-26).
		for _, part := range strings.FieldsFunc(secret, func(r rune) bool {
			return !isAlphanumericByte(byte(r)) || r >= 0x80
		}) {
			if len(part) >= 8 ||
				(len(part) >= 6 && hasDigit(part) && (hasUpper(part) || hasLower(part))) {
				s = replaceFoldASCII(s, part, "<redacted>")
				s = maskUnitSpelling(s, part, "<redacted>")
			}
		}
	}
	return s
}

// scrubTokenShapes masks token/credential-shaped runs in
// a kept field (title, label, header name/value) even
// when the value is not this struct's own secret: a JWT
// or "password=..." smuggled into a title is credential
// material whoever minted it (review 2026-12-26).
// Ordinary words, routes and allowlisted header values
// ("application/json") stay readable.
// credentialPhrase matches a sensitive key naming its
// value in prose or JSON — password: hunter2,
// "token": "abc123", Authorization: Bearer abc123 —
// the space-separated shape the run scanner below
// judged in isolation and leaked (review 2026-12-28).
// A separator/camelCase suffix after the noun
// (aws_secret_access_key, secretAccessKey, passwordHash)
// still names the value (wave12 2026-12-30); a lowercase
// glued tail is a different word (tokenizer, secretary)
// and earns no match — hence (?-i:…) for the camel arm.
var credentialPhrase = regexp.MustCompile(
	"(?i)((?:[A-Za-z][A-Za-z0-9_-]*?)?(?:connect\\.sid|api[ _-]?key|session[ _-]?id|private[ _-]?key|password|passwd|pwd|passcode|passphrase|secret|token|otp|totp|pin|sid|authorization|auth|session|cookie|bearer|credential|confirmation[ _-]?code|verification[ _-]?code|recovery[ _-]?code|backup[ _-]?code|one[ _-]?time[ _-]?code|security[ _-]?answer|key[_-]?material|recovery[_-]?phrase|backup[_-]?phrase|master[_-]?seed|backup[_-]?seed|seed[_-]?words|wallet[_-]?seed|private[_-]?seed|gpg[_-]?key|hmac[_-]?key|aes[_-]?key|pgp[_-]?key|deploy[_-]?key|pre[_-]?shared[_-]?key)s?[0-9]*(?:[_-][A-Za-z0-9]+|(?-i:[A-Z][A-Za-z0-9]*))*[\"'`]?\\s*[:=]\\s*[\"'`]?)([^\\s\"'`,;}\\]]{6,})")

// userinfoPhrase matches URL userinfo in plain text —
// postgres://user:pass@localhost/db, amqp://guest:guest@mq/vh.
// The run scanner masked a dotted host by accident of
// email shape; a dotless host (localhost, db, mq) or a
// symbol in the password leaked (wave6 2026-12-30).
// The password half is greedy up to the last @ before
// the path, so an unencoded @ inside it cannot leave
// its tail behind. A host:port with no @ never matches.
var userinfoPhrase = regexp.MustCompile(
	`(?i)([a-z][a-z0-9+.-]*://)[^\s/@:]+(?::[^\s/]*)?@`)

// prosePhrase matches a credential noun naming its
// value in prose — "the password is hunter2xyz",
// "otp is 483920", "password hunter2xyz" — the copula
// and bare shapes credentialPhrase (key: value) never
// saw (wave6 2026-12-30). The value is judged by
// proseValueIsCredential: a plain alpha predicate
// ("password is required", "token is expired") is
// English, not a value, and stays readable.
var prosePhrase = regexp.MustCompile(
	"(?i)\\b(connect\\.sid|api[ _-]?key|session[ _-]?id|session[ _-]?cookie|session[ _-]?token|access[ _-]?token|refresh[ _-]?token|verification[ _-]?code|confirmation[ _-]?code|recovery[ _-]?code|backup[ _-]?code|one[ _-]?time[ _-]?code|security[ _-]?answer|private[ _-]?key|password|passwd|passcode|passphrase|secret|token|otp|totp|pin|sid|credential)s?(\\s+value)?(\\s+for\\s+(?:[A-Za-z]+\\s+){0,2}[A-Za-z]+)?(\\s+(?:is|was|are|were|equals)\\s+|\\s+-\\s+|\\s*[:=]\\s*|\\s+)('[^'\\s]{4,}'|\"[^\"\\s]{4,}\"|`[^`\\s]{4,}`|[^\\s\"'`,;}\\]]{4,})")

// proseBenignValues are predicate words that follow a
// credential noun in ordinary English; even a long or
// hyphenated one is a status, not a value.
var proseBenignValues = map[string]bool{
	"required": true, "incorrect": true, "wrong": true,
	"expired": true, "invalid": true, "missing": true,
	"enabled": true, "disabled": true, "active": true,
	"inactive": true, "set": true, "unset": true,
	"safe": true, "strict": true, "available": true,
	"unavailable": true, "revoked": true, "terminated": true,
	"compromised": true, "forgotten": true, "changed": true,
	"reset": true, "confidential": true, "mandatory": true,
	"optional": true, "present": true, "absent": true,
	"empty": true, "none": true, "verified": true,
	"unverified": true, "authenticated": true,
	"unauthorized": true, "unauthorised": true,
	"case-sensitive": true, "base64-encoded": true,
	"top-secret": true, "well-known": true,
}

// proseValueIsCredential judges a prose value: quoted
// after a copula/dash/colon is a literal; unquoted must
// look like a credential (digit+letter, mixed case, a
// symbol-bearing run, a long alpha passphrase, or a
// numeric code for a code key). A short plain alpha
// word is indistinguishable from a predicate and is
// kept — the deliberate residual of this shape.
func proseValueIsCredential(key, sep, value string) bool {
	if c := value[0]; c == '\'' || c == '"' || c == '`' {
		// Bare juxtaposition with a quoted word is a
		// noun phrase ("password 'required' field");
		// a copula, dash or colon names a literal.
		return strings.TrimSpace(sep) != ""
	}
	v := strings.TrimRight(value, ".!?)")
	if proseBenignValues[strings.ToLower(v)] {
		return false
	}
	if isNumeric(v) {
		k := strings.ToLower(key)
		codeKey := strings.Contains(k, "otp") ||
			strings.Contains(k, "totp") ||
			strings.Contains(k, "pin") ||
			strings.Contains(k, "code")
		return len(v) >= 6 || (codeKey && len(v) >= 4)
	}
	switch {
	case hasDigit(v) && (hasUpper(v) || hasLower(v)):
		return true
	case hasUpper(v) && hasLower(v):
		return true
	case len(v) >= 8 && strings.ContainsAny(v, "_./+=@#$%*~"):
		return true
	case len(v) >= 16 && !strings.ContainsAny(v, "-_"):
		return true
	}
	return false
}

var bearerPhrase = regexp.MustCompile(
	`(?i)(\bbearer\s+)([^\s"',;}\]]{6,})`)

// basicPhrase matches a Basic-auth credential: the
// scheme word plus a base64-shaped value. The value
// must look encoded (digit, +/=, or mixed case) so
// prose like "basic authentication" stays readable
// (wave3 2026-12-30: Basic leaked where Bearer masked).
var basicPhrase = regexp.MustCompile(
	`(?i)(\bbasic\s+)([A-Za-z0-9+/=_-]{8,})`)

// scrubCredentialPhrases masks key: value credential
// phrases and Bearer/Basic tokens. The scheme phrases
// run first so "Authorization: Bearer <token>" masks
// the token, not the scheme word. The key may carry a
// camelCase/underscore prefix (accessToken:,
// auth_token:) and the value may be single-quoted
// (YAML shape) — both leaked before wave3.
func scrubCredentialPhrases(s string) string {
	s = userinfoPhrase.ReplaceAllString(s, "${1}<redacted>@")
	s = bearerPhrase.ReplaceAllString(s, "${1}<redacted>")
	s = basicPhrase.ReplaceAllStringFunc(s, func(m string) string {
		sub := basicPhrase.FindStringSubmatch(m)
		v := sub[2]
		if hasDigit(v) || strings.ContainsAny(v, "+/=") ||
			(hasUpper(v) && hasLower(v)) {
			return sub[1] + "<redacted>"
		}
		return m
	})
	s = credentialPhrase.ReplaceAllStringFunc(s, func(m string) string {
		sub := credentialPhrase.FindStringSubmatch(m)
		if strings.EqualFold(sub[2], "bearer") ||
			strings.EqualFold(sub[2], "basic") {
			return m
		}
		return sub[1] + "<redacted>"
	})
	return prosePhrase.ReplaceAllStringFunc(s, func(m string) string {
		sub := prosePhrase.FindStringSubmatch(m)
		key, sep, value := sub[1], sub[4], sub[5]
		if !proseValueIsCredential(key, sep, value) {
			return m
		}
		// Preserve sentence punctuation the value
		// capture glued on ("… is hunter2xyz.").
		suffix := ""
		if c := value[0]; c != '\'' && c != '"' && c != '`' {
			trimmed := strings.TrimRight(value, ".!?)")
			suffix = value[len(trimmed):]
		}
		return m[:len(m)-len(value)] + "<redacted>" + suffix
	})
}

func scrubTokenShapes(s string) string {
	s = scrubCredentialPhrases(s)
	var b strings.Builder
	for i := 0; i < len(s); {
		if !tokenRunByte(s[i]) {
			b.WriteByte(s[i])
			i++
			continue
		}
		j := i
		for j < len(s) && tokenRunByte(s[j]) {
			j++
		}
		// Only a genuine canary-sha256:<64-hex> hash is
		// exempt: the bare prefix glued to a JWT or a
		// password= pair rode through unscrubbed
		// (review 2026-12-28).
		if run := s[i:j]; !isCanaryHashRun(run) &&
			(IsTokenPathSegment(run) ||
				credentialGluedSegment(run)) {
			b.WriteString("<redacted>")
		} else {
			b.WriteString(run)
		}
		i = j
	}
	return b.String()
}

// isCanaryHashRun reports whether run is exactly a
// canary marker hash spelling, the one token-shaped
// run that is safe to print.
func isCanaryHashRun(run string) bool {
	rest, ok := strings.CutPrefix(run, "canary-sha256:")
	if !ok {
		return false
	}
	rest = strings.TrimSuffix(rest, ".")
	if len(rest) != 64 {
		return false
	}
	for i := 0; i < len(rest); i++ {
		c := rest[i]
		if !(c >= '0' && c <= '9' || c >= 'a' && c <= 'f' ||
			c >= 'A' && c <= 'F') {
			return false
		}
	}
	return true
}

func tokenRunByte(c byte) bool {
	return isAlphanumericByte(c) ||
		strings.IndexByte("-_.+/=:@;&", c) >= 0
}

// safeEndpointField renders an endpoint/source field:
// own marker scrubbed, URL userinfo/query/fragment
// dropped and token segments folded, token shapes in
// plain text masked. Benign templates stay readable.
func safeEndpointField(s, marker string) string {
	return scrubTokenShapes(
		safeSourceEndpoint(scrubMarkerField(s, marker), ""))
}

// identitySecrets lists every credential value an
// identity carries, for scrubbing its kept fields.
func (i Identity) identitySecrets() []string {
	secrets := make([]string, 0, len(i.AuthHeaders)+len(i.Cookies))
	for _, v := range i.AuthHeaders {
		secrets = append(secrets, v)
	}
	for _, v := range i.Cookies {
		secrets = append(secrets, v)
	}
	return secrets
}

// safeLabel is the identity label with any smuggled
// credential scrubbed and canonical markers masked.
func (i Identity) safeLabel() string {
	return scrubTokenShapes(scrubMarkerField(
		scrubSecretValues(i.Label, i.identitySecrets()...), ""))
}

// safeRole is the declared role when it is a real role,
// else empty: an unrecognised "role" is not metadata
// worth exporting and could be smuggled secret text.
func (i Identity) safeRole() string {
	if ValidRole(i.Role) {
		return i.Role
	}
	return ""
}

// MarshalText renders the identity in its redacted
// String form, so use as a JSON/YAML map key or scalar
// is redacted too.
func (i Identity) MarshalText() ([]byte, error) {
	return []byte(i.String()), nil
}

// MarshalYAML exports only the scrubbed label and
// declared role: YAML does not consult MarshalJSON, and
// the default struct encoding exported cookies raw.
func (i Identity) MarshalYAML() (any, error) {
	return map[string]any{
		"label": i.safeLabel(),
		"role":  i.safeRole(),
	}, nil
}

// LogValue is the structured-logging form: label and
// role only, never auth material.
func (i Identity) LogValue() slog.Value {
	return slog.GroupValue(
		slog.String("label", i.safeLabel()),
		slog.String("role", i.EffectiveRole()),
	)
}

// safeSourceEndpoint renders a "<METHOD> <url>" source
// with the secret scrubbed and the URL redacted
// (userinfo/query/fragment dropped, token and
// credential-shaped path segments folded).
func safeSourceEndpoint(source, secret string) string {
	source = scrubMarkerField(scrubSecretValues(source, secret), "")
	method, rest, found := strings.Cut(source, " ")
	if !found {
		if strings.Contains(source, "://") || strings.HasPrefix(source, "/") {
			return RedactURL(source)
		}
		return source
	}
	if strings.Contains(rest, "://") || strings.HasPrefix(rest, "/") {
		return method + " " + RedactURL(rest)
	}
	return source
}

func (v SessionValue) safeName() string {
	return scrubTokenShapes(
		scrubMarkerField(scrubSecretValues(v.Name, v.Value), ""))
}

func (v SessionValue) safeSource() string {
	return safeSourceEndpoint(v.SourceEndpoint, v.Value)
}

// String renders a session value without the value:
// the field name and redacted source only.
func (v SessionValue) String() string {
	return "SessionValue{Name:" +
		strconv.Quote(foldControls(v.safeName())) +
		", Value:<redacted>, SourceEndpoint:" +
		strconv.Quote(foldControls(v.safeSource())) + "}"
}

// GoString keeps %#v formatting redacted too.
func (v SessionValue) GoString() string { return v.String() }

// MarshalJSON exports the field name and redacted
// source only; the learned value is session material,
// never export payload. One-way by design.
func (v SessionValue) MarshalJSON() ([]byte, error) {
	return json.Marshal(struct {
		Name           string
		SourceEndpoint string
	}{Name: v.safeName(), SourceEndpoint: v.safeSource()})
}

// MarshalText renders the session value in its
// redacted String form for map-key/scalar use.
func (v SessionValue) MarshalText() ([]byte, error) {
	return []byte(v.String()), nil
}

// MarshalYAML exports name and redacted source only.
func (v SessionValue) MarshalYAML() (any, error) {
	return map[string]any{
		"name":            v.safeName(),
		"source_endpoint": v.safeSource(),
	}, nil
}

// LogValue is the structured-logging form: name and
// redacted source, never the value.
func (v SessionValue) LogValue() slog.Value {
	return slog.GroupValue(
		slog.String("name", v.safeName()),
		slog.String("source_endpoint", v.safeSource()),
	)
}

// safeHeaderValue returns the recorded value only when
// it is safe to render: a sensitive header name (the
// recorder never stores such values, but a foreign or
// hand-built record can smuggle one) or control-bearing
// text renders "<redacted>" when a value is present.
func (h HeaderRecord) safeHeaderValue() string {
	if h.Value == "" {
		return ""
	}
	if sensitiveHeaderName(h.Name) || !headerValueSafe(h.Value) {
		return "<redacted>"
	}
	return scrubTokenShapes(scrubMarkerField(h.Value, ""))
}

func (h HeaderRecord) safeName() string {
	return scrubTokenShapes(scrubMarkerField(h.Name, ""))
}

// safeCookies copies the cookie flags with the two
// category strings constrained to their known values,
// so a hand-built record cannot smuggle text through
// SameSite/Prefix.
func (h HeaderRecord) safeCookies() []CookieFlags {
	if h.Cookies == nil {
		return nil
	}
	out := make([]CookieFlags, len(h.Cookies))
	for i, c := range h.Cookies {
		switch c.SameSite {
		case "", "lax", "strict", "none", "invalid":
		default:
			c.SameSite = "invalid"
		}
		switch c.Prefix {
		case "", "host", "secure", "host-case", "secure-case":
		default:
			c.Prefix = ""
		}
		out[i] = c
	}
	return out
}

// String renders a header record with a sensitive value
// redacted; allowlisted values stay readable.
func (h HeaderRecord) String() string {
	return "HeaderRecord{Name:" +
		strconv.Quote(foldControls(h.safeName())) +
		", Present:" + strconv.FormatBool(h.Present) +
		", Value:" + strconv.Quote(foldControls(h.safeHeaderValue())) +
		", Cookies:" + strconv.Itoa(len(h.Cookies)) +
		", CSP:" + strconv.FormatBool(h.CSP != nil) + "}"
}

// GoString keeps %#v formatting redacted too.
func (h HeaderRecord) GoString() string { return h.String() }

// MarshalJSON exports the record with a sensitive value
// redacted. One-way by design for such values.
func (h HeaderRecord) MarshalJSON() ([]byte, error) {
	return json.Marshal(struct {
		Name    string
		Present bool
		Value   string
		Cookies []CookieFlags
		CSP     *CSPShape
	}{
		Name:    h.safeName(),
		Present: h.Present,
		Value:   h.safeHeaderValue(),
		Cookies: h.safeCookies(),
		CSP:     h.CSP,
	})
}

// MarshalText renders the record in its redacted
// String form for map-key/scalar use.
func (h HeaderRecord) MarshalText() ([]byte, error) {
	return []byte(h.String()), nil
}

// MarshalYAML exports the record with a sensitive value
// redacted.
func (h HeaderRecord) MarshalYAML() (any, error) {
	return map[string]any{
		"name":    h.safeName(),
		"present": h.Present,
		"value":   h.safeHeaderValue(),
		"cookies": len(h.Cookies),
		"csp":     h.CSP != nil,
	}, nil
}

// LogValue is the structured-logging form, sensitive
// value redacted.
func (h HeaderRecord) LogValue() slog.Value {
	return slog.GroupValue(
		slog.String("name", h.safeName()),
		slog.Bool("present", h.Present),
		slog.String("value", h.safeHeaderValue()),
	)
}

// String renders an exchange without bodies or URL
// credentials: label, method, redacted URL, status and
// body/header sizes only. Bodies carry login passwords
// and session tokens; their length is the safe summary.
func (e Exchange) String() string {
	return "Exchange{IdentityLabel:" +
		strconv.Quote(foldControls(scrubTokenShapes(scrubMarkerField(e.IdentityLabel, "")))) +
		", Method:" +
		strconv.Quote(foldControls(scrubTokenShapes(scrubMarkerField(e.Method, "")))) +
		", URL:" + strconv.Quote(RedactURL(e.URL)) +
		", Status:" + strconv.Itoa(e.Status) +
		", RequestBodyBytes:" + strconv.Itoa(len(e.RequestBody)) +
		", ResponseBodyBytes:" + strconv.Itoa(len(e.ResponseBody)) +
		", RequestHeaders:" + strconv.Itoa(len(e.RequestHeaders)) +
		", ResponseHeaders:" + strconv.Itoa(len(e.ResponseHeaders)) + "}"
}

// GoString keeps %#v formatting redacted too.
func (e Exchange) GoString() string { return e.String() }

// MarshalJSON exports the exchange summary only:
// redacted URL, body sizes instead of bodies, header
// records with sensitive values redacted. The recorder's
// on-disk format is its own exchangeRecord shape and is
// unaffected. One-way by design.
func (e Exchange) MarshalJSON() ([]byte, error) {
	return json.Marshal(struct {
		IdentityLabel     string
		Method            string
		URL               string
		Status            int
		RequestBodyBytes  int
		ResponseBodyBytes int
		RequestHeaders    []HeaderRecord
		ResponseHeaders   []HeaderRecord
	}{
		IdentityLabel:     scrubTokenShapes(scrubMarkerField(e.IdentityLabel, "")),
		Method:            scrubTokenShapes(scrubMarkerField(e.Method, "")),
		URL:               RedactURL(e.URL),
		Status:            e.Status,
		RequestBodyBytes:  len(e.RequestBody),
		ResponseBodyBytes: len(e.ResponseBody),
		RequestHeaders:    e.RequestHeaders,
		ResponseHeaders:   e.ResponseHeaders,
	})
}

// MarshalText renders the exchange in its redacted
// String form for map-key/scalar use.
func (e Exchange) MarshalText() ([]byte, error) {
	return []byte(e.String()), nil
}

// MarshalYAML exports the exchange summary only, like
// MarshalJSON.
func (e Exchange) MarshalYAML() (any, error) {
	return map[string]any{
		"identity_label":      scrubTokenShapes(scrubMarkerField(e.IdentityLabel, "")),
		"method":              scrubTokenShapes(scrubMarkerField(e.Method, "")),
		"url":                 RedactURL(e.URL),
		"status":              e.Status,
		"request_body_bytes":  len(e.RequestBody),
		"response_body_bytes": len(e.ResponseBody),
		"request_headers":     len(e.RequestHeaders),
		"response_headers":    len(e.ResponseHeaders),
	}, nil
}

// LogValue is the structured-logging form: summary
// only, no bodies or URL credentials.
func (e Exchange) LogValue() slog.Value {
	return slog.GroupValue(
		slog.String("identity_label", scrubTokenShapes(scrubMarkerField(e.IdentityLabel, ""))),
		slog.String("method", scrubTokenShapes(scrubMarkerField(e.Method, ""))),
		slog.String("url", RedactURL(e.URL)),
		slog.Int("status", e.Status),
		slog.Int("request_body_bytes", len(e.RequestBody)),
		slog.Int("response_body_bytes", len(e.ResponseBody)),
	)
}
