package models

import (
	"encoding/json"
	"log/slog"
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
func scrubTokenShapes(s string) string {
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
		if run := s[i:j]; !strings.HasPrefix(run, "canary-sha256:") &&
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
