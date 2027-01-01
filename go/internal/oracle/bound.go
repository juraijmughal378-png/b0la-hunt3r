package oracle

// Object-URL and proof-value binding for the second
// clean run (week4-oracle-audit.md section 2 gap).
//
// ConfirmTwice binds owner, accessed-as, class, rule,
// field, field-path and marker hash — but not the object
// the two runs actually touched. For a canary proof the
// unique marker makes that mostly moot; for a
// private-value proof whose Decision carries no marker
// hash, the binding was only the field name: run 1 could
// confirm "email" on object A and run 2 "email" on
// object B and the pair still reproduced. ConfirmTwiceBound
// closes that: on top of ConfirmTwice it requires both
// runs to bind the SAME object identity and, for
// private-value proofs, the same proof value.
//
// Nothing raw is stored or reported: the object binding
// and the proof value exist in outputs only as SHA-256
// hashes. The raw URL / ID / proof value are inputs the
// caller already holds; they never enter a Decision
// reason, an error, or a BoundOutcome.
//
// URL normalisation is deliberately conservative: it
// folds only spellings that cannot name a different
// object, and every ambiguity resolves to "does not
// bind" (INCONCLUSIVE), never to CONFIRMED.
//
// Folded (same object):
//   - scheme and host case (HTTPS://EXAMPLE.com ==
//     https://example.com);
//   - a default port, however zero-padded (:443, :0443
//     on https; :80 on http);
//   - trailing slashes on the path (/orders/12/ ==
//     /orders/12; the root stays "/");
//   - percent-encoded unreserved bytes (%31%32 == 12,
//     %2D == -) and percent-hex case (%2f == %2F) —
//     RFC 3986 syntax-based normalisation;
//   - UUID / hex-ID / ULID letter case in an ID-shaped
//     path segment (those alphabets are case-insensitive
//     by definition);
//   - query parameter order, and '+' vs %20 in a query
//     value (both are a space in a query);
//   - tracking parameters (utm_*, fbclid, gclid, ...),
//     session parameters (jsessionid, phpsessid, ...),
//     credential/signature parameters (api_key,
//     access_token, x-amz-*, ...) and a ;jsessionid=
//     matrix parameter: none of these identify the
//     object, and hashing a credential into evidence
//     would be its own leak.
//
// NOT folded (different binding, by design):
//   - scheme (http != https), host (a trailing-dot host
//     example.com. != example.com; a unicode host != its
//     punycode spelling; 127.1 != 127.0.0.1), a
//     non-default port, path case (/Orders != /orders);
//   - a different object ID anywhere: ID-shaped path
//     segment, slug segment, or query value. Numeric IDs
//     keep leading zeros (001 != 1: a server may treat
//     them as distinct strings, so we do not guess);
//   - percent-encoded reserved bytes stay encoded and
//     distinct (%2F is not a path separator, %252F is
//     not %2F);
//   - dot segments are NOT resolved (/a/../orders/12
//     != /orders/12) and internal empty segments are
//     kept (/orders//12 != /orders/12): servers differ
//     on both, so the safe answer is "unproven";
//   - every query parameter that is not on the
//     tracking/session/credential lists binds, including
//     object-ID parameters (id, *_id, uuid, ...) and
//     unknown or presentation parameters (page, sort,
//     fields, ref, token, key). A caller who replays
//     with different presentation parameters gets
//     INCONCLUSIVE, not a false reproduction; pass the
//     canonical object URL. Duplicate parameters bind
//     as a multiset (?id=1&id=2 != ?id=1), "?id" !=
//     "?id=", and parameter-name case binds (?ID=1 !=
//     ?id=1);
//   - the fragment binds (#/orders/12 != #/orders/13,
//     and a bare "#" != no fragment): a fragment is not
//     sent to the server, but SPA routes name objects
//     there, so it is part of the identity.
//
// Refused outright (unbound, never reportable): a
// missing/relative/opaque URL, a non-http(s) scheme,
// userinfo (credentials in a URL are not evidence), a
// backslash, whitespace/control bytes, an invalid
// percent escape, an invalid host or port, or a URL
// over maxBoundURLLen bytes.

import (
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"fmt"
	"net/url"
	"sort"
	"strconv"
	"strings"
)

// Rules for a bound-confirmation failure. A disagreement
// on object or proof binding is INCONCLUSIVE with one of
// these named rules — never CONFIRMED, never silently
// folded into a generic mismatch.
const (
	RuleObjectBindingMismatch = "object_binding_mismatch"
	RuleObjectBindingUnbound  = "object_binding_unbound"
	RuleProofValueMismatch    = "proof_value_mismatch"
	RuleProofValueUnbound     = "proof_value_unbound"
	// Request binding (2026-12-24 lane X): method and/or
	// request-body hash supplied on either run but
	// missing/malformed on a run, or differing.
	RuleRequestBindingMismatch = "request_binding_mismatch"
	RuleRequestBindingUnbound  = "request_binding_unbound"
)

// maxBoundURLLen caps the object URL the binder will
// canonicalise; longer input is unbound, not truncated
// (truncation could make two objects collide).
const maxBoundURLLen = 8192

// ObjectBinding is the hash-only identity of one object
// URL: Hash over the normalised template plus the object
// identity, with the two halves also exposed separately
// so a mismatch can be named (different route template
// vs same template, different object) without revealing
// either. All three are lowercase hex SHA-256.
type ObjectBinding struct {
	Hash         string
	TemplateHash string
	ObjectHash   string
}

// BoundRun is one run offered for bound confirmation:
// the oracle Decision plus the object URL that run
// actually requested. ProofValue is the raw private
// value that decided a RulePrivateValue confirmation
// (hashed immediately, never stored in any output);
// ProofValueHash is the same binding pre-hashed with
// ProofValueHash, for callers that retained only the
// hash. Supplying both is allowed only when they agree.
type BoundRun struct {
	Decision       Decision
	ObjectURL      string
	ProofValue     string
	ProofValueHash string
	// Method and RequestBodyHash bind the request shape
	// (2026-12-24 lane X): a POST read carries its object
	// in the body, and GET vs POST on one URL are
	// different requests. Optional for legacy callers —
	// but supplied on either run, both runs must supply
	// and agree, or the pair downgrades; and a supplied
	// body-carrying method (POST, PUT, PATCH, QUERY)
	// makes RequestBodyHash mandatory on both runs
	// (wave 12). RequestBodyHash
	// is RequestBodyHash(body): exact bytes, so a
	// re-serialised JSON body downgrades (safe direction);
	// the raw body never enters any output.
	Method          string
	RequestBodyHash string
}

// RequestBodyHash hashes a request body for binding:
// plain SHA-256 hex of the exact bytes, empty body
// included — an absent body and an empty body are
// different requests, and "" means "not supplied".
func RequestBodyHash(body string) string {
	sum := sha256.Sum256([]byte(body))
	return hex.EncodeToString(sum[:])
}

// BoundOutcome is ConfirmTwiceBound's result. Binding
// and ProofValueHash are set only on a reportable
// outcome: a non-reportable pair attests nothing.
type BoundOutcome struct {
	Decision       Decision
	Binding        ObjectBinding
	ProofValueHash string
}

// ProofValueHash hashes a private proof value for
// binding: plain SHA-256 hex, the same form Judge
// already records in Decision.MarkerHash for a
// private-value confirmation, so the two can be
// cross-checked. The empty value hashes to "" — an
// absent proof must never bind to another absent proof.
func ProofValueHash(value string) string {
	if value == "" {
		return ""
	}
	sum := sha256.Sum256([]byte(value))
	return hex.EncodeToString(sum[:])
}

// ConfirmTwiceBound is ConfirmTwice plus object and
// proof binding. The pair must first reproduce under
// ConfirmTwice exactly as before; only a reportable
// pair is then checked for binding, and a binding
// failure downgrades it to INCONCLUSIVE (Reportable
// false, Reproductions 1) with a named rule:
//
//   - either run's object URL missing or unbindable:
//     RuleObjectBindingUnbound;
//   - the two object bindings differ:
//     RuleObjectBindingMismatch;
//   - a private-value proof (or a proof value supplied
//     on either run) missing on a run, malformed, or
//     disagreeing with the Decision's own marker hash:
//     RuleProofValueUnbound / RuleProofValueMismatch.
//
// For RulePrivateValue the proof-value hash is
// mandatory on both runs even when MarkerHash is set:
// falling back to field-name-only binding is the gap
// this function exists to close.
func ConfirmTwiceBound(first, second BoundRun) BoundOutcome {
	combined := ConfirmTwice(first.Decision, second.Decision)
	if !combined.Reportable {
		return BoundOutcome{Decision: combined}
	}
	downgrade := func(rule, reason string) BoundOutcome {
		out := combined
		out.Verdict = Inconclusive
		out.Rule = rule
		out.Reportable = false
		out.Reproductions = 1
		out.Reason = reason
		return BoundOutcome{Decision: out}
	}

	firstBinding, err := BindObjectURL(first.ObjectURL)
	if err != nil {
		return downgrade(RuleObjectBindingUnbound,
			"confirmed twice but the first run's object URL cannot be bound ("+err.Error()+"); not reportable")
	}
	secondBinding, err := BindObjectURL(second.ObjectURL)
	if err != nil {
		return downgrade(RuleObjectBindingUnbound,
			"confirmed twice but the second run's object URL cannot be bound ("+err.Error()+"); not reportable")
	}
	if firstBinding.Hash != secondBinding.Hash {
		what := "object identity"
		switch {
		case firstBinding.TemplateHash != secondBinding.TemplateHash &&
			firstBinding.ObjectHash != secondBinding.ObjectHash:
			what = "route template and object identity"
		case firstBinding.TemplateHash != secondBinding.TemplateHash:
			what = "route template"
		}
		return downgrade(RuleObjectBindingMismatch, fmt.Sprintf(
			"confirmed twice but not on the same object (%s differs: binding sha256 %s vs %s); not reportable",
			what, boundShortHash(firstBinding.Hash), boundShortHash(secondBinding.Hash)))
	}

	// Request binding: method/body supplied on either
	// run must be supplied and identical on both. A
	// swapped body object or a method change is a
	// different request, not a reproduction.
	methodSupplied := strings.TrimSpace(first.Method) != "" ||
		strings.TrimSpace(second.Method) != ""
	bodySupplied := strings.TrimSpace(first.RequestBodyHash) != "" ||
		strings.TrimSpace(second.RequestBodyHash) != ""
	boundMethod := ""
	if methodSupplied {
		var err error
		var secondMethod string
		boundMethod, err = normaliseFunctionMethod(first.Method)
		if err != nil {
			return downgrade(RuleRequestBindingUnbound,
				"confirmed twice but the first run's HTTP method cannot be bound ("+err.Error()+"); not reportable")
		}
		secondMethod, err = normaliseFunctionMethod(second.Method)
		if err != nil {
			return downgrade(RuleRequestBindingUnbound,
				"confirmed twice but the second run's HTTP method cannot be bound ("+err.Error()+"); not reportable")
		}
		if boundMethod != secondMethod {
			return downgrade(RuleRequestBindingMismatch, fmt.Sprintf(
				"confirmed twice but not on the same request (HTTP method differs: %s vs %s); not reportable",
				boundMethod, secondMethod))
		}
	}
	// A supplied body-carrying method makes the body
	// hash mandatory on both runs (wave 12, mirroring
	// ConfirmTwiceFunction wave 9): omitting it twice
	// left a body-named target object entirely unbound.
	// The legacy no-method form stays optional.
	// The bound verb must be able to have done what the
	// class claims (lane H 2027-01-01): two GET runs
	// bound a state_deleted confirmation into a
	// reportable delete. A read class is exempt — any
	// verb's response can leak the marker — but a
	// write/delete/transition over a safe verb is a
	// relabelled record, not a reproduction.
	switch combined.Class {
	case ClassObjectWrite, ClassObjectDelete, ClassStateTransition:
		switch boundMethod {
		case "GET", "HEAD", "OPTIONS", "QUERY", "TRACE", "CONNECT":
			return downgrade(RuleRequestBindingMismatch, fmt.Sprintf(
				"confirmed twice but the bound HTTP method %s is not state-changing and cannot prove a %s finding; not reportable",
				boundMethod, combined.Class))
		}
	}
	switch boundMethod {
	case "POST", "PUT", "PATCH", "QUERY":
		if !bodySupplied {
			return downgrade(RuleRequestBindingUnbound, fmt.Sprintf(
				"confirmed twice but the %s request body is not bound by hash on either run (the body can name the target object); not reportable",
				boundMethod))
		}
	}
	if bodySupplied {
		firstBody := strings.ToLower(strings.TrimSpace(first.RequestBodyHash))
		secondBody := strings.ToLower(strings.TrimSpace(second.RequestBodyHash))
		if !isSHA256Hex(firstBody) || !isSHA256Hex(secondBody) {
			return downgrade(RuleRequestBindingUnbound,
				"confirmed twice but a request-body hash is missing or not a SHA-256 hex digest; not reportable")
		}
		if firstBody != secondBody {
			return downgrade(RuleRequestBindingMismatch, fmt.Sprintf(
				"confirmed twice but not on the same request (request body differs: body sha256 %s vs %s); not reportable",
				boundShortHash(firstBody), boundShortHash(secondBody)))
		}
	}

	firstProof, proofErr := resolveProofHash(first)
	if proofErr != "" {
		return downgrade(RuleProofValueUnbound,
			"confirmed twice but the first run's proof value cannot be bound ("+proofErr+"); not reportable")
	}
	secondProof, proofErr := resolveProofHash(second)
	if proofErr != "" {
		return downgrade(RuleProofValueUnbound,
			"confirmed twice but the second run's proof value cannot be bound ("+proofErr+"); not reportable")
	}
	// Markerless confirmations of ANY rule (not only
	// private-value) were bound by ConfirmTwice on field
	// name alone: a state proof naming field "name" with
	// no marker hash reproduced whatever value decided
	// each run. Mirror ConfirmTwiceFunction: the
	// proof-value hash is mandatory whenever MarkerHash
	// is empty (2026-12-25 lane A).
	proofRequired := combined.Rule == RulePrivateValue ||
		combined.MarkerHash == "" ||
		firstProof != "" || secondProof != ""
	if proofRequired && (firstProof == "" || secondProof == "") {
		return downgrade(RuleProofValueUnbound,
			"confirmed twice but a private-value proof is not bound by proof-value hash on both runs (field name alone does not bind); not reportable")
	}
	if proofRequired && firstProof != secondProof {
		return downgrade(RuleProofValueMismatch, fmt.Sprintf(
			"confirmed twice but the proof values differ (proof sha256 %s vs %s); not reportable",
			boundShortHash(firstProof), boundShortHash(secondProof)))
	}
	if proofRequired {
		// The supplied proof must be the value that
		// actually decided each run: Judge records
		// sha256(value) in MarkerHash. A different
		// supplied value is a binding for some other
		// proof, not this one — for any rule, not only
		// private-value (wave 12, mirroring
		// ConfirmTwiceFunction): a volunteered proof
		// beside a canary confirmation must be the
		// canary, or the outcome attests an unrelated
		// value. (MarkerHash empty is the legacy
		// field-only shape; the mandatory proof hash
		// above is what now binds it.)
		for _, run := range []struct {
			name  string
			proof string
			d     Decision
		}{{"first", firstProof, first.Decision}, {"second", secondProof, second.Decision}} {
			if run.d.MarkerHash != "" &&
				!strings.EqualFold(run.d.MarkerHash, run.proof) {
				return downgrade(RuleProofValueMismatch,
					"confirmed twice but the "+run.name+" run's supplied proof value is not the value that decided it (marker-hash cross-check failed); not reportable")
			}
		}
	}

	combined.Reason += fmt.Sprintf(
		"; object binding matched (binding sha256 %s)", boundShortHash(firstBinding.Hash))
	if methodSupplied || bodySupplied {
		combined.Reason += "; request binding matched ("
		if methodSupplied {
			combined.Reason += boundMethod
		}
		if methodSupplied && bodySupplied {
			combined.Reason += ", "
		}
		if bodySupplied {
			combined.Reason += "body sha256 " +
				boundShortHash(strings.ToLower(strings.TrimSpace(first.RequestBodyHash)))
		}
		combined.Reason += ")"
	}
	if proofRequired {
		combined.Reason += fmt.Sprintf(
			", proof-value binding matched (proof sha256 %s)", boundShortHash(firstProof))
	}
	return BoundOutcome{
		Decision:       combined,
		Binding:        firstBinding,
		ProofValueHash: firstProof,
	}
}

// resolveProofHash returns a run's proof-value hash from
// the raw value and/or the pre-hashed form. A malformed
// hash, or the two forms disagreeing, is an error string
// (never echoing the value).
func resolveProofHash(run BoundRun) (string, string) {
	fromValue := ProofValueHash(run.ProofValue)
	supplied := strings.TrimSpace(run.ProofValueHash)
	if supplied == "" {
		return fromValue, ""
	}
	if !isSHA256Hex(supplied) {
		return "", "proof-value hash is not a SHA-256 hex digest"
	}
	supplied = strings.ToLower(supplied)
	if fromValue != "" && fromValue != supplied {
		return "", "proof value and proof-value hash disagree"
	}
	return supplied, ""
}

func isSHA256Hex(s string) bool {
	if len(s) != sha256.Size*2 {
		return false
	}
	for i := 0; i < len(s); i++ {
		c := s[i]
		if !('0' <= c && c <= '9' || 'a' <= c && c <= 'f' || 'A' <= c && c <= 'F') {
			return false
		}
	}
	return true
}

func boundShortHash(h string) string {
	if len(h) > 12 {
		return h[:12]
	}
	return h
}

// BindObjectURL canonicalises an object URL and returns
// its hash-only binding. The error never echoes the URL:
// it may carry an object ID or a credential, and errors
// end up in reports.
func BindObjectURL(rawURL string) (ObjectBinding, error) {
	template, identity, err := canonicalObjectURL(rawURL)
	if err != nil {
		return ObjectBinding{}, err
	}
	templateHash := hashParts("b0la-object-template-v1", template)
	objectHash := hashParts("b0la-object-identity-v1", identity)
	return ObjectBinding{
		Hash:         hashParts("b0la-object-binding-v1", templateHash, objectHash),
		TemplateHash: templateHash,
		ObjectHash:   objectHash,
	}, nil
}

// hashParts is a domain-separated, length-prefixed
// SHA-256 so part boundaries can never be ambiguous
// ("ab"+"c" != "a"+"bc").
func hashParts(parts ...string) string {
	h := sha256.New()
	for _, p := range parts {
		fmt.Fprintf(h, "%d:", len(p))
		h.Write([]byte(p))
		h.Write([]byte{0})
	}
	return hex.EncodeToString(h.Sum(nil))
}

// canonicalObjectURL renders the (template, identity)
// pair BindObjectURL hashes. The template carries the
// route shape (scheme, host, path with ID-shaped
// segments collapsed to {id}, bound query keys); the
// identity carries the object-specific values (the ID
// segment values in position order, bound query
// key=value pairs, the fragment). A slug segment is not
// ID-shaped, so it stays in the template verbatim — it
// still binds exactly, it just names the mismatch as a
// template difference.
func canonicalObjectURL(rawURL string) (string, string, error) {
	if rawURL == "" {
		return "", "", errors.New("object URL is empty")
	}
	if len(rawURL) > maxBoundURLLen {
		return "", "", errors.New("object URL exceeds the binding length cap")
	}
	for i := 0; i < len(rawURL); i++ {
		if rawURL[i] <= ' ' || rawURL[i] == 0x7f {
			return "", "", errors.New("object URL contains whitespace or control bytes")
		}
	}
	if strings.Contains(rawURL, "\\") {
		return "", "", errors.New("object URL contains a backslash")
	}
	u, err := url.Parse(rawURL)
	if err != nil {
		return "", "", errors.New("object URL does not parse")
	}
	scheme := strings.ToLower(u.Scheme)
	if scheme != "http" && scheme != "https" {
		return "", "", errors.New("object URL scheme is not http or https")
	}
	if u.Opaque != "" || !strings.HasPrefix(rawURL[len(u.Scheme):], "://") {
		return "", "", errors.New("object URL is not in authority form")
	}
	if u.User != nil {
		return "", "", errors.New("object URL carries userinfo")
	}
	host, err := canonicalHost(u, scheme)
	if err != nil {
		return "", "", err
	}

	segments, ids, err := canonicalPath(u.EscapedPath())
	if err != nil {
		return "", "", err
	}
	queryTemplate, queryIdentity, err := canonicalQuery(u.RawQuery)
	if err != nil {
		return "", "", err
	}

	var template strings.Builder
	template.WriteString(scheme)
	template.WriteString("://")
	template.WriteString(host)
	template.WriteString(segments)
	if queryTemplate != "" {
		template.WriteString("?")
		template.WriteString(queryTemplate)
	}
	identityParts := ids
	identityParts = append(identityParts, queryIdentity...)
	if strings.Contains(rawURL, "#") {
		// Fragment presence binds even when empty; the
		// fragment itself is identity, never template.
		frag, err := normalisePercent(u.EscapedFragment())
		if err != nil {
			return "", "", errors.New("object URL fragment has an invalid percent escape")
		}
		template.WriteString("#{}")
		identityParts = append(identityParts, "fragment="+frag)
	}
	// Length-prefix each identity part: a query value
	// may itself contain any separator byte (%00), and
	// part boundaries must stay unambiguous.
	var identity strings.Builder
	for _, part := range identityParts {
		fmt.Fprintf(&identity, "%d:%s;", len(part), part)
	}
	return template.String(), identity.String(), nil
}

// canonicalHost lowercases the host and folds a default
// port away. Everything else about the host binds
// exactly as spelled (trailing dot, punycode vs unicode,
// abbreviated IPs): folding any of those is a guess
// about server behaviour.
func canonicalHost(u *url.URL, scheme string) (string, error) {
	hostname := u.Hostname()
	if hostname == "" {
		return "", errors.New("object URL has no host")
	}
	isIPLiteral := strings.Contains(hostname, ":")
	if isIPLiteral {
		// IPv6 literal: hex case folds, nothing else.
		for i := 0; i < len(hostname); i++ {
			c := hostname[i]
			if !(isAlnumByte(c) || c == ':' || c == '.') {
				return "", errors.New("object URL host is invalid")
			}
		}
		hostname = "[" + strings.ToLower(hostname) + "]"
	} else {
		if strings.Contains(hostname, "%") {
			return "", errors.New("object URL host is invalid")
		}
		labels := strings.Split(hostname, ".")
		for i, label := range labels {
			if label == "" && i != len(labels)-1 {
				return "", errors.New("object URL host is invalid")
			}
			for j := 0; j < len(label); j++ {
				c := label[j]
				// Non-ASCII bytes are kept verbatim: a
				// unicode host binds as spelled and
				// never folds to its punycode form.
				if !(isAlnumByte(c) || c == '-' || c == '_' || c >= 0x80) {
					return "", errors.New("object URL host is invalid")
				}
			}
		}
		hostname = strings.ToLower(hostname)
	}
	port := u.Port()
	if port == "" {
		if strings.HasSuffix(u.Host, ":") {
			return "", errors.New("object URL port is invalid")
		}
		return hostname, nil
	}
	n, err := strconv.Atoi(port)
	if err != nil || n < 1 || n > 65535 {
		return "", errors.New("object URL port is invalid")
	}
	if (scheme == "http" && n == 80) || (scheme == "https" && n == 443) {
		return hostname, nil
	}
	return hostname + ":" + strconv.Itoa(n), nil
}

// canonicalPath renders the templated path and the
// position-tagged ID values inside it. Trailing slashes
// fold; internal empty segments and dot segments are
// kept literally.
func canonicalPath(escapedPath string) (string, []string, error) {
	if escapedPath == "" {
		escapedPath = "/"
	}
	raw := strings.Split(escapedPath, "/")
	// raw[0] is "" before the leading slash.
	parts := raw[1:]
	for len(parts) > 0 && parts[len(parts)-1] == "" {
		parts = parts[:len(parts)-1]
	}
	var ids []string
	rendered := make([]string, len(parts))
	for i, part := range parts {
		seg, err := normalisePercent(part)
		if err != nil {
			return "", nil, errors.New("object URL path has an invalid percent escape")
		}
		seg = stripJSessionID(seg)
		base, matrix := seg, ""
		if j := strings.Index(seg, ";"); j >= 0 {
			base, matrix = seg[:j], seg[j:]
		}
		if id, ext, ok := idSegment(base); ok {
			rendered[i] = "{id}" + ext + matrix
			ids = append(ids, fmt.Sprintf("path[%d]=%s", i, id))
		} else {
			rendered[i] = seg
		}
	}
	return "/" + strings.Join(rendered, "/"), ids, nil
}

// stripJSessionID drops a ;jsessionid=... matrix
// parameter (a session identifier, not object identity)
// and keeps every other matrix parameter binding.
func stripJSessionID(seg string) string {
	if !strings.Contains(seg, ";") {
		return seg
	}
	parts := strings.Split(seg, ";")
	kept := parts[:1]
	for _, p := range parts[1:] {
		name := p
		if j := strings.Index(p, "="); j >= 0 {
			name = p[:j]
		}
		if strings.EqualFold(name, "jsessionid") {
			continue
		}
		kept = append(kept, p)
	}
	return strings.Join(kept, ";")
}

// idSegment reports whether a path segment (or its stem
// before a short file extension) is ID-shaped, returning
// the canonical ID value: numeric verbatim (leading
// zeros bind), UUID/hex/ULID case-folded. Anything else
// is a slug and binds through the template.
func idSegment(seg string) (id, ext string, ok bool) {
	if v, ok := idValue(seg); ok {
		return v, "", true
	}
	if dot := strings.LastIndex(seg, "."); dot > 0 {
		stem, suffix := seg[:dot], seg[dot:]
		if len(suffix) >= 2 && len(suffix) <= 11 {
			extOK := true
			for i := 1; i < len(suffix); i++ {
				if !isAlnumByte(suffix[i]) {
					extOK = false
				}
			}
			if extOK {
				if v, ok := idValue(stem); ok {
					return v, suffix, true
				}
			}
		}
	}
	return "", "", false
}

func idValue(seg string) (string, bool) {
	switch {
	case seg == "":
		return "", false
	case isAllDigits(seg):
		return seg, true
	case isUUID(seg):
		return strings.ToLower(seg), true
	case isHexID(seg):
		return strings.ToLower(seg), true
	case isULID(seg):
		return strings.ToUpper(seg), true
	}
	return "", false
}

func isAllDigits(s string) bool {
	for i := 0; i < len(s); i++ {
		if s[i] < '0' || s[i] > '9' {
			return false
		}
	}
	return len(s) > 0
}

func isUUID(s string) bool {
	if len(s) != 36 {
		return false
	}
	for i := 0; i < len(s); i++ {
		switch i {
		case 8, 13, 18, 23:
			if s[i] != '-' {
				return false
			}
		default:
			if !isHexByte(s[i]) {
				return false
			}
		}
	}
	return true
}

// isHexID covers the hex ID lengths APIs actually mint:
// Mongo ObjectId (24), MD5/UUID-without-dashes (32),
// SHA-1 (40), SHA-256 (64). Other hex lengths are slugs.
func isHexID(s string) bool {
	switch len(s) {
	case 24, 32, 40, 64:
	default:
		return false
	}
	for i := 0; i < len(s); i++ {
		if !isHexByte(s[i]) {
			return false
		}
	}
	return true
}

// isULID: 26 Crockford-base32 characters (no I, L, O, U).
func isULID(s string) bool {
	if len(s) != 26 {
		return false
	}
	for i := 0; i < len(s); i++ {
		c := s[i]
		if 'a' <= c && c <= 'z' {
			c -= 'a' - 'A'
		}
		if !(('0' <= c && c <= '9') ||
			('A' <= c && c <= 'H') || c == 'J' || c == 'K' ||
			c == 'M' || c == 'N' || ('P' <= c && c <= 'T') ||
			('V' <= c && c <= 'Z')) {
			return false
		}
	}
	return true
}

func isHexByte(c byte) bool {
	return '0' <= c && c <= '9' || 'a' <= c && c <= 'f' || 'A' <= c && c <= 'F'
}

// normalisePercent decodes percent-encoded unreserved
// bytes and uppercases the hex of every escape it
// keeps. A reserved byte (%2F, %3F, ...) stays encoded:
// decoding it could invent a separator the server never
// saw. An invalid escape is an error, not a guess.
func normalisePercent(s string) (string, error) {
	if !strings.Contains(s, "%") {
		return s, nil
	}
	var b strings.Builder
	b.Grow(len(s))
	for i := 0; i < len(s); i++ {
		if s[i] != '%' {
			b.WriteByte(s[i])
			continue
		}
		if i+2 >= len(s) || !isHexByte(s[i+1]) || !isHexByte(s[i+2]) {
			return "", errors.New("invalid percent escape")
		}
		n, _ := strconv.ParseUint(s[i+1:i+3], 16, 8)
		if isUnreservedByte(byte(n)) {
			b.WriteByte(byte(n))
		} else {
			b.WriteByte('%')
			b.WriteString(strings.ToUpper(s[i+1 : i+3]))
		}
		i += 2
	}
	return b.String(), nil
}

func isUnreservedByte(c byte) bool {
	return isAlnumByte(c) || c == '-' || c == '.' || c == '_' || c == '~'
}

// canonicalQuery splits the raw query into its template
// (sorted bound keys) and identity (sorted bound
// key=value pairs, duplicates preserved). Tracking,
// session and credential parameters are dropped from
// both; every other parameter binds. Splitting is
// manual: url.Values would lose duplicate order,
// the "?id" vs "?id=" distinction, and reject ';'.
func canonicalQuery(rawQuery string) (string, []string, error) {
	if rawQuery == "" {
		return "", nil, nil
	}
	type pair struct {
		key, value string
		hasEq      bool
	}
	var bound []pair
	for _, field := range strings.Split(rawQuery, "&") {
		if field == "" {
			// A stray "&&" or trailing "&" names no
			// parameter; it cannot name a different
			// object either.
			continue
		}
		keyRaw, valueRaw, hasEq := field, "", false
		if j := strings.Index(field, "="); j >= 0 {
			keyRaw, valueRaw, hasEq = field[:j], field[j+1:], true
		}
		key, err := url.QueryUnescape(keyRaw)
		if err != nil {
			return "", nil, errors.New("object URL query has an invalid percent escape")
		}
		value, err := url.QueryUnescape(valueRaw)
		if err != nil {
			return "", nil, errors.New("object URL query has an invalid percent escape")
		}
		if isNonBindingParam(key) {
			continue
		}
		bound = append(bound, pair{key, value, hasEq})
	}
	sort.Slice(bound, func(i, j int) bool {
		if bound[i].key != bound[j].key {
			return bound[i].key < bound[j].key
		}
		if bound[i].hasEq != bound[j].hasEq {
			return !bound[i].hasEq
		}
		return bound[i].value < bound[j].value
	})
	var templateParts, identity []string
	for _, p := range bound {
		placeholder := "{}"
		if isObjectIDParam(p.key) {
			placeholder = "{id}"
		}
		templateParts = append(templateParts, p.key+"="+placeholder)
		entry := "query:" + p.key
		if p.hasEq {
			entry += "=" + p.value
		}
		identity = append(identity, entry)
	}
	return strings.Join(templateParts, "&"), identity, nil
}

// isObjectIDParam names the query parameters that
// plainly carry an object identity. It only chooses the
// template placeholder — every non-tracking parameter
// binds either way — so a miss here costs diagnostics,
// never safety.
func isObjectIDParam(key string) bool {
	lower := strings.ToLower(key)
	switch lower {
	case "id", "uuid", "guid", "pk", "objectid", "object_id", "object-id":
		return true
	}
	return strings.HasSuffix(lower, "_id") ||
		strings.HasSuffix(lower, "-id") ||
		strings.HasSuffix(lower, ".id")
}

// isNonBindingParam reports whether a query parameter
// cannot identify the object: analytics tracking, a
// session identifier, or a credential/signature. The
// lists are exact names plus a few unambiguous prefixes
// (utm_, x-amz-, x-goog-); anything unlisted binds.
// Notably "token", "key" and "ref" DO bind: a share
// token or a ref can name the object, and guessing
// otherwise could reproduce across objects.
func isNonBindingParam(key string) bool {
	lower := strings.ToLower(key)
	for _, prefix := range []string{"utm_", "mtm_", "x-amz-", "x-goog-"} {
		if strings.HasPrefix(lower, prefix) {
			return true
		}
	}
	switch lower {
	// Tracking / campaign click IDs.
	case "fbclid", "gclid", "dclid", "gbraid", "wbraid",
		"msclkid", "mc_cid", "mc_eid", "_ga", "_gl",
		"_hsenc", "_hsmi", "igshid", "yclid", "twclid",
		"ttclid", "li_fat_id", "vero_id", "wickedid",
		"oly_anon_id", "oly_enc_id", "rb_clickid",
		"s_cid", "ef_id", "epik", "__s", "hsa_acc",
		"hsa_cam", "hsa_grp", "hsa_ad", "hsa_src",
		"hsa_tgt", "hsa_kw", "hsa_mt", "hsa_net", "hsa_ver":
		return true
	// Session identifiers.
	case "jsessionid", "phpsessid", "sessionid",
		"session_id", "asp.net_sessionid", "cfid",
		"cftoken", "connect.sid":
		return true
	// Credentials and request signatures: not object
	// identity, and never hashed into evidence. The
	// camelCase/joined spellings mirror
	// isGraphQLCredentialKey (review 2026-12-28: a
	// rotating ?accessToken= broke the binding and was
	// hashed into evidence, while ?access_token= was
	// dropped).
	case "api_key", "apikey", "x-api-key", "x_api_key",
		"access_token", "accesstoken", "access-token",
		"auth_token", "authtoken", "auth-token",
		"refresh_token", "refreshtoken",
		"id_token", "idtoken",
		"client_secret", "clientsecret",
		"private_key", "privatekey",
		"auth", "authorization", "cookie",
		"signature", "sig", "password", "passwd", "pwd",
		"secret", "awsaccesskeyid":
		return true
	}
	// An id-prefixed secret/password (idSecret) names an
	// identity by its secret, like secretId: it binds.
	// clientSecret / userPassword stay credentials.
	if len(key) > 2 && key[:2] == "id" && key[2] >= 'A' && key[2] <= 'Z' {
		return false
	}
	return strings.HasSuffix(lower, "password") ||
		strings.HasSuffix(lower, "secret")
}
