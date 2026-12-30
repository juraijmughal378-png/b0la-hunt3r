package oracle

// Function (BFLA) binding for the second clean run
// (week4 oracle audit gap, 2026-12-24).
//
// ConfirmTwice binds owner, accessed-as, class, rule,
// field, field-path and marker hash — but for a
// function-level finding it binds neither the HTTP
// method nor the function URL the two runs actually
// invoked. Run 1 could confirm GET /admin/users and
// run 2 DELETE /admin/users/2 (or GET /account/users)
// and, proof field matching, the pair still reproduced:
// two different privileged functions (or a privileged
// and an unprivileged route) masquerading as one
// reproduced finding. ConfirmTwiceFunction closes that:
// on top of ConfirmTwice it requires both runs to bind
// the SAME method and the SAME function URL, and, for
// markerless private-value proofs, the same proof value.
//
// Function identity vs object identity: a BFLA finding
// is about a function (method + route template), and
// /admin/users/1/delete vs /admin/users/2/delete IS the
// same privileged function acting on a different object.
// Binding only template+method would therefore be
// arguably correct for BFLA. This implementation is
// deliberately more conservative: it requires the FULL
// binding (method + template + object identity) to
// match, exactly as ConfirmTwiceBound does for objects.
// A different object ID under the same admin route
// downgrades to INCONCLUSIVE, never CONFIRMED: the two
// runs may differ in object-specific authorisation,
// state effect or proof, and "same function, different
// object" is a claim the caller can re-prove by
// re-running on one object, whereas a false reproduction
// cannot be un-reported. The template half is still
// exposed separately (BoundOutcome.Binding.TemplateHash,
// which here hashes method+route template) so a mismatch
// can be named — different method, different route
// template, or same function template on a different
// object — without revealing any of them. A future
// template-only mode would need its own explicit opt-in;
// it is not the default and does not exist here.
//
// URL normalisation is BindObjectURL's, unchanged
// (scheme/host case, default port and trailing slashes
// fold; path case, non-default port, scheme, host
// spelling and every non-tracking query parameter bind;
// userinfo, relative/opaque/non-http(s) URLs are refused
// outright). One addition, for the fresh second run:
// internal/bfla runs its second leg under
// replay.ReplayFresh for non-destructive probes, which
// adds exactly one query parameter,
// b0la_cache_buster=<unix-nanos>-<sequence>, so a shared
// cache cannot manufacture both runs. That parameter —
// only that name (case-insensitive, percent-decoded,
// array spelling included) and only with the generated
// digits-digits value shape — is stripped before
// binding, but only from the second run and only when
// the first run carries no such parameter. A
// b0la_cache_buster already present on the first run is
// recorded operator data, not a minted buster: a server
// may select the object or function by it, and
// ReplayFresh replacing it on the second leg is a real
// parameter change that must mismatch, not be erased
// from both bindings (review 2026-12-24). When both
// runs carry the identical recorded parameter it binds
// literally and still matches. Nothing else is stripped
// as a "cache-buster": cb/ts/_/random and friends bind
// like any other parameter, because a server may key
// real behaviour on them and this package cannot know.
// A b0la_cache_buster with a non-generated value also
// binds (it was not minted by ReplayFresh).
//
// Nothing raw is stored or reported: method is reported
// only in its normalised known form, and the function
// URL and proof value exist in outputs only as SHA-256
// hashes. They never enter a Decision reason or error.

import (
	"errors"
	"fmt"
	"net/url"
	"strings"
)

// Rules for a function-bound-confirmation failure. A
// disagreement on method or function binding is
// INCONCLUSIVE with one of these named rules — never
// CONFIRMED, never silently folded into a generic
// mismatch. Proof-value failures keep bound.go's
// RuleProofValueMismatch / RuleProofValueUnbound.
const (
	RuleFunctionBindingMismatch = "function_binding_mismatch"
	RuleFunctionBindingUnbound  = "function_binding_unbound"
)

// FunctionBoundRun is one BFLA run offered for bound
// confirmation: the oracle Decision (ClassFunctionLevel)
// plus the HTTP method and function URL that run
// actually invoked. ProofValue is the raw private proof
// value that decided a markerless confirmation (hashed
// immediately, never stored in any output);
// ProofValueHash is the same binding pre-hashed with
// ProofValueHash, for callers that retained only the
// hash. Supplying both is allowed only when they agree.
type FunctionBoundRun struct {
	Decision       Decision
	Method         string
	FunctionURL    string
	ProofValue     string
	ProofValueHash string
	// RequestBodyHash binds the request body
	// (2026-12-25 lane A), mirroring BoundRun: a POST
	// function carries its target object in the body
	// (POST /admin/delete {"id":1} vs {"id":2} is the
	// same method+URL acting on a different object).
	// Required on both runs for body-carrying methods
	// (POST, PUT, PATCH, QUERY — wave 9; an empty body
	// hashes as RequestBodyHash("")), because omitting
	// it on both runs was exactly the swapped-body
	// reproduction this field exists to close. For
	// other methods it stays optional, but supplied on
	// either run, both runs must supply and agree, or
	// the pair downgrades. Callers whose body carries a
	// fresh templated canary per leg hash the
	// placeholder-folded body, as they already fold the
	// URL. The raw body never enters any output.
	RequestBodyHash string
}

// ConfirmTwiceFunction is ConfirmTwice plus method,
// function-URL and proof binding for function-level
// (BFLA) findings. The pair must first reproduce under
// ConfirmTwice exactly as before; only a reportable pair
// is then checked for binding, and a binding failure
// downgrades it to INCONCLUSIVE (Reportable false,
// Reproductions 1) with a named rule:
//
//   - a reportable pair that is not ClassFunctionLevel:
//     RuleFunctionBindingUnbound (this binder attests
//     functions, not objects; use ConfirmTwiceBound);
//   - either run's method missing, not a token, or not a
//     known HTTP method, or its function URL missing or
//     unbindable: RuleFunctionBindingUnbound;
//   - the normalised methods differ, or the function
//     bindings differ (route template and/or object
//     identity under it): RuleFunctionBindingMismatch;
//   - a markerless private-value proof (or a proof value
//     supplied on either run) missing on a run,
//     malformed, or disagreeing with the Decision's own
//     marker hash: RuleProofValueUnbound /
//     RuleProofValueMismatch, mirroring ConfirmTwiceBound.
//
// On a reportable outcome, BoundOutcome.Binding carries
// the function binding in ObjectBinding's shape: Hash
// over method + full URL binding, TemplateHash over
// method + route template, ObjectHash the object
// identity under the template. Binding and
// ProofValueHash are set only on a reportable outcome: a
// non-reportable pair attests nothing.
func ConfirmTwiceFunction(first, second FunctionBoundRun) BoundOutcome {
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

	if combined.Class != ClassFunctionLevel {
		return downgrade(RuleFunctionBindingUnbound,
			"confirmed twice but the finding is not function-level; function binding does not attest it, not reportable")
	}

	// The cache-buster strip is second-run only, and
	// only when the first run carries no buster-shaped
	// parameter: a recorded buster on the first run is
	// operator data the fresh leg replaced, which is a
	// changed parameter, not a minted buster to erase
	// from both sides.
	stripSecond := !hasFunctionCacheBuster(first.FunctionURL)
	firstBinding, firstMethod, err := bindFunctionRunMode(first, false)
	if err != nil {
		return downgrade(RuleFunctionBindingUnbound,
			"confirmed twice but the first run's function cannot be bound ("+err.Error()+"); not reportable")
	}
	secondBinding, secondMethod, err := bindFunctionRunMode(second, stripSecond)
	if err != nil {
		return downgrade(RuleFunctionBindingUnbound,
			"confirmed twice but the second run's function cannot be bound ("+err.Error()+"); not reportable")
	}
	if firstMethod != secondMethod {
		return downgrade(RuleFunctionBindingMismatch, fmt.Sprintf(
			"confirmed twice but not on the same function (HTTP method differs: %s vs %s); not reportable",
			firstMethod, secondMethod))
	}
	if firstBinding.Hash != secondBinding.Hash {
		what := "object identity under the same function template"
		switch {
		case firstBinding.TemplateHash != secondBinding.TemplateHash &&
			firstBinding.ObjectHash != secondBinding.ObjectHash:
			what = "route template and object identity"
		case firstBinding.TemplateHash != secondBinding.TemplateHash:
			what = "route template"
		}
		return downgrade(RuleFunctionBindingMismatch, fmt.Sprintf(
			"confirmed twice but not on the same function (%s differs: function binding sha256 %s vs %s); not reportable",
			what, boundShortHash(firstBinding.Hash), boundShortHash(secondBinding.Hash)))
	}

	// Request-body binding: supplied on either run,
	// both runs must supply and agree. A swapped body
	// object is a different target, not a reproduction.
	// For body-carrying methods the hash is mandatory
	// on both runs (wave 9): omitting it twice left the
	// body target entirely unbound.
	bodySupplied := strings.TrimSpace(first.RequestBodyHash) != "" ||
		strings.TrimSpace(second.RequestBodyHash) != ""
	switch firstMethod {
	case "POST", "PUT", "PATCH", "QUERY":
		if !bodySupplied {
			return downgrade(RuleRequestBindingUnbound, fmt.Sprintf(
				"confirmed twice but the %s request body is not bound by hash on either run (the body can name the target object); not reportable",
				firstMethod))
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
				"confirmed twice but not on the same function (request body differs: body sha256 %s vs %s); not reportable",
				boundShortHash(firstBody), boundShortHash(secondBody)))
		}
	}

	firstProof, proofErr := resolveProofHash(BoundRun{
		ProofValue: first.ProofValue, ProofValueHash: first.ProofValueHash,
	})
	if proofErr != "" {
		return downgrade(RuleProofValueUnbound,
			"confirmed twice but the first run's proof value cannot be bound ("+proofErr+"); not reportable")
	}
	secondProof, proofErr := resolveProofHash(BoundRun{
		ProofValue: second.ProofValue, ProofValueHash: second.ProofValueHash,
	})
	if proofErr != "" {
		return downgrade(RuleProofValueUnbound,
			"confirmed twice but the second run's proof value cannot be bound ("+proofErr+"); not reportable")
	}
	// A markerless confirmation (BFLA private proof:
	// Field set, no MarkerHash) was bound by
	// ConfirmTwice on field name alone; the proof-value
	// hash is mandatory on both runs. A proof volunteered
	// on a marker-bound run binds too.
	proofRequired := combined.MarkerHash == "" ||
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
	if combined.MarkerHash != "" && proofRequired {
		// The supplied proof must be the value that
		// actually decided each run: bfla records
		// sha256(proof) in MarkerHash for canary/state
		// proofs. A different supplied value binds some
		// other proof, not this one.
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
		"; function binding matched (%s, function binding sha256 %s)",
		firstMethod, boundShortHash(firstBinding.Hash))
	if bodySupplied {
		combined.Reason += fmt.Sprintf(
			", request-body binding matched (body sha256 %s)",
			boundShortHash(strings.ToLower(strings.TrimSpace(first.RequestBodyHash))))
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

// bindFunctionRun canonicalises one run's method and
// function URL into its hash-only binding, returning
// the normalised method alongside, with the
// cache-buster strip applied. Errors never echo the
// method or URL as supplied.
func bindFunctionRun(run FunctionBoundRun) (ObjectBinding, string, error) {
	return bindFunctionRunMode(run, true)
}

// bindFunctionRunMode is bindFunctionRun with the
// cache-buster strip switchable: ConfirmTwiceFunction
// strips only a second run whose first run carried no
// buster-shaped parameter (see the package comment).
func bindFunctionRunMode(run FunctionBoundRun, stripBuster bool) (ObjectBinding, string, error) {
	method, err := normaliseFunctionMethod(run.Method)
	if err != nil {
		return ObjectBinding{}, "", err
	}
	rawURL := run.FunctionURL
	if stripBuster {
		rawURL = stripFunctionCacheBuster(rawURL)
	}
	obj, err := BindObjectURL(rawURL)
	if err != nil {
		// BindObjectURL's errors name the object URL;
		// restate for the function URL without echoing it.
		return ObjectBinding{}, "", errors.New(
			strings.Replace(err.Error(), "object URL", "function URL", 1))
	}
	return ObjectBinding{
		Hash:         hashParts("b0la-function-binding-v1", method, obj.Hash),
		TemplateHash: hashParts("b0la-function-template-v1", method, obj.TemplateHash),
		ObjectHash:   obj.ObjectHash,
	}, method, nil
}

// functionKnownMethods is the closed set of methods a
// function binding will attest: the standard HTTP
// methods plus QUERY (safe, body-carrying; the replay
// engine already treats it as non-destructive). A custom
// or extension method is unbound, not guessed at: two
// runs of an unrecognised verb cannot be shown to be
// the same function by this package.
var functionKnownMethods = map[string]bool{
	"GET": true, "HEAD": true, "POST": true, "PUT": true,
	"PATCH": true, "DELETE": true, "OPTIONS": true,
	"TRACE": true, "CONNECT": true, "QUERY": true,
}

// normaliseFunctionMethod case-normalises a method
// (surrounding whitespace trimmed, upper-cased) and
// requires a known, non-empty token. HTTP methods are
// case-sensitive on the wire, but a recorded "get" and
// a replayed "GET" are the same function in every
// client this tool drives; the fold is documented here
// rather than assumed. Anything else — empty, embedded
// whitespace/control bytes, non-token characters, an
// unknown verb — is unbound.
func normaliseFunctionMethod(raw string) (string, error) {
	method := strings.ToUpper(strings.TrimSpace(raw))
	if method == "" {
		return "", errors.New("HTTP method is missing")
	}
	for i := 0; i < len(method); i++ {
		if !isFunctionTokenByte(method[i]) {
			return "", errors.New("HTTP method is not a valid token")
		}
	}
	if !functionKnownMethods[method] {
		return "", errors.New("HTTP method is not a known HTTP method")
	}
	return method, nil
}

// isFunctionTokenByte is RFC 9110 tchar.
func isFunctionTokenByte(c byte) bool {
	if isAlnumByte(c) {
		return true
	}
	switch c {
	case '!', '#', '$', '%', '&', '\'', '*', '+', '-', '.',
		'^', '_', '`', '|', '~':
		return true
	}
	return false
}

// stripFunctionCacheBuster removes the one documented
// cache-buster ReplayFresh mints —
// b0la_cache_buster=<digits>-<digits> in the query —
// and nothing else. The rest of the URL is preserved
// byte-for-byte so BindObjectURL's refusals (userinfo,
// backslash, invalid escapes, ...) still apply to
// exactly what was supplied. A buster-shaped parameter
// in the fragment is not touched: ReplayFresh inserts
// before the fragment, and a fragment names SPA routes.
func stripFunctionCacheBuster(rawURL string) string {
	base, fragment := rawURL, ""
	if i := strings.IndexByte(base, '#'); i >= 0 {
		base, fragment = base[:i], base[i:]
	}
	q := strings.IndexByte(base, '?')
	if q < 0 {
		return rawURL
	}
	fields := strings.Split(base[q+1:], "&")
	// ReplayFresh mints exactly one buster. Two or more
	// buster-shaped fields were not minted as a set —
	// a server may select on the extra one — so they
	// bind literally instead of all being erased
	// (2026-12-25 lane A).
	busters := 0
	for _, field := range fields {
		if isFunctionCacheBusterField(field) {
			busters++
		}
	}
	if busters != 1 {
		return rawURL
	}
	kept := fields[:0]
	for _, field := range fields {
		if isFunctionCacheBusterField(field) {
			continue
		}
		kept = append(kept, field)
	}
	if len(kept) == 0 {
		return base[:q] + fragment
	}
	return base[:q+1] + strings.Join(kept, "&") + fragment
}

// hasFunctionCacheBuster reports whether the URL's
// query carries a buster-shaped field (the same shape
// stripFunctionCacheBuster removes). A buster in the
// fragment does not count: ReplayFresh inserts before
// the fragment, and the fragment binds on both runs.
func hasFunctionCacheBuster(rawURL string) bool {
	base := rawURL
	if i := strings.IndexByte(base, '#'); i >= 0 {
		base = base[:i]
	}
	q := strings.IndexByte(base, '?')
	if q < 0 {
		return false
	}
	for _, field := range strings.Split(base[q+1:], "&") {
		if isFunctionCacheBusterField(field) {
			return true
		}
	}
	return false
}

// isFunctionCacheBusterField reports whether one raw
// query field is the ReplayFresh buster: the name
// b0la_cache_buster (any case, percent-decoded, array
// spelling b0la_cache_buster[...] included, as
// replaceCacheBuster in internal/replay recognises) and
// a value of the generated shape <digits>-<digits>
// (unix-nanos and a sequence number). A bare flag, an
// empty value or any other value was not minted by
// ReplayFresh and binds like any other parameter.
func isFunctionCacheBusterField(field string) bool {
	keyRaw, valueRaw, hasEq := field, "", false
	if j := strings.Index(field, "="); j >= 0 {
		keyRaw, valueRaw, hasEq = field[:j], field[j+1:], true
	}
	if !hasEq {
		return false
	}
	key, err := url.QueryUnescape(keyRaw)
	if err != nil {
		return false
	}
	key = strings.ToLower(key)
	if key != "b0la_cache_buster" &&
		!(strings.HasPrefix(key, "b0la_cache_buster[") &&
			strings.HasSuffix(key, "]")) {
		return false
	}
	value, err := url.QueryUnescape(valueRaw)
	if err != nil {
		return false
	}
	dash := strings.IndexByte(value, '-')
	if dash <= 0 || dash == len(value)-1 {
		return false
	}
	return isAllDigits(value[:dash]) && isAllDigits(value[dash+1:])
}
