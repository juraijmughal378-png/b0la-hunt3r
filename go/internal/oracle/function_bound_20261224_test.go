package oracle

import (
	"strings"
	"testing"
)

// BFLA function binding (2026-12-24): ConfirmTwice alone
// binds neither method nor function URL, so two runs of
// different privileged functions could reproduce each
// other on proof field alone. These tests pin the
// conservative contract: method + full URL binding
// (template AND object identity) + proof value must all
// match, or the pair downgrades INCONCLUSIVE.

// functionBoundPrivateDecision is the markerless BFLA
// private-proof shape internal/bfla's JudgeRun produces:
// ClassFunctionLevel, function_privileged_proof, field
// expected_value, no marker hash.
func functionBoundPrivateDecision() Decision {
	return Decision{
		Verdict: Confirmed, Rule: "function_privileged_proof",
		Class: ClassFunctionLevel, OwnerLabel: "admin",
		AccessedAs: "low", Field: "expected_value",
		Reason: "low (low-privilege) received the privileged proof value",
	}
}

// functionBoundMarkerDecision is the canary/state shape:
// marker hash set, no field.
func functionBoundMarkerDecision() Decision {
	d := functionBoundPrivateDecision()
	d.Field = ""
	d.MarkerHash = strings.Repeat("b", 64)
	return d
}

const functionBoundProof = "admin-only-proof-value-7f3a"

func functionBoundRun(method, rawURL string) FunctionBoundRun {
	return FunctionBoundRun{
		Decision:    functionBoundPrivateDecision(),
		Method:      method,
		FunctionURL: rawURL,
		ProofValue:  functionBoundProof,
	}
}

func TestConfirmTwiceFunctionReportable(t *testing.T) {
	// Same function under harmless respellings: method
	// case, host case, default port, trailing slash, and
	// the ReplayFresh cache-buster on the second run.
	out := ConfirmTwiceFunction(
		functionBoundRun("get", "https://example.com/admin/users"),
		functionBoundRun("GET",
			"HTTPS://EXAMPLE.COM:443/admin/users/?b0la_cache_buster=1735000000000000000-2"),
	)
	if !out.Decision.Reportable || out.Decision.Verdict != Confirmed ||
		out.Decision.Reproductions != 2 {
		t.Fatalf("same-function pair not reportable: %+v", out.Decision)
	}
	if out.Binding.Hash == "" || out.Binding.TemplateHash == "" ||
		out.Binding.ObjectHash == "" ||
		out.ProofValueHash != ProofValueHash(functionBoundProof) {
		t.Errorf("reportable outcome missing binding/proof hash: %+v", out)
	}
	// Raw URL and proof never enter the reason.
	for _, raw := range []string{"example.com", "/admin/", functionBoundProof} {
		if strings.Contains(out.Decision.Reason, raw) {
			t.Errorf("reason leaks %q: %q", raw, out.Decision.Reason)
		}
	}

	// Marker-bound proof with no volunteered proof value:
	// the marker hash already binds the pair.
	marker := functionBoundMarkerDecision()
	out = ConfirmTwiceFunction(
		FunctionBoundRun{Decision: marker, Method: "DELETE",
			FunctionURL: "https://example.com/admin/users/2"},
		FunctionBoundRun{Decision: marker, Method: "delete",
			FunctionURL: "https://example.com/admin/users/2/"},
	)
	if !out.Decision.Reportable || out.ProofValueHash != "" {
		t.Fatalf("marker-bound same-function pair not reportable: %+v", out)
	}

	// Pre-hashed proof form binds the private proof.
	d := functionBoundPrivateDecision()
	out = ConfirmTwiceFunction(
		FunctionBoundRun{Decision: d, Method: "POST",
			FunctionURL:     "https://example.com/admin/promote",
			RequestBodyHash: RequestBodyHash(`{"id":2}`),
			ProofValueHash:  strings.ToUpper(ProofValueHash(functionBoundProof))},
		FunctionBoundRun{Decision: d, Method: "POST",
			FunctionURL:     "https://example.com/admin/promote",
			RequestBodyHash: RequestBodyHash(`{"id":2}`),
			ProofValue:      functionBoundProof},
	)
	if !out.Decision.Reportable {
		t.Fatalf("pre-hashed proof pair not reportable: %+v", out.Decision)
	}
}

func TestConfirmTwiceFunctionBindingMismatch(t *testing.T) {
	for _, tc := range []struct {
		name        string
		first       FunctionBoundRun
		second      FunctionBoundRun
		wantInReasn string
	}{
		{"method swap read vs delete",
			functionBoundRun("GET", "https://example.com/admin/users/2"),
			functionBoundRun("DELETE", "https://example.com/admin/users/2"),
			"HTTP method differs: GET vs DELETE"},
		{"admin route vs user route",
			functionBoundRun("GET", "https://example.com/admin/users"),
			functionBoundRun("GET", "https://example.com/account/users"),
			"route template"},
		// Conservative decision: same template+method,
		// different object ID, is NOT a reproduction.
		{"different object id under same admin route",
			functionBoundRun("DELETE", "https://example.com/admin/users/1/delete"),
			functionBoundRun("DELETE", "https://example.com/admin/users/2/delete"),
			"object identity under the same function template"},
		{"different host",
			functionBoundRun("GET", "https://example.com/admin/users"),
			functionBoundRun("GET", "https://other.example.com/admin/users"),
			"route template"},
		{"non-default port",
			functionBoundRun("GET", "https://example.com/admin/users"),
			functionBoundRun("GET", "https://example.com:8443/admin/users"),
			"route template"},
		{"path case",
			functionBoundRun("GET", "https://example.com/Admin/users"),
			functionBoundRun("GET", "https://example.com/admin/users"),
			"route template"},
		// Only the documented ReplayFresh buster is
		// stripped; any other cache-buster-shaped
		// parameter binds.
		{"undocumented cache-buster parameter binds",
			functionBoundRun("GET", "https://example.com/admin/users"),
			functionBoundRun("GET", "https://example.com/admin/users?ts=1735000000"),
			"route template"},
		{"buster name with non-generated value binds",
			functionBoundRun("GET", "https://example.com/admin/users"),
			functionBoundRun("GET",
				"https://example.com/admin/users?b0la_cache_buster=user-2"),
			"route template"},
		{"buster in fragment binds",
			functionBoundRun("GET", "https://example.com/admin/users"),
			functionBoundRun("GET",
				"https://example.com/admin/users#b0la_cache_buster=1735000000000000000-2"),
			"object identity"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			out := ConfirmTwiceFunction(tc.first, tc.second)
			if out.Decision.Verdict != Inconclusive || out.Decision.Reportable ||
				out.Decision.Rule != RuleFunctionBindingMismatch ||
				out.Decision.Reproductions != 1 {
				t.Fatalf("want INCONCLUSIVE/%s, got %+v",
					RuleFunctionBindingMismatch, out.Decision)
			}
			if !strings.Contains(out.Decision.Reason, tc.wantInReasn) {
				t.Errorf("reason %q does not name %q",
					out.Decision.Reason, tc.wantInReasn)
			}
			if out.Binding.Hash != "" || out.ProofValueHash != "" {
				t.Errorf("downgraded outcome must attest no binding: %+v", out)
			}
			for _, raw := range []string{"example.com", "/admin/", functionBoundProof} {
				if strings.Contains(out.Decision.Reason, raw) {
					t.Errorf("reason leaks %q: %q", raw, out.Decision.Reason)
				}
			}
		})
	}

	// The template half really is shared in the
	// different-object case: only the conservative full
	// binding separates the runs.
	a, _, err := bindFunctionRun(
		functionBoundRun("DELETE", "https://example.com/admin/users/1/delete"))
	if err != nil {
		t.Fatal(err)
	}
	b, _, err := bindFunctionRun(
		functionBoundRun("DELETE", "https://example.com/admin/users/2/delete"))
	if err != nil {
		t.Fatal(err)
	}
	if a.TemplateHash != b.TemplateHash {
		t.Errorf("same route+method must share template hash")
	}
	if a.Hash == b.Hash || a.ObjectHash == b.ObjectHash {
		t.Errorf("different object must differ in full/object hash")
	}
	// Method is part of the template identity too.
	c, _, err := bindFunctionRun(
		functionBoundRun("GET", "https://example.com/admin/users/1/delete"))
	if err != nil {
		t.Fatal(err)
	}
	if c.TemplateHash == a.TemplateHash {
		t.Errorf("different method must differ in template hash")
	}
}

func TestConfirmTwiceFunctionCacheBusterSpellings(t *testing.T) {
	// Every spelling ReplayFresh can leave behind folds:
	// appended, replaced in place (any case, encoded
	// underscores, array form), alongside real parameters
	// (which still bind) and before a fragment.
	base := "https://example.com/admin/users?view=full"
	for _, second := range []string{
		base + "&b0la_cache_buster=1735000000000000000-2",
		base + "&B0LA_CACHE_BUSTER=1735000000000000000-2",
		base + "&b0la%5fcache_buster=1735000000000000000-2",
		base + "&b0la_cache_buster[]=1735000000000000000-2",
		"https://example.com/admin/users?b0la_cache_buster=1-2&view=full",
	} {
		out := ConfirmTwiceFunction(
			functionBoundRun("GET", base),
			functionBoundRun("GET", second),
		)
		if !out.Decision.Reportable {
			t.Errorf("cache-busted second run %q not reportable: %+v",
				second, out.Decision)
		}
	}
	// A real parameter changed alongside the buster
	// still mismatches: stripping is surgical.
	out := ConfirmTwiceFunction(
		functionBoundRun("GET", base),
		functionBoundRun("GET",
			"https://example.com/admin/users?view=summary&b0la_cache_buster=1-2"),
	)
	if out.Decision.Reportable ||
		out.Decision.Rule != RuleFunctionBindingMismatch {
		t.Errorf("changed real parameter must mismatch: %+v", out.Decision)
	}
}

func TestConfirmTwiceFunctionUnbound(t *testing.T) {
	good := functionBoundRun("GET", "https://example.com/admin/users")
	for _, tc := range []struct {
		name   string
		first  FunctionBoundRun
		second FunctionBoundRun
	}{
		{"missing method", functionBoundRun("", good.FunctionURL), good},
		{"blank method", functionBoundRun("  ", good.FunctionURL), good},
		{"unknown method", functionBoundRun("BREW", good.FunctionURL), good},
		{"method with space", functionBoundRun("GE T", good.FunctionURL), good},
		{"missing second method", good, functionBoundRun("", good.FunctionURL)},
		{"missing url", functionBoundRun("GET", ""), good},
		{"relative url", functionBoundRun("GET", "/admin/users"), good},
		{"userinfo url refused",
			functionBoundRun("GET", "https://admin:s3cret@example.com/admin/users"),
			good},
		{"non-http scheme",
			functionBoundRun("GET", "ftp://example.com/admin/users"), good},
	} {
		t.Run(tc.name, func(t *testing.T) {
			out := ConfirmTwiceFunction(tc.first, tc.second)
			if out.Decision.Verdict != Inconclusive || out.Decision.Reportable ||
				out.Decision.Rule != RuleFunctionBindingUnbound ||
				out.Decision.Reproductions != 1 {
				t.Fatalf("want INCONCLUSIVE/%s, got %+v",
					RuleFunctionBindingUnbound, out.Decision)
			}
			if out.Binding.Hash != "" || out.ProofValueHash != "" {
				t.Errorf("downgraded outcome must attest no binding: %+v", out)
			}
			for _, raw := range []string{"s3cret", "example.com", "/admin/"} {
				if strings.Contains(out.Decision.Reason, raw) {
					t.Errorf("reason leaks %q: %q", raw, out.Decision.Reason)
				}
			}
		})
	}

	// A reportable object-level pair is not attested by
	// the function binder.
	obj := Decision{
		Verdict: Confirmed, Rule: RuleCanaryMarker,
		Class: ClassObjectRead, OwnerLabel: "alice",
		AccessedAs: "bob", MarkerHash: strings.Repeat("a", 64),
		Reason: "bob received alice's canary marker",
	}
	out := ConfirmTwiceFunction(
		FunctionBoundRun{Decision: obj, Method: "GET",
			FunctionURL: "https://example.com/orders/12"},
		FunctionBoundRun{Decision: obj, Method: "GET",
			FunctionURL: "https://example.com/orders/12"},
	)
	if out.Decision.Reportable ||
		out.Decision.Rule != RuleFunctionBindingUnbound {
		t.Errorf("object-level pair must not bind as function: %+v", out.Decision)
	}
}

func TestConfirmTwiceFunctionProofBinding(t *testing.T) {
	const url = "https://example.com/admin/users"
	other := functionBoundRun("GET", url)
	other.ProofValue = "a-different-proof-value-91bc"
	none := functionBoundRun("GET", url)
	none.ProofValue = ""
	malformed := functionBoundRun("GET", url)
	malformed.ProofValue, malformed.ProofValueHash = "", "not-a-hash"
	disagree := functionBoundRun("GET", url)
	disagree.ProofValueHash = ProofValueHash("a-different-proof-value-91bc")

	for _, tc := range []struct {
		name     string
		first    FunctionBoundRun
		second   FunctionBoundRun
		wantRule string
	}{
		{"private proof mismatch",
			functionBoundRun("GET", url), other, RuleProofValueMismatch},
		{"private proof missing both runs", none, none, RuleProofValueUnbound},
		{"private proof on one run only",
			functionBoundRun("GET", url), none, RuleProofValueUnbound},
		{"malformed proof hash",
			malformed, functionBoundRun("GET", url), RuleProofValueUnbound},
		{"proof value and hash disagree",
			disagree, functionBoundRun("GET", url), RuleProofValueUnbound},
	} {
		t.Run(tc.name, func(t *testing.T) {
			out := ConfirmTwiceFunction(tc.first, tc.second)
			if out.Decision.Verdict != Inconclusive || out.Decision.Reportable ||
				out.Decision.Rule != tc.wantRule ||
				out.Decision.Reproductions != 1 {
				t.Fatalf("want INCONCLUSIVE/%s, got %+v", tc.wantRule, out.Decision)
			}
			for _, raw := range []string{functionBoundProof, "a-different-proof"} {
				if strings.Contains(out.Decision.Reason, raw) {
					t.Errorf("reason leaks %q: %q", raw, out.Decision.Reason)
				}
			}
		})
	}

	// A volunteered proof on a marker-bound run must be
	// the deciding value (marker-hash cross-check).
	marker := functionBoundMarkerDecision()
	marker.MarkerHash = ProofValueHash(functionBoundProof)
	out := ConfirmTwiceFunction(
		FunctionBoundRun{Decision: marker, Method: "GET",
			FunctionURL: url, ProofValue: "a-different-proof-value-91bc"},
		FunctionBoundRun{Decision: marker, Method: "GET",
			FunctionURL: url, ProofValue: "a-different-proof-value-91bc"},
	)
	if out.Decision.Reportable ||
		out.Decision.Rule != RuleProofValueMismatch {
		t.Errorf("non-deciding volunteered proof must downgrade: %+v", out.Decision)
	}
	// The deciding value itself cross-checks clean.
	out = ConfirmTwiceFunction(
		FunctionBoundRun{Decision: marker, Method: "GET",
			FunctionURL: url, ProofValue: functionBoundProof},
		FunctionBoundRun{Decision: marker, Method: "GET",
			FunctionURL: url, ProofValue: functionBoundProof},
	)
	if !out.Decision.Reportable {
		t.Errorf("deciding proof must bind: %+v", out.Decision)
	}
}

// Binding never upgrades a pair ConfirmTwice did not
// already reproduce, whatever the methods/URLs say.
func TestConfirmTwiceFunctionNeverUpgrades(t *testing.T) {
	confirmed := functionBoundPrivateDecision()
	refused := Decision{
		Verdict: NotConfirmed, Rule: "function_refused",
		Class: ClassFunctionLevel, OwnerLabel: "admin",
		AccessedAs: "low", Reason: "privileged function refused",
	}
	out := ConfirmTwiceFunction(
		FunctionBoundRun{Decision: confirmed, Method: "GET",
			FunctionURL: "https://example.com/admin/users",
			ProofValue:  functionBoundProof},
		FunctionBoundRun{Decision: refused, Method: "DELETE",
			FunctionURL: "https://example.com/admin/users/2"},
	)
	if out.Decision.Verdict != Inconclusive || out.Decision.Reportable ||
		out.Decision.Rule == RuleFunctionBindingMismatch {
		t.Fatalf("unreproduced pair must pass through untouched: %+v", out.Decision)
	}
	if out.Binding.Hash != "" || out.ProofValueHash != "" {
		t.Errorf("non-reportable outcome attests a binding: %+v", out)
	}
	out = ConfirmTwiceFunction(
		FunctionBoundRun{Decision: refused, Method: "GET",
			FunctionURL: "https://example.com/admin/users"},
		FunctionBoundRun{Decision: refused, Method: "GET",
			FunctionURL: "https://example.com/admin/users"},
	)
	if out.Decision.Verdict != NotConfirmed || out.Decision.Reportable {
		t.Fatalf("refused pair must stay NOT_CONFIRMED: %+v", out.Decision)
	}
}
