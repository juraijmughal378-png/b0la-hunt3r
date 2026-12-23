package oracle

import (
	"strings"
	"testing"
)

// Binding equivalence: spellings that cannot name a
// different object must produce the identical binding.
func TestBindObjectURLFoldsHarmlessSpellings(t *testing.T) {
	pairs := [][2]string{
		// Scheme/host case, default port, trailing slash.
		{"https://example.com/orders/12", "HTTPS://EXAMPLE.COM:443/orders/12/"},
		{"http://example.com/orders/12", "http://Example.Com:80/orders/12//"},
		{"https://example.com:0443/orders/12", "https://example.com/orders/12"},
		{"https://example.com", "https://example.com/"},
		{"https://example.com?x=1", "https://example.com/?x=1"},
		// Percent-encoded unreserved bytes and hex case.
		{"https://example.com/orders/%31%32", "https://example.com/orders/12"},
		{"https://example.com/orders/abc%2D123", "https://example.com/orders/abc-123"},
		{"https://example.com/orders/a%2fb", "https://example.com/orders/a%2Fb"},
		{"https://example.com/orders/caf%C3%A9", "https://example.com/orders/café"},
		// ID alphabets that are case-insensitive.
		{"https://example.com/orders/550E8400-E29B-41D4-A716-446655440000",
			"https://example.com/orders/550e8400-e29b-41d4-a716-446655440000"},
		{"https://example.com/orders/507F1F77BCF86CD799439011",
			"https://example.com/orders/507f1f77bcf86cd799439011"},
		{"https://example.com/orders/01ARZ3NDEKTSV4RRFFQ69G5FAV",
			"https://example.com/orders/01arz3ndektsv4rrffq69g5fav"},
		// Query order, + vs %20, stray separators, bare '?'.
		{"https://example.com/orders?id=12&view=full", "https://example.com/orders?view=full&id=12"},
		{"https://example.com/orders?q=a+b", "https://example.com/orders?q=a%20b"},
		{"https://example.com/orders?id=12&", "https://example.com/orders?&id=12"},
		{"https://example.com/orders/12?", "https://example.com/orders/12"},
		// Tracking / session / credential parameters do
		// not identify the object.
		{"https://example.com/orders/12?utm_source=news&utm_medium=email",
			"https://example.com/orders/12"},
		{"https://example.com/orders/12?fbclid=AAA&gclid=BBB",
			"https://example.com/orders/12?fbclid=CCC"},
		{"https://example.com/orders/12?UTM_SOURCE=news", "https://example.com/orders/12"},
		{"https://example.com/orders/12?jsessionid=AAA", "https://example.com/orders/12?phpsessid=BBB"},
		{"https://example.com/orders/12;jsessionid=AAA", "https://example.com/orders/12"},
		{"https://example.com/orders/12?api_key=AAA", "https://example.com/orders/12?api_key=BBB"},
		{"https://example.com/orders/12?X-Amz-Signature=AAA&X-Amz-Expires=60",
			"https://example.com/orders/12?X-Amz-Signature=BBB&X-Amz-Expires=30"},
		// Duplicate parameters bind as a multiset.
		{"https://example.com/orders?id=1&id=2", "https://example.com/orders?id=2&id=1"},
		// IPv6 hex case and default port.
		{"https://[2001:DB8::1]:443/orders/12", "https://[2001:db8::1]/orders/12"},
		// Non-default port spelled with leading zeros.
		{"https://example.com:08443/orders/12", "https://example.com:8443/orders/12"},
		// Encoded query ID value; jsessionid among other
		// matrix parameters; encoded fragment unreserved.
		{"https://example.com/orders?id=%31%32", "https://example.com/orders?id=12"},
		{"https://example.com/orders/12;jsessionid=AAA;v=2",
			"https://example.com/orders/12;v=2"},
		{"https://example.com/orders/12#tab%2D1", "https://example.com/orders/12#tab-1"},
	}
	for _, p := range pairs {
		a, err := BindObjectURL(p[0])
		if err != nil {
			t.Errorf("BindObjectURL(%q): %v", p[0], err)
			continue
		}
		b, err := BindObjectURL(p[1])
		if err != nil {
			t.Errorf("BindObjectURL(%q): %v", p[1], err)
			continue
		}
		if a != b {
			t.Errorf("spellings of one object did not bind:\n %q -> %+v\n %q -> %+v", p[0], a, p[1], b)
		}
	}
}

// Adversarial near-misses: each pair could plausibly be
// a different object (or a different origin), so the
// bindings must differ. A false fold here is a false
// reproduction.
func TestBindObjectURLNearMissesDoNotBind(t *testing.T) {
	pairs := [][2]string{
		// Different object IDs, every spelling.
		{"https://example.com/orders/12", "https://example.com/orders/13"},
		{"https://example.com/orders/0012", "https://example.com/orders/12"},
		{"https://example.com/orders/alice-note", "https://example.com/orders/bob-note"},
		{"https://example.com/orders?id=12", "https://example.com/orders?id=13"},
		{"https://example.com/orders?order_id=12", "https://example.com/orders?order_id=13"},
		{"https://example.com/orders?uuid=550e8400-e29b-41d4-a716-446655440000",
			"https://example.com/orders?uuid=550e8400-e29b-41d4-a716-446655440001"},
		{"https://example.com/users/7/orders/12", "https://example.com/users/8/orders/12"},
		{"https://example.com/orders/12.json", "https://example.com/orders/13.json"},
		{"https://example.com/orders/12.json", "https://example.com/orders/12.xml"},
		// Different host / scheme / port / path.
		{"https://example.com/orders/12", "https://other.example.com/orders/12"},
		{"https://example.com/orders/12", "https://example.com.evil.test/orders/12"},
		{"https://example.com/orders/12", "https://example.com./orders/12"},
		{"https://example.com/orders/12", "http://example.com/orders/12"},
		{"https://example.com:8443/orders/12", "https://example.com/orders/12"},
		{"https://example.com/Orders/12", "https://example.com/orders/12"},
		{"https://example.com/orders/12", "https://example.com/invoices/12"},
		{"https://127.0.0.1/orders/12", "https://127.1/orders/12"},
		{"https://xn--nxasmq6b.example/orders/12", "https://β.example/orders/12"},
		// Encoded separators are not separators; double
		// encoding is not single encoding.
		{"https://example.com/orders%2F12", "https://example.com/orders/12"},
		{"https://example.com/orders/%252F12", "https://example.com/orders/%2F12"},
		{"https://example.com/orders/a%20b", "https://example.com/orders/a+b"},
		// Dot segments and empty segments are not resolved.
		{"https://example.com/a/../orders/12", "https://example.com/orders/12"},
		{"https://example.com/orders/./12", "https://example.com/orders/12"},
		{"https://example.com/orders//12", "https://example.com/orders/12"},
		{"https://example.com/orders/%2e%2e/orders/12", "https://example.com/orders/12"},
		// Query identity: unknown, presentation, share
		// token, ref and key parameters all bind.
		{"https://example.com/orders/12?page=1", "https://example.com/orders/12?page=2"},
		{"https://example.com/orders/12?sort=asc", "https://example.com/orders/12"},
		{"https://example.com/share?token=AAA", "https://example.com/share?token=BBB"},
		{"https://example.com/orders/12?ref=main", "https://example.com/orders/12?ref=dev"},
		{"https://example.com/orders/12?key=AAA", "https://example.com/orders/12?key=BBB"},
		{"https://example.com/orders?ID=12", "https://example.com/orders?id=12"},
		{"https://example.com/orders?id", "https://example.com/orders?id="},
		{"https://example.com/orders?id=1&id=2", "https://example.com/orders?id=1"},
		{"https://example.com/orders?id=1;id=2", "https://example.com/orders?id=1&id=2"},
		{"https://example.com/orders?q=a%2Bb", "https://example.com/orders?q=a+b"},
		// Matrix parameters other than jsessionid bind.
		{"https://example.com/orders/12;v=2", "https://example.com/orders/12"},
		{"https://example.com/orders/12;v=2", "https://example.com/orders/12;v=3"},
		// Fragments bind, including a bare '#'.
		{"https://example.com/app#/orders/12", "https://example.com/app#/orders/13"},
		{"https://example.com/orders/12#details", "https://example.com/orders/12"},
		{"https://example.com/orders/12#", "https://example.com/orders/12"},
		// Encoded '?' is path data, not a query; an ID in
		// a different position is a different route; a
		// 25-hex slug is case-sensitive (not an ID shape);
		// empty query keys still bind their values.
		{"https://example.com/orders/12%3Fid=13", "https://example.com/orders/12?id=13"},
		{"https://example.com/12/orders", "https://example.com/orders/12"},
		{"https://example.com/orders/ABCDEF0123456789ABCDEF012",
			"https://example.com/orders/abcdef0123456789abcdef012"},
		{"https://example.com/orders?=12", "https://example.com/orders?=13"},
		{"https://example.com/orders?q=a%00query:b=c",
			"https://example.com/orders?q=a&b=c"},
	}
	for _, p := range pairs {
		a, err := BindObjectURL(p[0])
		if err != nil {
			t.Errorf("BindObjectURL(%q): %v", p[0], err)
			continue
		}
		b, err := BindObjectURL(p[1])
		if err != nil {
			t.Errorf("BindObjectURL(%q): %v", p[1], err)
			continue
		}
		if a.Hash == b.Hash {
			t.Errorf("near-miss URLs bound to one object:\n %q\n %q", p[0], p[1])
		}
	}
}

// Unbindable input is refused, and the error never
// echoes the URL (it may carry an ID or a credential).
func TestBindObjectURLRefusesUnbindable(t *testing.T) {
	for _, raw := range []string{
		"",
		"/orders/12",
		"orders/12",
		"//example.com/orders/12",
		"https:example.com/orders/12",
		"ftp://example.com/orders/12",
		"javascript://example.com/%0aalert(1)",
		"https://user:secretpass@example.com/orders/12",
		"https://example.com\\@evil.test/orders/12",
		"https://example.com/orders/12 34",
		"https://example.com/orders/%zz",
		"https://example.com/orders?id=%zz",
		"https://example.com:0/orders/12",
		"https://example.com:99999/orders/12",
		"https://example.com:/orders/12",
		"https:///orders/12",
		"https://exa mple.com/orders/12",
		"https://example..com/orders/12",
		"https://%65xample.com/orders/12",
		"https://example.com/" + strings.Repeat("a", maxBoundURLLen),
	} {
		binding, err := BindObjectURL(raw)
		if err == nil {
			t.Errorf("BindObjectURL(%q) bound to %+v, want refusal", raw, binding)
			continue
		}
		if raw != "" && strings.Contains(err.Error(), raw) {
			t.Errorf("error echoes the raw URL: %v", err)
		}
		if strings.Contains(err.Error(), "secretpass") {
			t.Errorf("error leaks a credential: %v", err)
		}
	}
}

// The template/object split names a mismatch without
// revealing it: same route, different object keeps the
// template hash; a different route changes it.
func TestBindObjectURLTemplateObjectSplit(t *testing.T) {
	base, err := BindObjectURL("https://example.com/orders/12?view=full")
	if err != nil {
		t.Fatal(err)
	}
	for _, tc := range []struct {
		url          string
		sameTemplate bool
	}{
		{"https://example.com/orders/13?view=full", true},
		{"https://example.com/orders/12?view=summary", true},
		{"https://example.com/invoices/12?view=full", false},
		{"https://example.com/orders/alice-note?view=full", false},
		{"https://other.example.com/orders/12?view=full", false},
	} {
		other, err := BindObjectURL(tc.url)
		if err != nil {
			t.Fatal(err)
		}
		if got := other.TemplateHash == base.TemplateHash; got != tc.sameTemplate {
			t.Errorf("%q sameTemplate=%v, want %v", tc.url, got, tc.sameTemplate)
		}
		if other.Hash == base.Hash || other.ObjectHash == base.ObjectHash && tc.sameTemplate {
			t.Errorf("%q must differ in object identity", tc.url)
		}
	}
	for _, h := range []string{base.Hash, base.TemplateHash, base.ObjectHash} {
		if !isSHA256Hex(h) || h != strings.ToLower(h) {
			t.Errorf("binding hash %q is not lowercase SHA-256 hex", h)
		}
	}
	again, _ := BindObjectURL("https://example.com/orders/12?view=full")
	if again != base {
		t.Errorf("binding is not deterministic: %+v vs %+v", again, base)
	}
}

func boundCanaryDecision() Decision {
	return Decision{
		Verdict: Confirmed, Rule: RuleCanaryMarker, Class: ClassObjectRead,
		OwnerLabel: "alice", AccessedAs: "bob",
		MarkerHash: strings.Repeat("a", 64),
		Reason:     "bob received alice's canary marker",
	}
}

func boundPrivateDecision(markerHash string) Decision {
	return Decision{
		Verdict: Confirmed, Rule: RulePrivateValue, Class: ClassObjectRead,
		OwnerLabel: "alice", AccessedAs: "bob",
		Field: "email", MarkerHash: markerHash,
		Reason: "bob received alice's private value for field \"email\"",
	}
}

func TestConfirmTwiceBoundReportable(t *testing.T) {
	const value = "alice@lab.local"
	// Canary proof, same object under harmless respelling.
	out := ConfirmTwiceBound(
		BoundRun{Decision: boundCanaryDecision(), ObjectURL: "https://example.com/orders/12"},
		BoundRun{Decision: boundCanaryDecision(), ObjectURL: "HTTPS://EXAMPLE.COM:443/orders/12/?utm_source=x"},
	)
	if !out.Decision.Reportable || out.Decision.Verdict != Confirmed || out.Decision.Reproductions != 2 {
		t.Fatalf("canary bound pair not reportable: %+v", out.Decision)
	}
	if out.Binding.Hash == "" || out.ProofValueHash != "" {
		t.Errorf("unexpected binding/proof on canary outcome: %+v", out)
	}
	// Private-value proof bound by the raw value.
	d := boundPrivateDecision(ProofValueHash(value))
	out = ConfirmTwiceBound(
		BoundRun{Decision: d, ObjectURL: "https://example.com/users/7", ProofValue: value},
		BoundRun{Decision: d, ObjectURL: "https://example.com/users/7/", ProofValue: value},
	)
	if !out.Decision.Reportable || out.ProofValueHash != ProofValueHash(value) {
		t.Fatalf("private bound pair not reportable: %+v", out)
	}
	// Legacy field-only shape (no marker hash): the
	// proof-value hash is now what binds the pair.
	legacy := boundPrivateDecision("")
	out = ConfirmTwiceBound(
		BoundRun{Decision: legacy, ObjectURL: "https://example.com/users/7",
			ProofValueHash: strings.ToUpper(ProofValueHash(value))},
		BoundRun{Decision: legacy, ObjectURL: "https://example.com/users/7",
			ProofValueHash: ProofValueHash(value)},
	)
	if !out.Decision.Reportable {
		t.Fatalf("field-only private pair with proof hash not reportable: %+v", out.Decision)
	}
}

func TestConfirmTwiceBoundObjectMismatch(t *testing.T) {
	for _, tc := range []struct {
		name        string
		firstURL    string
		secondURL   string
		wantRule    string
		wantInReasn string
	}{
		{"different object id", "https://example.com/orders/12",
			"https://example.com/orders/13", RuleObjectBindingMismatch, "object identity"},
		{"different route", "https://example.com/orders/12",
			"https://example.com/invoices/12", RuleObjectBindingMismatch, "route template"},
		{"different host", "https://example.com/orders/12",
			"https://other.example.com/orders/12", RuleObjectBindingMismatch, "route template"},
		{"missing second url", "https://example.com/orders/12", "",
			RuleObjectBindingUnbound, "second run"},
		{"missing first url", "", "https://example.com/orders/12",
			RuleObjectBindingUnbound, "first run"},
		{"unbindable url", "https://example.com/orders/12",
			"https://user:pw@example.com/orders/12", RuleObjectBindingUnbound, "second run"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			out := ConfirmTwiceBound(
				BoundRun{Decision: boundCanaryDecision(), ObjectURL: tc.firstURL},
				BoundRun{Decision: boundCanaryDecision(), ObjectURL: tc.secondURL},
			)
			if out.Decision.Verdict != Inconclusive || out.Decision.Reportable ||
				out.Decision.Rule != tc.wantRule || out.Decision.Reproductions != 1 {
				t.Fatalf("want INCONCLUSIVE/%s, got %+v", tc.wantRule, out.Decision)
			}
			if !strings.Contains(out.Decision.Reason, tc.wantInReasn) {
				t.Errorf("reason %q does not name %q", out.Decision.Reason, tc.wantInReasn)
			}
			if out.Binding.Hash != "" || out.ProofValueHash != "" {
				t.Errorf("downgraded outcome must attest no binding: %+v", out)
			}
			// The raw URLs / IDs never enter the reason.
			for _, raw := range []string{"example.com", "/orders/", "user:pw"} {
				if strings.Contains(out.Decision.Reason, raw) {
					t.Errorf("reason leaks %q: %q", raw, out.Decision.Reason)
				}
			}
		})
	}
}

// The audit gap itself: two private-value confirmations
// of the same FIELD on different objects, or of
// different values, must not reproduce each other.
func TestConfirmTwiceBoundPrivateValueBinding(t *testing.T) {
	const aliceValue = "alice@lab.local"
	const otherValue = "alice-other@lab.local"
	legacy := boundPrivateDecision("") // field-name-only binding
	url7 := "https://example.com/users/7"

	cases := []struct {
		name     string
		first    BoundRun
		second   BoundRun
		wantRule string
	}{
		{
			"same field, different object",
			BoundRun{Decision: legacy, ObjectURL: url7, ProofValue: aliceValue},
			BoundRun{Decision: legacy, ObjectURL: "https://example.com/users/8", ProofValue: aliceValue},
			RuleObjectBindingMismatch,
		},
		{
			"same field and object, different value",
			BoundRun{Decision: legacy, ObjectURL: url7, ProofValue: aliceValue},
			BoundRun{Decision: legacy, ObjectURL: url7, ProofValue: otherValue},
			RuleProofValueMismatch,
		},
		{
			"no proof value supplied at all",
			BoundRun{Decision: legacy, ObjectURL: url7},
			BoundRun{Decision: legacy, ObjectURL: url7},
			RuleProofValueUnbound,
		},
		{
			"proof value on one run only",
			BoundRun{Decision: legacy, ObjectURL: url7, ProofValue: aliceValue},
			BoundRun{Decision: legacy, ObjectURL: url7},
			RuleProofValueUnbound,
		},
		{
			"malformed proof hash",
			BoundRun{Decision: legacy, ObjectURL: url7, ProofValueHash: "not-a-hash"},
			BoundRun{Decision: legacy, ObjectURL: url7, ProofValue: aliceValue},
			RuleProofValueUnbound,
		},
		{
			"value and hash disagree",
			BoundRun{Decision: legacy, ObjectURL: url7,
				ProofValue: aliceValue, ProofValueHash: ProofValueHash(otherValue)},
			BoundRun{Decision: legacy, ObjectURL: url7, ProofValue: aliceValue},
			RuleProofValueUnbound,
		},
		{
			// Marker hash present but no proof supplied:
			// no fallback to the old weaker binding.
			"marker hash without supplied proof",
			BoundRun{Decision: boundPrivateDecision(ProofValueHash(aliceValue)), ObjectURL: url7},
			BoundRun{Decision: boundPrivateDecision(ProofValueHash(aliceValue)), ObjectURL: url7},
			RuleProofValueUnbound,
		},
		{
			// Supplied proof is not the value that
			// decided the run (marker-hash cross-check).
			"supplied proof is not the deciding value",
			BoundRun{Decision: boundPrivateDecision(ProofValueHash(aliceValue)),
				ObjectURL: url7, ProofValue: otherValue},
			BoundRun{Decision: boundPrivateDecision(ProofValueHash(aliceValue)),
				ObjectURL: url7, ProofValue: otherValue},
			RuleProofValueMismatch,
		},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			out := ConfirmTwiceBound(tc.first, tc.second)
			if out.Decision.Verdict != Inconclusive || out.Decision.Reportable ||
				out.Decision.Rule != tc.wantRule {
				t.Fatalf("want INCONCLUSIVE/%s, got %+v", tc.wantRule, out.Decision)
			}
			for _, raw := range []string{aliceValue, otherValue, "example.com", "/users/"} {
				if strings.Contains(out.Decision.Reason, raw) {
					t.Errorf("reason leaks %q: %q", raw, out.Decision.Reason)
				}
			}
		})
	}

	// A proof value volunteered on a canary proof binds
	// too: disagreeing values downgrade.
	out := ConfirmTwiceBound(
		BoundRun{Decision: boundCanaryDecision(), ObjectURL: url7, ProofValue: aliceValue},
		BoundRun{Decision: boundCanaryDecision(), ObjectURL: url7, ProofValue: otherValue},
	)
	if out.Decision.Rule != RuleProofValueMismatch || out.Decision.Reportable {
		t.Errorf("volunteered proof mismatch must downgrade: %+v", out.Decision)
	}
}

// Binding never upgrades a pair ConfirmTwice did not
// already reproduce, and the original verdict/rule pass
// through untouched.
func TestConfirmTwiceBoundNeverUpgrades(t *testing.T) {
	confirmed := boundCanaryDecision()
	refused := Decision{
		Verdict: NotConfirmed, Rule: RuleRefused, OwnerLabel: "alice",
		AccessedAs: "bob", Reason: "access refused with status 403",
	}
	sameURL := "https://example.com/orders/12"
	for _, tc := range []struct {
		name        string
		first       Decision
		second      Decision
		wantVerdict Verdict
	}{
		{"confirmed once", confirmed, refused, Inconclusive},
		{"refused twice", refused, refused, NotConfirmed},
	} {
		t.Run(tc.name, func(t *testing.T) {
			out := ConfirmTwiceBound(
				BoundRun{Decision: tc.first, ObjectURL: sameURL},
				BoundRun{Decision: tc.second, ObjectURL: sameURL},
			)
			if out.Decision.Verdict != tc.wantVerdict || out.Decision.Reportable {
				t.Fatalf("want %s not reportable, got %+v", tc.wantVerdict, out.Decision)
			}
			if out.Binding.Hash != "" || out.ProofValueHash != "" {
				t.Errorf("non-reportable outcome attests a binding: %+v", out)
			}
		})
	}
	// Two different findings (different marker) stay a
	// ConfirmTwice mismatch even on the same object.
	other := boundCanaryDecision()
	other.MarkerHash = strings.Repeat("b", 64)
	out := ConfirmTwiceBound(
		BoundRun{Decision: confirmed, ObjectURL: sameURL},
		BoundRun{Decision: other, ObjectURL: sameURL},
	)
	if out.Decision.Reportable || out.Decision.Verdict != Inconclusive {
		t.Errorf("different markers must not reproduce: %+v", out.Decision)
	}
}

func TestProofValueHashEmptyIsUnbound(t *testing.T) {
	if ProofValueHash("") != "" {
		t.Error("empty proof value must hash to the unbound sentinel")
	}
	if !isSHA256Hex(ProofValueHash("alice@lab.local")) {
		t.Error("proof hash is not SHA-256 hex")
	}
}

func FuzzBindObjectURL(f *testing.F) {
	for _, seed := range []string{
		"https://example.com/orders/12",
		"https://example.com/orders/12?id=3&utm_source=x#frag",
		"https://user:pw@example.com/orders/%2e%2e/admin",
		"not a url",
		"https://[2001:db8::1]:8443/a//b;jsessionid=x",
		"",
	} {
		f.Add(seed)
	}
	f.Fuzz(func(t *testing.T, raw string) {
		binding, err := BindObjectURL(raw)
		if err != nil {
			// Only a distinctive input can prove an echo:
			// "b" is a substring of "object".
			if len(raw) >= 8 && strings.Contains(err.Error(), raw) {
				t.Fatalf("error echoes raw URL")
			}
			return
		}
		if !isSHA256Hex(binding.Hash) || !isSHA256Hex(binding.TemplateHash) ||
			!isSHA256Hex(binding.ObjectHash) {
			t.Fatalf("binding is not hash-only: %+v", binding)
		}
		again, err := BindObjectURL(raw)
		if err != nil || again != binding {
			t.Fatalf("binding not deterministic for %q", raw)
		}
	})
}
