package oracle

// Lane A adversarial review, 2026-12-25 (Week 4 Oracle
// day 3): bound second-run confirmation. Every test
// here pins a hole reproduced with a throwaway probe
// before the fix, or the legitimate same-object case
// that must keep confirming beside it.

import (
	"encoding/base64"
	"encoding/json"
	"fmt"
	"strings"
	"testing"

	"github.com/juraijmughal378-png/b0la-hunt3r/go/internal/models"
	"github.com/juraijmughal378-png/b0la-hunt3r/go/internal/replay"
)

func lane25GQLBody(query string) string {
	b, _ := json.Marshal(map[string]any{"query": query})
	return string(b)
}

func lane25BindGQL(t *testing.T, query string) ObjectBinding {
	t.Helper()
	binding, err := BindGraphQLRequest(
		"https://example.com/graphql", lane25GQLBody(query))
	if err != nil {
		t.Fatalf("BindGraphQLRequest(%q): %v", query, err)
	}
	return binding
}

// Two selections sharing a response key: template set
// and ID multiset are identical under an ID swap, but
// the object/selection pairing differs. The paired
// identity in Hash must separate them, while a pure
// reordering of the same pairs still binds alike.
func TestLane25GraphQLIDPairingBinds(t *testing.T) {
	swaps := [][2]string{
		// Same alias, different sub-selections.
		{`{a:node(id:"1"){x} a:node(id:"2"){y}}`,
			`{a:node(id:"2"){x} a:node(id:"1"){y}}`},
		// Same alias, different field names.
		{`{a:user(id:"1"){x} a:doc(id:"2"){x}}`,
			`{a:user(id:"2"){x} a:doc(id:"1"){x}}`},
		// Type-condition pairing.
		{`{...on User{node(id:"1"){x}} ...on Admin{node(id:"2"){x}}}`,
			`{...on User{node(id:"2"){x}} ...on Admin{node(id:"1"){x}}}`},
		// Directive pairing, by name and by value.
		{`{node(id:"1")@include(if:true){x} node(id:"2")@skip(if:true){x}}`,
			`{node(id:"2")@include(if:true){x} node(id:"1")@skip(if:true){x}}`},
		{`{a:node(id:"1")@include(if:true){x} a:node(id:"2")@include(if:false){x}}`,
			`{a:node(id:"2")@include(if:true){x} a:node(id:"1")@include(if:false){x}}`},
		// Non-ID argument pairing.
		{`{a:node(id:"1",view:BASIC){x} a:node(id:"2",view:FULL){x}}`,
			`{a:node(id:"2",view:BASIC){x} a:node(id:"1",view:FULL){x}}`},
		// Nested same-path pairing.
		{`{a:node(id:"1"){b:child(id:"10"){x}} a:node(id:"2"){b:child(id:"20"){y}}}`,
			`{a:node(id:"1"){b:child(id:"20"){x}} a:node(id:"2"){b:child(id:"10"){y}}}`},
		// Operation-directive pairing.
		{`query @auth(id:"1",level:A) @auth(id:"2",level:B) {x}`,
			`query @auth(id:"2",level:A) @auth(id:"1",level:B) {x}`},
		// Mutation root order, same alias and shape:
		// serial execution order is part of the request.
		{`mutation{a:del(id:"1") a:del(id:"2")}`,
			`mutation{a:del(id:"2") a:del(id:"1")}`},
	}
	for _, pair := range swaps {
		a := lane25BindGQL(t, pair[0])
		b := lane25BindGQL(t, pair[1])
		if a.Hash == b.Hash {
			t.Errorf("ID-swapped pair bound identically:\n %s\n %s",
				pair[0], pair[1])
		}
	}

	// Legitimate reorderings of the same pairs bind
	// alike (query selection order is canonicalised).
	reorders := [][2]string{
		{`{a:node(id:"1"){x} a:node(id:"2"){y}}`,
			`{a:node(id:"2"){y} a:node(id:"1"){x}}`},
		{`{a:node(id:"1"){x} b:node(id:"2"){y}}`,
			`{b:node(id:"2"){y} a:node(id:"1"){x}}`},
		// Spread and equivalent inline fragment.
		{`{...F} fragment F on Query {node(id:"1"){x}}`,
			`{...on Query {node(id:"1"){x}}}`},
	}
	for _, pair := range reorders {
		a := lane25BindGQL(t, pair[0])
		b := lane25BindGQL(t, pair[1])
		if a != b {
			t.Errorf("same request bound differently:\n %s -> %+v\n %s -> %+v",
				pair[0], a, pair[1], b)
		}
	}
}

// idSecret names an identity by its secret and binds;
// a true credential (clientSecret) still rotates free.
func TestLane25GraphQLIDSecretBinds(t *testing.T) {
	if lane25BindGQL(t, `{f(idSecret:"1")}`).Hash ==
		lane25BindGQL(t, `{f(idSecret:"2")}`).Hash {
		t.Error("idSecret argument values bound identically")
	}
	extra := func(v string) ObjectBinding {
		binding, err := BindGraphQLRequest(
			"https://example.com/graphql",
			`{"query":"{x}","variables":{"idSecret":"`+v+`"}}`)
		if err != nil {
			t.Fatal(err)
		}
		return binding
	}
	if extra("1").Hash == extra("2").Hash {
		t.Error("idSecret extra variable values bound identically")
	}
	if lane25BindGQL(t, `{f(clientSecret:"1")}`) !=
		lane25BindGQL(t, `{f(clientSecret:"2")}`) {
		t.Error("clientSecret rotation changed the binding")
	}
}

// A markerless confirmation of any rule was bound by
// field name alone in the REST and GraphQL binders
// (the function binder already required the proof).
func TestLane25MarkerlessProofRequired(t *testing.T) {
	state := Decision{
		Verdict: Confirmed, Rule: RuleStateAltered,
		Class: ClassObjectWrite, OwnerLabel: "alice",
		AccessedAs: "bob", Field: "name", Reason: "x",
	}
	rest := func(proof string) BoundOutcome {
		run := BoundRun{Decision: state,
			ObjectURL: "https://example.com/o/1",
			Method:    "PUT", ProofValue: proof,
			RequestBodyHash: RequestBodyHash(`{"name":"x"}`)}
		return ConfirmTwiceBound(run, run)
	}
	if out := rest(""); out.Decision.Reportable ||
		out.Decision.Rule != RuleProofValueUnbound {
		t.Errorf("REST markerless without proof: %+v", out.Decision)
	}
	if out := rest("written-value-1"); !out.Decision.Reportable {
		t.Errorf("REST markerless with proof must report: %+v", out.Decision)
	}

	gql := func(proof string) BoundOutcome {
		run := GraphQLBoundRun{Decision: state,
			EndpointURL: "https://example.com/graphql",
			RequestBody: lane25GQLBody(`mutation{upd(id:"1"){x}}`),
			ProofValue:  proof}
		return ConfirmTwiceGraphQL(run, run)
	}
	if out := gql(""); out.Decision.Reportable ||
		out.Decision.Rule != RuleProofValueUnbound {
		t.Errorf("GraphQL markerless without proof: %+v", out.Decision)
	}
	if out := gql("written-value-1"); !out.Decision.Reportable {
		t.Errorf("GraphQL markerless with proof must report: %+v", out.Decision)
	}
}

// Function binding: the body target binds when hashed,
// and only exactly one minted cache-buster is stripped.
func TestLane25FunctionBodyAndBuster(t *testing.T) {
	decision := Decision{
		Verdict: Confirmed, Rule: "function_privileged_proof",
		Class: ClassFunctionLevel, OwnerLabel: "admin",
		AccessedAs: "bob", MarkerHash: ProofValueHash("proof"),
		Reason: "x",
	}
	run := func(url, body string) FunctionBoundRun {
		r := FunctionBoundRun{Decision: decision,
			Method: "POST", FunctionURL: url}
		if body != "" {
			r.RequestBodyHash = RequestBodyHash(body)
		}
		return r
	}
	const url = "https://example.com/admin/delete"
	if out := ConfirmTwiceFunction(
		run(url, `{"id":1}`), run(url, `{"id":2}`),
	); out.Decision.Reportable ||
		out.Decision.Rule != RuleRequestBindingMismatch {
		t.Errorf("swapped body object: %+v", out.Decision)
	}
	if out := ConfirmTwiceFunction(
		run(url, `{"id":1}`), run(url, ""),
	); out.Decision.Reportable ||
		out.Decision.Rule != RuleRequestBindingUnbound {
		t.Errorf("body hash on one run only: %+v", out.Decision)
	}
	if out := ConfirmTwiceFunction(
		run(url, `{"id":1}`), run(url, `{"id":1}`),
	); !out.Decision.Reportable {
		t.Errorf("same body must report: %+v", out.Decision)
	}
	// One minted buster strips; two bind literally.
	if out := ConfirmTwiceFunction(
		run(url, `{"id":1}`), run(url+"?b0la_cache_buster=111-1", `{"id":1}`),
	); !out.Decision.Reportable {
		t.Errorf("single minted buster must report: %+v", out.Decision)
	}
	if out := ConfirmTwiceFunction(
		run(url, `{"id":1}`),
		run(url+"?b0la_cache_buster=111-1&b0la_cache_buster=222-2", `{"id":1}`),
	); out.Decision.Reportable ||
		out.Decision.Rule != RuleFunctionBindingMismatch {
		t.Errorf("double buster must not strip: %+v", out.Decision)
	}
}

func lane25JudgePrivate(body, value string) Decision {
	return Judge(Input{
		OwnerLabel: "alice", AccessedAs: "bob",
		Replay: replay.Result{AccessedAs: "bob",
			Exchange: models.Exchange{Status: 200, ResponseBody: body}},
		PrivateValues: []PrivateValue{{Field: "secret", Value: value}},
	})
}

// A shared/public object serving the proof encoded is
// still shared/public: the sharing ancestor check must
// see every spelling the proof itself accepts.
func TestLane25SharedEncodedNeedle(t *testing.T) {
	value := "alice-private-value-123"
	enc := base64.StdEncoding.EncodeToString([]byte(value))
	for name, body := range map[string]string{
		"base64 shared": fmt.Sprintf(
			`{"data":%q,"shared_with":["bob"]}`, enc),
		"percent public": `{"data":"alice%2Dprivate%2Dvalue%2D123","visibility":"public"}`,
		"hex shared": fmt.Sprintf(
			`{"data":%q,"shared_with":["bob"]}`,
			fmt.Sprintf("%x", value)),
	} {
		if d := lane25JudgePrivate(body, value); d.Verdict != Inconclusive {
			t.Errorf("%s: verdict=%s rule=%s, want INCONCLUSIVE",
				name, d.Verdict, d.Rule)
		}
	}
	// A public/shared sibling still does not downgrade
	// the encoded private object beside it.
	body := fmt.Sprintf(
		`{"mine":{"data":%q},"other":{"visibility":"public"}}`, enc)
	if d := lane25JudgePrivate(body, value); d.Verdict != Confirmed {
		t.Errorf("sibling public beside encoded proof: %+v", d)
	}

	// Wrapped base64/hex canary in a shared/public
	// object (the token-decode proof form).
	reg, marker := registryWith(t, "alice")
	blob := base64.StdEncoding.EncodeToString(
		[]byte("prefix-data-" + marker + "-suffix"))
	for name, body := range map[string]string{
		"wrapped base64 shared": fmt.Sprintf(
			`{"data":%q,"shared_with":["bob"]}`, blob),
		"wrapped hex public": fmt.Sprintf(
			`{"data":%q,"visibility":"public"}`,
			fmt.Sprintf("%x", "xx"+marker)),
		"base64 shared": fmt.Sprintf(`{"data":%q,"shared_with":["bob"]}`,
			base64.StdEncoding.EncodeToString([]byte(marker))),
	} {
		d := Judge(Input{OwnerLabel: "alice", AccessedAs: "bob",
			Registry: reg,
			Replay: replay.Result{AccessedAs: "bob",
				Exchange: models.Exchange{Status: 200, ResponseBody: body}}})
		if d.Verdict != Inconclusive {
			t.Errorf("%s: verdict=%s rule=%s, want INCONCLUSIVE",
				name, d.Verdict, d.Rule)
		}
	}
}

// Sharing spellings that used to slip past, and the
// capability bounds that must keep holding.
func TestLane25SharingSpellings(t *testing.T) {
	value := "alice-private-value-123"
	for name, decl := range map[string]string{
		"sharing users":       `"sharing":{"users":["bob"]}`,
		"sharing people":      `"sharing":{"people":["bob"]}`,
		"access users":        `"access":{"users":["bob"]}`,
		"access_control":      `"access_control":{"bob":"read"}`,
		"collaborator_ids":    `"collaborator_ids":["bob"]`,
		"shared_with_people":  `"shared_with_people":["bob"]`,
		"shared_accounts":     `"shared_accounts":["bob"]`,
		"visibility array":    `"visibility":["public"]`,
		"public_read bool":    `"public_read":true`,
		"anyone_can_view":     `"anyone_can_view":true`,
		"world_readable bool": `"world_readable":true`,
	} {
		body := fmt.Sprintf(`{"data":%q,%s}`, value, decl)
		if d := lane25JudgePrivate(body, value); d.Verdict != Inconclusive {
			t.Errorf("%s: verdict=%s rule=%s, want INCONCLUSIVE",
				name, d.Verdict, d.Rule)
		}
	}
	// Public-read and ACL action-read legitimise a
	// read, never a write/delete.
	if pub, shared := SharingWriteGrants(
		`{"public_read":true}`, "bob"); pub || shared {
		t.Errorf("public_read write grant: pub=%v shared=%v", pub, shared)
	}
	if pub, shared := SharingWriteGrants(
		`{"acl":[{"principal":"bob","effect":"allow","action":"read"}]}`,
		"bob"); pub || shared {
		t.Errorf("acl action-read write grant: pub=%v shared=%v", pub, shared)
	}
	if pub, shared := SharingWriteGrants(
		`{"acl":[{"principal":"bob","effect":"allow","action":"delete"}]}`,
		"bob"); pub || !shared {
		t.Errorf("acl action-delete must grant write: pub=%v shared=%v",
			pub, shared)
	}
	// An epoch-expired share grants nothing.
	body := fmt.Sprintf(
		`{"data":%q,"shared_with":[{"username":"bob","expires_at":1000000000}]}`,
		value)
	if d := lane25JudgePrivate(body, value); d.Verdict != Confirmed {
		t.Errorf("epoch-expired share: %+v", d)
	}
	// A declaration past the old 1 MiB sharing cap (but
	// inside the 4 MiB capture cap) is still read.
	big := `{"pad":"` + strings.Repeat("a", (1<<20)+10) +
		`","data":"` + value + `","shared_with":["bob"]}`
	if _, shared := SharingGrantsForNeedle(big, value, "bob"); !shared {
		t.Error("shared declaration past 1 MiB not read")
	}
}

// Refusal shapes held under probe: content merely
// mentioning "forbidden" is not a refusal envelope,
// and systematic refusals stay inconclusive.
func TestLane25RefusalShapesHeld(t *testing.T) {
	judge := func(body string) Decision {
		return Judge(Input{OwnerLabel: "alice", AccessedAs: "bob",
			Replay: replay.Result{AccessedAs: "bob",
				Exchange: models.Exchange{Status: 200, ResponseBody: body}}})
	}
	if d := judge(`{"title":"The Forbidden City guide"}`); d.Verdict != NotConfirmed ||
		d.Rule != RuleNoPrivateData {
		t.Errorf("forbidden-word content: %+v", d)
	}
	if d := judge(`{"error":"session expired, please login"}`); d.Verdict != Inconclusive ||
		d.Rule != RuleSystematicRefusal {
		t.Errorf("session expiry: %+v", d)
	}
}
