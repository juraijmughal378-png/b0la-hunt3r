package soft200

import (
	"strings"
	"testing"
	"time"
)

// Wave 12C final hardening: envelope shapes. Duplicate and
// folded-colliding keys cannot hide a private payload
// behind a clean refusal, string-typed codes/counts and
// success spellings classify like their typed forms, the
// common collection wrappers (Spring content, OData value,
// entries/rows/list, response, HAL embedded) empty and
// unwrap like data, structured bookkeeping cannot hide
// prose content, an oversized error head is defeated by
// any non-meta key carrying a value, and identical-body
// proof unwraps nested envelopes. Genuine envelopes stay
// enforced; data-bearing shapes never do.

const wave12COwner = `{"id":42,"title":"alice private invoice title","note":"alice secret diary entry","balance":1234}`

func wave12CJudge(cross string) Result {
	return JudgeEnforcement(Input{
		Owner: Response{Status: 200, Body: wave12COwner},
		Cross: Response{Status: 200, Body: cross},
	})
}

func TestWave12CDuplicateAndFoldedKeysCannotHideData(t *testing.T) {
	for name, cross := range map[string]string{
		"dup data private then null": `{"error":"forbidden","data":{"note":"someone private diary text"},"data":null}`,
		"dup escaped data key":       "{\"data\":{\"note\":\"someone private diary text\"},\"\\u0064ata\":null}",
		"dup nested extensions":      `{"error":"forbidden","extensions":{"code":"A","code":"B"}}`,
		"dup error then null":        `{"error":"forbidden","error":null,"data":null}`,
		"folded DATA private":        `{"data":null,"DATA":{"note":"someone private diary text"}}`,
		"folded Message secret":      `{"Message":"someone private diary text","message":"ok","data":null}`,
		"folded Title secret":        `{"Title":"someone private diary","title":"ok","success":true}`,
	} {
		got := wave12CJudge(cross)
		if got.Verdict != Inconclusive {
			t.Errorf("%s: verdict = %s/%s, want inconclusive (never enforced)", name, got.Verdict, got.Rule)
		}
		if IsSoft200Error(Response{Status: 200, Body: cross}) {
			t.Errorf("%s: IsSoft200Error true for ambiguous body", name)
		}
	}
	// Folded collision beside an error indicator is partial.
	got := wave12CJudge(`{"error":"forbidden","DATA":{"note":"someone private diary text"},"data":null}`)
	if got.Verdict != Inconclusive || got.Rule != RulePartialData {
		t.Errorf("folded collision + error = %s/%s, want inconclusive/%s", got.Verdict, got.Rule, RulePartialData)
	}
	// Bool-only collision keeps the deterministic winner:
	// sorted keys put Success first, success:true wins, and
	// a no-data envelope stays enforced.
	got = wave12CJudge(`{"success":false,"Success":true,"data":null}`)
	if got.Verdict != Enforced {
		t.Errorf("bool collision = %s/%s, want enforced", got.Verdict, got.Rule)
	}
	// A 403 carrying a duplicate-key error body is not a
	// clean refusal either.
	got = JudgeEnforcement(Input{
		Owner: Response{Status: 200, Body: wave12COwner},
		Cross: Response{Status: 403, Body: `{"error":"forbidden","data":{"note":"someone private diary text"},"data":null}`},
	})
	if got.Verdict != Inconclusive {
		t.Errorf("403 dup body = %s/%s, want inconclusive", got.Verdict, got.Rule)
	}
}

func TestWave12CStringTypedEnvelopeFields(t *testing.T) {
	enforced := map[string]string{
		"string code 403":    `{"code":"403","message":"Forbidden"}`,
		"string status 403":  `{"status":"403","message":"Forbidden"}`,
		"string status 200":  `{"status":"200","data":null}`,
		"string code 200":    `{"code":"200","data":null}`,
		"error false string": `{"error":"false","data":null}`,
		"error zero string":  `{"error":"0","data":null}`,
		"string total zero":  `{"items":[],"total":"0"}`,
	}
	for name, cross := range enforced {
		if got := wave12CJudge(cross); got.Verdict != Enforced {
			t.Errorf("%s: verdict = %s/%s, want enforced", name, got.Verdict, got.Rule)
		}
	}
	inconclusive := map[string]string{
		"string total five":       `{"items":[],"total":"5"}`,
		"string code resource":    `{"code":"42","data":null}`,
		"success false string":    `{"success":"false","data":{"note":"someone private diary text"}}`,
		"ok zero":                 `{"ok":0,"data":{"note":"someone private diary text"}}`,
		"error false string data": `{"error":"false","data":{"note":"someone private diary text"}}`,
	}
	for name, cross := range inconclusive {
		if got := wave12CJudge(cross); got.Verdict != Inconclusive {
			t.Errorf("%s: verdict = %s/%s, want inconclusive", name, got.Verdict, got.Rule)
		}
	}
	// Failure spellings beside data are partial, not data.
	for _, cross := range []string{
		`{"success":"false","data":{"note":"someone private diary text"}}`,
		`{"ok":0,"data":{"note":"someone private diary text"}}`,
	} {
		if got := wave12CJudge(cross); got.Rule != RulePartialData {
			t.Errorf("%s rule = %s, want %s", cross, got.Rule, RulePartialData)
		}
	}
}

func TestWave12CCollectionWrappers(t *testing.T) {
	enforced := map[string]string{
		"spring page":      `{"content":[],"pageable":{"pageNumber":0,"pageSize":20,"offset":0,"paged":true,"sort":{"sorted":true,"unsorted":false,"empty":false}},"totalElements":0,"totalPages":0,"last":true,"size":20,"number":0,"sort":{"sorted":true,"unsorted":false,"empty":false},"numberOfElements":0,"first":true,"empty":true}`,
		"odata empty":      `{"@odata.context":"https://example.test/$metadata#invoices","value":[]}`,
		"entries empty":    `{"entries":[],"total":0}`,
		"rows empty":       `{"rows":[],"count":0}`,
		"list empty":       `{"list":[],"total":0}`,
		"hal empty":        `{"_embedded":{},"_links":{"self":{"href":"/invoices"}}}`,
		"jsonapi null":     `{"data":null,"links":{"self":"/invoices/42"},"meta":{"total":0}}`,
		"page meta empty":  `{"data":[],"page":1,"perPage":20,"totalPages":0}`,
		"response error":   `{"response":{"error":"forbidden"}}`,
		"result ok":        `{"result":"ok"}`,
		"data true":        `{"success":true,"data":true}`,
		"typename null":    `{"data":{"__typename":"Invoice","document":null}}`,
		"meta request id":  `{"data":null,"meta":{"requestId":"550e8400-e29b-41d4-a716-446655440000","total":0}}`,
		"fault apigee":     `{"fault":{"faultstring":"Access denied","detail":{"errorcode":"oauth.v2.AccessDenied"}}}`,
		"graphql ext code": `{"data":null,"errors":[{"message":"Forbidden","extensions":{"code":"FORBIDDEN"}}]}`,
	}
	for name, cross := range enforced {
		if got := wave12CJudge(cross); got.Verdict != Enforced {
			t.Errorf("%s: verdict = %s/%s, want enforced", name, got.Verdict, got.Rule)
		}
	}
	inconclusive := map[string]string{
		"content private + error": `{"error":"forbidden","content":{"note":"someone private diary text"}}`,
		"meta nested secret":      `{"data":null,"meta":{"note":"someone private diary text"}}`,
		"meta nested total":       `{"data":[],"meta":{"total":5}}`,
		"graphql meta secret":     `{"data":null,"errors":[{"message":"Forbidden"}],"meta":{"note":"someone private diary text"}}`,
		"person first last":       `{"first":"Alice","last":"Smith"}`,
		"result substantive":      `{"result":"alice secret diary"}`,
		"result state":            `{"result":"active"}`,
		"data number":             `{"success":true,"data":42}`,
		"typename title secret":   `{"data":{"__typename":"Invoice","title":"someone private diary"}}`,
		"fault extra content":     `{"fault":{"faultstring":"Access denied to alice private invoice title"}}`,
		"fault plus data":         `{"fault":{"faultstring":"Access denied"},"data":{"note":"someone private diary text"}}`,
		"spring total mismatch":   `{"content":[],"totalElements":5,"totalPages":1,"number":0,"size":20}`,
	}
	for name, cross := range inconclusive {
		if got := wave12CJudge(cross); got.Verdict != Inconclusive {
			t.Errorf("%s: verdict = %s/%s, want inconclusive (never enforced)", name, got.Verdict, got.Rule)
		}
	}
}

func TestWave12CNestedEnvelopeIdenticalProof(t *testing.T) {
	for name, cross := range map[string]string{
		"double wrapped":   `{"data":{"data":` + wave12COwner + `}}`,
		"content wrapped":  `{"content":` + wave12COwner + `}`,
		"value wrapped":    `{"value":` + wave12COwner + `}`,
		"response wrapped": `{"response":{"data":` + wave12COwner + `}}`,
		"embedded wrapped": `{"_embedded":` + wave12COwner + `}`,
		"nested array":     `[[` + wave12COwner + `]]`,
	} {
		got := wave12CJudge(cross)
		if got.Verdict != Bypassed || got.Rule != RuleIdenticalBody {
			t.Errorf("%s: verdict = %s/%s, want bypassed/%s", name, got.Verdict, got.Rule, RuleIdenticalBody)
		}
	}
	// Owner wrapped, cross bare unwraps the same way.
	got := JudgeEnforcement(Input{
		Owner: Response{Status: 200, Body: `{"content":` + wave12COwner + `}`},
		Cross: Response{Status: 200, Body: wave12COwner},
	})
	if got.Verdict != Bypassed || got.Rule != RuleIdenticalBody {
		t.Errorf("owner content-wrapped = %s/%s, want bypassed/%s", got.Verdict, got.Rule, RuleIdenticalBody)
	}
	// A generic body double-wrapped is still not proof.
	generic := `{"role":"user"}`
	got = JudgeEnforcement(Input{
		Owner: Response{Status: 200, Body: generic},
		Cross: Response{Status: 200, Body: `{"data":{"data":` + generic + `}}`},
	})
	if got.Verdict == Bypassed {
		t.Errorf("generic double-wrapped judged bypassed: %+v", got)
	}
	// Wrapper-stacked bodies stay bounded and deterministic.
	stacked := wave12COwner
	for i := 0; i < 40; i++ {
		stacked = `{"data":` + stacked + `}`
	}
	first := wave12CJudge(stacked)
	if again := wave12CJudge(stacked); again != first {
		t.Errorf("stacked wrapper not deterministic: %+v vs %+v", first, again)
	}
}

func TestWave12COversizedErrorHead(t *testing.T) {
	huge := strings.Repeat("x", MaxParseBytes)
	enforced := map[string]string{
		"success spaced":    `{"success" : false,"message":"` + huge + `"}`,
		"status first":      `{"status":403,"message":"` + huge + `"}`,
		"code string first": `{"code":"403","message":"` + huge + `"}`,
		"message first":     `{"message":"Access denied","detail":"` + huge + `"}`,
		"fault first":       `{"fault":{"faultstring":"Access denied","detail":"` + huge + `"}}`,
		"error extensions":  `{"error":"forbidden","extensions":{"code":"FORBIDDEN"},"detail":"` + huge + `"}`,
		"error invoice nil": `{"error":"forbidden","invoice":null,"detail":"` + huge + `"}`,
		"error stack":       `{"error":"forbidden","stack":"` + huge + `"}`,
	}
	for name, cross := range enforced {
		if got := wave12CJudge(cross); got.Verdict != Enforced || got.Rule != RuleSoft200Error {
			t.Errorf("%s: verdict = %s/%s, want enforced/%s", name, got.Verdict, got.Rule, RuleSoft200Error)
		}
	}
	inconclusive := map[string]string{
		"error plus invoice object": `{"error":"forbidden","invoice":{"note":"` + huge + `"}}`,
		"error plus note string":    `{"error":"forbidden","note":"` + huge + `"}`,
		"error plus content":        `{"error":"forbidden","content":{"note":"` + huge + `"}}`,
		"error plus ids array":      `{"error":"forbidden","ids":[42],"detail":"` + huge + `"}`,
		"success plus invoice":      `{"success":false,"invoice":{"note":"` + huge + `"}}`,
		"message plus invoice":      `{"message":"Access denied","invoice":{"note":"` + huge + `"}}`,
	}
	for name, cross := range inconclusive {
		if got := wave12CJudge(cross); got.Verdict != Inconclusive || got.Rule != RuleBodyTooLarge {
			t.Errorf("%s: verdict = %s/%s, want inconclusive/%s", name, got.Verdict, got.Rule, RuleBodyTooLarge)
		}
	}
}

// Nested folded collisions at every level must not make
// the shape walk exponential (fuzz-found this wave: the
// first collision check re-walked colliding subtrees).
// Likewise an oversized head full of quotes must not make
// the head scan quadratic.
func TestWave12CNestedCollisionWalkIsNotExponential(t *testing.T) {
	body := `{"note":"someone private diary text"}`
	for i := 0; i < 12; i++ { // body doubles each level; stays under MaxParseBytes
		body = `{"data":` + body + `,"DATA":` + body + `}`
	}
	start := time.Now()
	got := wave12CJudge(body)
	if elapsed := time.Since(start); elapsed > 2*time.Second {
		t.Fatalf("nested collision judge took %v; shape walk must be linear", elapsed)
	}
	if got.Verdict != Inconclusive {
		t.Fatalf("nested collision verdict = %s/%s, want inconclusive", got.Verdict, got.Rule)
	}

	head := `{"error":"forbidden","detail":"` +
		strings.Repeat(`\"x\":1,`, 8000) + strings.Repeat("x", MaxParseBytes) + `"}`
	start = time.Now()
	got = wave12CJudge(head)
	if elapsed := time.Since(start); elapsed > 2*time.Second {
		t.Fatalf("quote-heavy oversized head judge took %v; head scan must be linear", elapsed)
	}
	if got.Verdict != Enforced {
		t.Fatalf("quote-heavy error head verdict = %s/%s, want enforced", got.Verdict, got.Rule)
	}
	// An escaped quote in an earlier string value must not
	// shift quote pairing and hide a structural data key.
	got = wave12CJudge(`{"error":"a \" b","invoice":{"note":"someone private diary text"},"detail":"` +
		strings.Repeat("x", MaxParseBytes) + `"}`)
	if got.Verdict != Inconclusive {
		t.Fatalf("escaped-quote head verdict = %s/%s, want inconclusive", got.Verdict, got.Rule)
	}
}

// An ampersand-heavy body with no semicolons must not make
// the canary entity decode quadratic (fuzz-found this wave).
func TestWave12CAmpersandBodyDecodeIsLinear(t *testing.T) {
	cross := strings.Repeat("&", 200000)
	start := time.Now()
	got := JudgeEnforcement(Input{
		Owner:  Response{Status: 200, Body: wave12COwner},
		Cross:  Response{Status: 200, Body: cross},
		Canary: "canary-abc-123",
	})
	if elapsed := time.Since(start); elapsed > 2*time.Second {
		t.Fatalf("ampersand body judge took %v; entity decode must be linear", elapsed)
	}
	if got.Verdict == Bypassed {
		t.Fatalf("ampersand body judged bypassed: %+v", got)
	}
	// Entities still decode for canary proof.
	got = JudgeEnforcement(Input{
		Owner:  Response{Status: 200, Body: wave12COwner},
		Cross:  Response{Status: 200, Body: `{"note":"canary&#45;abc&#x2d;123"}`},
		Canary: "canary-abc-123",
	})
	if got.Verdict != Bypassed || got.Rule != RuleCanaryMarker {
		t.Fatalf("entity canary = %s/%s, want bypassed/%s", got.Verdict, got.Rule, RuleCanaryMarker)
	}
}

// Invalid JSON inside a nested structure must not wedge
// the duplicate-key walk (fuzz-found this wave: the parent
// loop retried dec.More() on a wedged decoder forever).
func TestWave12CInvalidNestedJSONDoesNotHang(t *testing.T) {
	for _, cross := range []string{
		strings.Repeat("[", 1000) + strings.Repeat("&", 500) +
			strings.Repeat("[", 500) + `{"error":"forbidden","code":403}`,
		`{"data":[1,2,&]}`,
		`[{"error":"forbidden"},&]`,
		`{"error":&}`,
	} {
		start := time.Now()
		got := wave12CJudge(cross)
		if elapsed := time.Since(start); elapsed > 2*time.Second {
			t.Fatalf("invalid nested body judge took %v", elapsed)
		}
		if got.Verdict == Bypassed {
			t.Fatalf("invalid nested body judged bypassed: %+v", got)
		}
	}
}
