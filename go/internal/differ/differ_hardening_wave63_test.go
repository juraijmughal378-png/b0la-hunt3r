package differ

import (
	"encoding/base64"
	"strings"
	"testing"
	"time"
	"unicode/utf8"

	"github.com/juraijmughal378-png/b0la-hunt3r/go/internal/jsonx"
)

// Wave 63 hardening. Every case here failed against the pre-wave
// differ (probe run 2026-12-17): ID/volatile classification was
// spelling-sensitive, secret-named and embedded secrets leaked
// into normalised output and diff excerpts, null/empty/bool
// state was erased by wholesale masking, numbers compared by
// literal, difference order followed source key order, dotted
// keys produced ambiguous paths, NormalizeValue panicked on a
// nil Object and skipped plain maps, and canary-heavy text
// normalised quadratically. No existing pin was changed; the
// wholesale-masking doc comment was narrowed (state/structure
// preserved) with the rationale in the package doc.

// Field-name spelling must not change a field's class, and
// lookalike names must stay content.
func TestWave63KeySpellingClassification(t *testing.T) {
	hexA, hexB := strings.Repeat("a", 32), strings.Repeat("b", 32)
	// ID spellings: different hex IDs stay different.
	for _, key := range []string{
		"owner-id", " owner_id ", "iD", "ownerid", "owner.id",
		"owner\u200b_id", "ｏｗｎｅｒ＿ｉｄ", "ownerId", "OWNER_ID",
		// ID-shaped wins over session/secret naming.
		"csrf_id", "token_id", "api_key_id", "nonce_id",
	} {
		a := `{"` + key + `":"` + hexA + `"}`
		b := `{"` + key + `":"` + hexB + `"}`
		if Diff(a, b).Equal {
			t.Errorf("id key %q: different hex ids normalised equal", key)
		}
	}
	// Volatile spellings: counters/timestamps rotate away.
	for _, key := range []string{
		"view-count", " view_count ", "view count", "created-at",
		"createdAt", "createdat", "viewCount",
	} {
		a := `{"` + key + `":1,"id":7}`
		b := `{"` + key + `":99,"id":7}`
		if !Diff(a, b).Equal {
			t.Errorf("volatile key %q: rotation reported as diff", key)
		}
	}
	// Lookalikes are content, never masked.
	for _, pair := range [][2]string{
		{`{"account":111}`, `{"account":222}`},
		{`{"discount":10}`, `{"discount":20}`},
		{`{"format":"pdf"}`, `{"format":"docx"}`},
		{`{"secret_question":"first pet?"}`, `{"secret_question":"city?"}`},
		{`{"token_type":"Bearer"}`, `{"token_type":"MAC"}`},
		{`{"password_hint":"hint one"}`, `{"password_hint":"hint two"}`},
		{`{"secretary":"alice"}`, `{"secretary":"bob"}`},
	} {
		if Diff(pair[0], pair[1]).Equal {
			t.Errorf("lookalike field normalised equal: %s vs %s", pair[0], pair[1])
		}
	}
	// session_id is a credential: rotation masks, state does not.
	if !Diff(`{"session_id":"fixture-sess-aaaa"}`, `{"session_id":"fixture-sess-bbbb"}`).Equal {
		t.Error("session_id rotation reported as diff")
	}
	if Diff(`{"session_id":null}`, `{"session_id":"fixture-sess-aaaa"}`).Equal {
		t.Error("session_id null vs value normalised equal")
	}
}

// Secret-named values, embedded secrets and secret-shaped keys
// never appear in normalised output or diff excerpts.
func TestWave63SecretValuesNeverLeak(t *testing.T) {
	for _, key := range []string{
		"password", "api_key", "access_token", "refresh_token",
		"authorization", "client_secret", "private_key",
		"session_id", "token", "cookie", "otp",
	} {
		a := `{"` + key + `":"fixture-secret-aaaa","v":1}`
		b := `{"` + key + `":"fixture-secret-bbbb","v":2}`
		if strings.Contains(NormalizeBody(a), "fixture-secret") {
			t.Errorf("secret key %q leaked in NormalizeBody: %s", key, NormalizeBody(a))
		}
		for _, d := range Diff(a, b).Differences {
			if strings.Contains(d.A+d.B+d.Path, "fixture-secret") {
				t.Errorf("secret key %q leaked in diff %+v", key, d)
			}
		}
		// Rotation alone is not a difference.
		c := `{"` + key + `":"fixture-secret-bbbb","v":1}`
		if !Diff(a, c).Equal {
			t.Errorf("secret key %q rotation reported as diff", key)
		}
	}
	jwtA, jwtB := hardeningJWT("alice"), hardeningJWT("bob")
	embedded := [][2]string{
		{`{"note":"auth Bearer fixture-bearer-aaaa end","v":1}`,
			`{"note":"auth Bearer fixture-bearer-bbbb end","v":2}`},
		{`{"note":"password=fixture-pw-aaaa","v":1}`,
			`{"note":"password=fixture-pw-bbbb","v":2}`},
		{`{"note":"tok ` + jwtA + ` end","v":1}`,
			`{"note":"tok ` + jwtB + ` end","v":2}`},
		{`{"note":"https://user:fixture-pw-aaaa@example.com/x","v":1}`,
			`{"note":"https://user:fixture-pw-bbbb@example.com/x","v":2}`},
		{"password=fixture-pw-aaaa hello", "password=fixture-pw-bbbb hello"},
		{"Authorization: Bearer fixture-bearer-aaaa",
			"Authorization: Bearer fixture-bearer-bbbb"},
		{"Cookie: session=fixture-sess-aaaa; theme=dark",
			"Cookie: session=fixture-sess-bbbb; theme=dark"},
		{"tok_" + strings.Repeat("a", 32) + " end",
			"tok_" + strings.Repeat("b", 32) + " end"},
	}
	for _, pair := range embedded {
		normalised := NormalizeBody(pair[0])
		if strings.Contains(normalised, "fixture-") || strings.Contains(normalised, jwtA) {
			t.Errorf("embedded secret in NormalizeBody: %s", normalised)
		}
		for _, d := range Diff(pair[0], pair[1]).Differences {
			if strings.Contains(d.A+d.B, "fixture-") || strings.Contains(d.A+d.B, jwtA) {
				t.Errorf("embedded secret leaked in diff %+v", d)
			}
		}
	}
	// A canary under a masked key survives as the marker alone:
	// the difference is kept, the surrounding secret is not.
	markerA := "b0la-canary-" + strings.Repeat("a", 32)
	markerB := "b0la-canary-" + strings.Repeat("b", 32)
	a := `{"password":"fixture-secret ` + markerA + `"}`
	b := `{"password":"fixture-secret ` + markerB + `"}`
	if Diff(a, b).Equal {
		t.Error("canary difference under secret key normalised away")
	}
	if got := NormalizeBody(a); !strings.Contains(got, markerA) ||
		strings.Contains(got, "fixture-secret") {
		t.Errorf("canary under secret key: NormalizeBody = %s", got)
	}
	// A secret-shaped KEY is hashed in output and path, while
	// distinct keys stay distinct.
	hexKeyA, hexKeyB := strings.Repeat("a", 32), strings.Repeat("b", 32)
	if got := NormalizeBody(`{"` + hexKeyA + `":1}`); strings.Contains(got, hexKeyA) {
		t.Errorf("secret-shaped key leaked in NormalizeBody: %s", got)
	}
	res := Diff(`{"`+hexKeyA+`":1}`, `{"`+hexKeyB+`":1}`)
	if res.Equal {
		t.Error("distinct secret-shaped keys normalised equal")
	}
	for _, d := range res.Differences {
		if strings.Contains(d.Path, hexKeyA) || strings.Contains(d.Path, hexKeyB) {
			t.Errorf("secret-shaped key leaked in path %+v", d)
		}
	}
}

// Masking erases rotating values, never state or structure.
func TestWave63MaskingPreservesStateAndStructure(t *testing.T) {
	for _, pair := range [][2]string{
		{`{"deleted_at":null}`, `{"deleted_at":"2026-12-01T10:00:00Z"}`},
		{`{"verified_at":false}`, `{"verified_at":"2026-12-01T10:00:00Z"}`},
		{`{"csrf_token":null}`, `{"csrf_token":"fixture-csrf"}`},
		{`{"csrf_token":""}`, `{"csrf_token":"fixture-csrf"}`},
		{`{"password":null}`, `{"password":"fixture-secret"}`},
		// A likes array of users is content, not a counter.
		{`{"likes":["alice"]}`, `{"likes":["bob"]}`},
		{`{"likes":[{"id":1}]}`, `{"likes":[{"id":2}]}`},
		// Secret containers keep their shape/length.
		{`{"tokens":["fixture-a"]}`, `{"tokens":["fixture-a","fixture-b"]}`},
	} {
		if Diff(pair[0], pair[1]).Equal {
			t.Errorf("state/structure difference normalised equal: %s vs %s",
				pair[0], pair[1])
		}
	}
	// Rotating values inside containers still mask.
	for _, pair := range [][2]string{
		{`{"created_at":{"$date":"2026-12-01T10:00:00Z"}}`,
			`{"created_at":{"$date":"2026-12-15T10:00:00Z"}}`},
		{`{"tokens":["fixture-a","fixture-b"]}`,
			`{"tokens":["fixture-c","fixture-d"]}`},
		{`{"password":{"value":"fixture-a"}}`,
			`{"password":{"value":"fixture-b"}}`},
		{`{"deleted_at":null,"id":7}`, `{"deleted_at":null,"id":7}`},
	} {
		if !Diff(pair[0], pair[1]).Equal {
			t.Errorf("rotation inside container reported as diff: %s vs %s",
				pair[0], pair[1])
		}
	}
	// An ID container's plain leaves are identifiers.
	hexA, hexB := strings.Repeat("a", 64), strings.Repeat("b", 64)
	if Diff(`{"owner_id":{"value":"`+hexA+`"}}`,
		`{"owner_id":{"value":"`+hexB+`"}}`).Equal {
		t.Error("hex inside ID container normalised equal")
	}
}

// Determinism: key order, input reversal, numeric spelling and
// path escaping never change the verdict or the report shape.
func TestWave63DeterminismAndNumericEquality(t *testing.T) {
	r1 := Diff(`{"b":1,"a":1}`, `{"b":2,"a":2}`)
	r2 := Diff(`{"a":1,"b":1}`, `{"a":2,"b":2}`)
	if len(r1.Differences) != 2 || len(r2.Differences) != 2 ||
		r1.Differences[0].Path != "a" || r2.Differences[0].Path != "a" {
		t.Fatalf("diff order depends on key order: %+v vs %+v",
			r1.Differences, r2.Differences)
	}
	// Reversed inputs: same paths in same order, kinds swapped.
	fwd := Diff(`{"a":1,"b":2}`, `{"a":1,"c":3}`)
	rev := Diff(`{"a":1,"c":3}`, `{"a":1,"b":2}`)
	if len(fwd.Differences) != 2 || len(rev.Differences) != 2 {
		t.Fatalf("reversed diff shape: %+v vs %+v", fwd, rev)
	}
	for i := range fwd.Differences {
		if fwd.Differences[i].Path != rev.Differences[i].Path {
			t.Fatalf("reversed diff paths differ: %+v vs %+v",
				fwd.Differences, rev.Differences)
		}
	}
	if fwd.Differences[0].Kind != "removed" || rev.Differences[0].Kind != "added" {
		t.Fatalf("reversed kinds not swapped: %+v vs %+v",
			fwd.Differences, rev.Differences)
	}
	// Numbers compare by value, exactly.
	for _, pair := range [][2]string{
		{`{"v":1.0}`, `{"v":1}`},
		{`{"v":1e2}`, `{"v":100}`},
		{`{"v":-0}`, `{"v":0}`},
		{`{"v":1.50}`, `{"v":1.5}`},
		{`{"v":1e1000000}`, `{"v":10e999999}`},
	} {
		if !Diff(pair[0], pair[1]).Equal {
			t.Errorf("numeric spellings differ: %s vs %s", pair[0], pair[1])
		}
	}
	if Diff(`{"v":9007199254740993}`, `{"v":9007199254740994}`).Equal {
		t.Error("distinct big integers normalised equal (float rounding?)")
	}
	// Dotted and empty keys cannot be confused with nesting.
	dotted := Diff(`{"a.b":1}`, `{"a.b":2}`)
	nested := Diff(`{"a":{"b":1}}`, `{"a":{"b":2}}`)
	if len(dotted.Differences) != 1 || len(nested.Differences) != 1 ||
		dotted.Differences[0].Path != `a\.b` ||
		nested.Differences[0].Path != "a.b" {
		t.Fatalf("ambiguous paths: %+v vs %+v",
			dotted.Differences, nested.Differences)
	}
	empty := Diff(`{"":1}`, `{"":2}`)
	if len(empty.Differences) != 1 || empty.Differences[0].Path != `""` {
		t.Fatalf("empty key path: %+v", empty.Differences)
	}
	// BOM, padded/lowercase ISO, padded JWT segments.
	if !Diff("\ufeff{\"id\":7}", `{"id":7}`).Equal {
		t.Error("BOM body differs from plain JSON")
	}
	if !Diff(`{"seen":" 2026-12-01t10:00:00z "}`,
		`{"seen":"2026-12-15T10:00:00Z"}`).Equal {
		t.Error("padded lowercase ISO not masked")
	}
	if Diff(`{"seen":"9999-99-99T99:99:99Z"}`,
		`{"seen":"8888-88-88T88:88:88Z"}`).Equal {
		t.Error("invalid ISO lookalike masked as timestamp")
	}
	header := base64.URLEncoding.EncodeToString(
		[]byte(`{"alg":"HS256","typ":"JWT","kid":"x"}`))
	payload := base64.URLEncoding.EncodeToString([]byte(`{"sub":"alice"}`))
	paddedJWT := header + "." + payload + ".c2ln"
	if !strings.Contains(paddedJWT, "=") {
		t.Fatalf("fixture JWT %q has no padding to test", paddedJWT)
	}
	if !Diff(`{"hint":"`+paddedJWT+`"}`,
		`{"hint":"`+hardeningJWT("bob")+`"}`).Equal {
		t.Error("padded-segment JWT not masked")
	}
}

// Empty, malformed, cyclic and huge inputs terminate bounded.
func TestWave63RobustnessHugeAndMalformed(t *testing.T) {
	if !Diff("", "").Equal || Diff("", "null").Equal {
		t.Error("empty body handling wrong")
	}
	if !Diff("{", "{").Equal || Diff("{", "}").Equal {
		t.Error("malformed body handling wrong")
	}
	deep := strings.Repeat("[", 5000) + strings.Repeat("]", 5000)
	if !Diff(deep, deep).Equal {
		t.Error("deeply nested identical bodies differ")
	}
	// Nil Object must not panic; plain maps are normalised and
	// the input tree is not mutated.
	if got := NormalizeValue((*jsonx.Object)(nil)); got != nil {
		t.Errorf("NormalizeValue(nil Object) = %v, want nil", got)
	}
	plain := map[string]any{"csrf_token": "fixture-csrf", "id": "x"}
	if got := render(NormalizeValue(plain)); strings.Contains(got, "fixture-csrf") {
		t.Errorf("plain map not normalised: %s", got)
	}
	if plain["csrf_token"] != "fixture-csrf" {
		t.Error("NormalizeValue mutated its input")
	}
	// Cyclic hand-built values terminate at the depth cap.
	cyclic := []any{nil}
	cyclic[0] = cyclic
	if got := render(NormalizeValue(cyclic)); !strings.Contains(got, maskDeep) {
		t.Errorf("cyclic value not depth-capped: %.80s", got)
	}
	// Duplicate Keys render once. (The stringly-typed id
	// canonicalises to the number 7, 2026-12-26.)
	dup := &jsonx.Object{
		Keys:   []string{"id", "id"},
		Values: map[string]any{"id": "7"},
	}
	if got := render(NormalizeValue(dup)); got != `{"id":7}` {
		t.Errorf("duplicate keys normalised to %s", got)
	}
	// Canary-heavy text: linear, not quadratic (pre-wave this
	// fixture took ~650ms; the bound is deliberately generous).
	var sb strings.Builder
	for i := 0; i < 4000; i++ {
		sb.WriteString("x b0la-canary-")
		sb.WriteString(strings.Repeat("a", 32))
		sb.WriteString(" ")
	}
	body := sb.String()
	start := time.Now()
	_ = NormalizeBody(body)
	if elapsed := time.Since(start); elapsed > 2*time.Second {
		t.Fatalf("canary-heavy NormalizeBody (%d bytes) took %v",
			len(body), elapsed)
	} else {
		t.Logf("canary-heavy %d bytes in %v", len(body), elapsed)
	}
	// A huge removed subtree yields a bounded excerpt.
	huge := `{"gone":"` + strings.Repeat("x", 200_000) + `","id":7}`
	res := Diff(huge, `{"id":7}`)
	if len(res.Differences) != 1 ||
		len(res.Differences[0].A) > maxExcerpt+len("…") {
		t.Fatalf("huge removed excerpt unbounded: %+v", res.Differences)
	}
	// Truncation never splits a rune.
	if got := truncate(strings.Repeat("€", 100)); !utf8.ValidString(got) {
		t.Errorf("truncate split a rune: %q", got)
	}
}
