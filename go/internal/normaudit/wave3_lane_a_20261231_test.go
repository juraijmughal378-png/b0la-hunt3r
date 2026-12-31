package normaudit

import (
	"encoding/json"
	"fmt"
	"strings"
	"testing"
)

// Wave3 lane A adversarial hardening, 2026-12-31.
// Every refusal is paired with a positive control.

const wave3Marker = "alice-private-note-xyz"

func wave3Case() Case {
	return Case{
		ID: "wave3", Method: "GET", Path: "/orders/101",
		Owner: "alice", Attacker: "bob",
		PrivatePaths:   []string{"$.note"},
		PrivateMarkers: []string{wave3Marker},
		OwnerResponse:  resp(`{"note":"` + wave3Marker + `"}`),
		AttackerResp:   resp(`{"note":"` + wave3Marker + `"}`),
	}
}

func wave3Verdict(t *testing.T, c Case) Row {
	t.Helper()
	rep, err := Build(Input{Cases: []Case{c}}, Options{})
	if err != nil {
		t.Fatal(err)
	}
	raw, err := json.Marshal(rep)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := ParseReport(raw); err != nil {
		t.Fatalf("Build report does not round-trip: %v", err)
	}
	return rep.Rows[0]
}

// A dotted/index key and its nested/array spelling
// flatten to one leaf path; overwriting erased the
// private leaf and rated the case safe.
func TestWave3FlattenCollisionInconclusive(t *testing.T) {
	c := wave3Case()
	c.OwnerResponse = resp(`{"note":"` + wave3Marker + `","a":{"b":"` + wave3Marker + `"},"a.b":"redacted"}`)
	c.AttackerResp = resp(`{"note":"` + wave3Marker + `","a":{"b":"redacted"},"a.b":"redacted"}`)
	if row := wave3Verdict(t, c); row.Verdict != "inconclusive" {
		t.Fatalf("dotted collision verdict %s %+v", row.Verdict, row)
	}
	c.OwnerResponse = resp(`{"note":"` + wave3Marker + `","items":["` + wave3Marker + `"],"items[0]":"redacted"}`)
	c.AttackerResp = resp(`{"note":"` + wave3Marker + `","items":["redacted"],"items[0]":"redacted"}`)
	if row := wave3Verdict(t, c); row.Verdict != "inconclusive" {
		t.Fatalf("index-key collision verdict %s %+v", row.Verdict, row)
	}
	// Positive control: dotted key alone still audits.
	c = wave3Case()
	c.OwnerResponse = resp(`{"a.b":"` + wave3Marker + `"}`)
	c.AttackerResp = resp(`{"a.b":"redacted"}`)
	c.IgnorePaths = []string{"$.a"}
	if row := wave3Verdict(t, c); row.Verdict != "dangerous_normalisation" {
		t.Fatalf("dotted-key control verdict %s %+v", row.Verdict, row)
	}
	// Collision plus a rule stripping the private path
	// is dangerous on its face, parseable or not.
	c = wave3Case()
	c.OwnerResponse = resp(`{"note":"x","a":{"b":"y"},"a.b":"z"}`)
	c.AttackerResp = resp(`{"note":"redacted"}`)
	c.IgnorePaths = []string{"$.note"}
	if row := wave3Verdict(t, c); row.Verdict != "dangerous_normalisation" {
		t.Fatalf("collision+strip verdict %s %+v", row.Verdict, row)
	}
}

// Identity echo must not explain role/quantity diffs
// that merely equal generic or numeric labels.
func TestWave3IdentityEchoGuards(t *testing.T) {
	c := wave3Case()
	c.Owner, c.Attacker = "1", "2"
	c.OwnerResponse = resp(`{"note":"` + wave3Marker + `","quantity":1}`)
	c.AttackerResp = resp(`{"note":"` + wave3Marker + `","quantity":2}`)
	if row := wave3Verdict(t, c); row.Verdict != "unexplained_difference" {
		t.Fatalf("quantity echo verdict %s %+v", row.Verdict, row)
	}
	c.Owner, c.Attacker = "admin", "user"
	c.OwnerResponse = resp(`{"note":"` + wave3Marker + `","role":"admin"}`)
	c.AttackerResp = resp(`{"note":"` + wave3Marker + `","role":"user"}`)
	if row := wave3Verdict(t, c); row.Verdict != "unexplained_difference" {
		t.Fatalf("role echo verdict %s %+v", row.Verdict, row)
	}
	c.Owner, c.Attacker = "owner", "viewer"
	c.OwnerResponse = resp(`{"note":"` + wave3Marker + `","accessLevel":"owner"}`)
	c.AttackerResp = resp(`{"note":"` + wave3Marker + `","accessLevel":"viewer"}`)
	if row := wave3Verdict(t, c); row.Verdict != "unexplained_difference" {
		t.Fatalf("access-level echo verdict %s %+v", row.Verdict, row)
	}
	// Positive controls: distinctive string echo and
	// numeric echo on an identity path still explain.
	c = wave3Case()
	c.OwnerResponse = resp(`{"note":"` + wave3Marker + `","viewer":"alice"}`)
	c.AttackerResp = resp(`{"note":"` + wave3Marker + `","viewer":"bob"}`)
	if row := wave3Verdict(t, c); row.Verdict != "safe_normalisation" {
		t.Fatalf("viewer echo control verdict %s %+v", row.Verdict, row)
	}
	c.Owner, c.Attacker = "101", "202"
	c.OwnerResponse = resp(`{"note":"` + wave3Marker + `","ownerId":101}`)
	c.AttackerResp = resp(`{"note":"` + wave3Marker + `","ownerId":202}`)
	if row := wave3Verdict(t, c); row.Verdict != "safe_normalisation" {
		t.Fatalf("ownerId echo control verdict %s %+v", row.Verdict, row)
	}
	// A bare "id" suffix is not an identity path.
	c.OwnerResponse = resp(`{"note":"` + wave3Marker + `","valid":101}`)
	c.AttackerResp = resp(`{"note":"` + wave3Marker + `","valid":202}`)
	if row := wave3Verdict(t, c); row.Verdict != "unexplained_difference" {
		t.Fatalf("valid echo verdict %s %+v", row.Verdict, row)
	}
	c.OwnerResponse = resp(`{"note":"` + wave3Marker + `","userid":101}`)
	c.AttackerResp = resp(`{"note":"` + wave3Marker + `","userid":202}`)
	if row := wave3Verdict(t, c); row.Verdict != "safe_normalisation" {
		t.Fatalf("userid echo control verdict %s %+v", row.Verdict, row)
	}
}

// An attacker-own record at a different status is not
// comparable echo evidence.
func TestWave3AttackerOwnStatusBinding(t *testing.T) {
	for _, status := range []int{403, 500} {
		c := wave3Case()
		c.OwnerResponse = resp(`{"note":"` + wave3Marker + `","email":"alice@x.test"}`)
		c.AttackerResp = resp(`{"note":"` + wave3Marker + `","email":"redacted"}`)
		own := Response{Status: status, Body: `{"email":"redacted"}`}
		c.AttackerOwn = &own
		if row := wave3Verdict(t, c); row.Verdict != "risky_normalisation" {
			t.Fatalf("own status %d verdict %s %+v", status, row.Verdict, row)
		}
	}
	// Positive control: same-status own record echoes.
	c := wave3Case()
	c.OwnerResponse = resp(`{"note":"` + wave3Marker + `","email":"alice@x.test"}`)
	c.AttackerResp = resp(`{"note":"` + wave3Marker + `","email":"bob@x.test"}`)
	own := resp(`{"email":"bob@x.test"}`)
	c.AttackerOwn = &own
	if row := wave3Verdict(t, c); row.Verdict != "safe_normalisation" {
		t.Fatalf("own echo control verdict %s %+v", row.Verdict, row)
	}
}

// A non-success owner baseline is risky, never safe.
func TestWave3OwnerBaselineStatus(t *testing.T) {
	for _, status := range []int{301, 401, 403, 500} {
		c := wave3Case()
		c.OwnerResponse = Response{Status: status,
			Body: `{"note":"` + wave3Marker + `","viewer":"alice"}`}
		c.AttackerResp = resp(`{"note":"` + wave3Marker + `","viewer":"bob"}`)
		if row := wave3Verdict(t, c); row.Verdict != "risky_normalisation" {
			t.Errorf("owner status %d verdict %s %+v", status, row.Verdict, row)
		}
	}
	// Positive controls: owner 201 and attacker 403
	// (defended shape) judge normally.
	c := wave3Case()
	c.OwnerResponse = Response{Status: 201,
		Body: `{"note":"` + wave3Marker + `","viewer":"alice"}`}
	c.AttackerResp = resp(`{"note":"` + wave3Marker + `","viewer":"bob"}`)
	if row := wave3Verdict(t, c); row.Verdict != "safe_normalisation" {
		t.Fatalf("owner 201 control verdict %s %+v", row.Verdict, row)
	}
	c = wave3Case()
	c.AttackerResp = Response{Status: 403, Body: `{"error":"forbidden"}`}
	if row := wave3Verdict(t, c); row.Verdict != "unexplained_difference" {
		t.Fatalf("attacker 403 control verdict %s %+v", row.Verdict, row)
	}
	// Dangerous still outranks a bad owner baseline.
	c = wave3Case()
	c.OwnerResponse = Response{Status: 401, Body: `{"note":"` + wave3Marker + `"}`}
	c.AttackerResp = resp(`{"note":"redacted"}`)
	c.IgnorePaths = []string{"$.note"}
	if row := wave3Verdict(t, c); row.Verdict != "dangerous_normalisation" {
		t.Fatalf("dangerous precedence verdict %s %+v", row.Verdict, row)
	}
}

// Respelled private keys and markers are still private.
func TestWave3RespelledPrivateDangerous(t *testing.T) {
	for name, key := range map[string]string{
		"case": "NOTE", "fullwidth": "ｎｏｔｅ", "homoglyph": "nоte",
	} {
		c := wave3Case()
		c.PrivateMarkers = nil
		c.OwnerResponse = resp(fmt.Sprintf(`{"note":"secret-a",%q:"secret-a"}`, key))
		c.AttackerResp = resp(fmt.Sprintf(`{"note":"secret-a",%q:"redacted"}`, key))
		c.IgnorePaths = []string{"$." + key}
		if row := wave3Verdict(t, c); row.Verdict != "dangerous_normalisation" {
			t.Errorf("%s key verdict %s %+v", name, row.Verdict, row)
		}
	}
	for name, value := range map[string]string{
		"vs16":         "alice-private-note-xy\ufe0fz",
		"tag":          "alice-private-note-xy\U000e0041z",
		"deprecated":   "alice-private-note-xy\u206az",
		"underscore":   "alice_private_note_xyz",
		"spaces":       "alice private note xyz",
		"dots":         "alice.private.note.xyz",
		"concatenated": "aliceprivatenotexyz",
	} {
		c := wave3Case()
		c.PrivatePaths = nil
		body, _ := json.Marshal(map[string]string{"field": value})
		c.OwnerResponse = resp(string(body))
		c.AttackerResp = resp(`{"field":"redacted"}`)
		c.IgnorePaths = []string{"$.field"}
		if row := wave3Verdict(t, c); row.Verdict != "dangerous_normalisation" {
			t.Errorf("marker %s verdict %s %+v", name, row.Verdict, row)
		}
	}
	// Positive control: an unrelated respelled value
	// ignored by rule is risky, not dangerous.
	c := wave3Case()
	c.PrivatePaths = nil
	c.OwnerResponse = resp(`{"field":"some-other-value"}`)
	c.AttackerResp = resp(`{"field":"redacted"}`)
	c.IgnorePaths = []string{"$.field"}
	if row := wave3Verdict(t, c); row.Verdict != "risky_normalisation" {
		t.Fatalf("unrelated ignore control verdict %s %+v", row.Verdict, row)
	}
}

// Credential-expiry names are not volatile by name.
func TestWave3CredentialExpiryNotVolatile(t *testing.T) {
	for _, field := range []string{"otpTimestamp", "authTimestamp",
		"apiKeyTimestamp", "bearerExpiresAt", "pinExpiresAt",
		"oauthTimestamp", "pincodeExpiresAt"} {
		c := wave3Case()
		c.OwnerResponse = resp(fmt.Sprintf(`{"note":%q,%q:"a1"}`, wave3Marker, field))
		c.AttackerResp = resp(fmt.Sprintf(`{"note":%q,%q:"b1"}`, wave3Marker, field))
		if row := wave3Verdict(t, c); row.Verdict != "unexplained_difference" {
			t.Errorf("%s verdict %s %+v", field, row.Verdict, row)
		}
	}
	// Positive controls: classic volatile names and
	// shipping/author token neighbours stay explained.
	for _, field := range []string{"requestId", "csrfToken", "createdAt"} {
		c := wave3Case()
		c.OwnerResponse = resp(fmt.Sprintf(`{"note":%q,%q:"a1"}`, wave3Marker, field))
		c.AttackerResp = resp(fmt.Sprintf(`{"note":%q,%q:"b1"}`, wave3Marker, field))
		if row := wave3Verdict(t, c); row.Verdict != "safe_normalisation" {
			t.Errorf("volatile control %s verdict %s %+v", field, row.Verdict, row)
		}
	}
	if privateSounding("$.shipping") || privateSounding("$.author") {
		t.Error("shipping/author must not be private-sounding")
	}
}

// Similarity never rounds up to 100 short of identical,
// and Build's own report always round-trips.
func TestWave3SimilarityRoundingCap(t *testing.T) {
	var sb strings.Builder
	sb.WriteString(`{"note":"` + wave3Marker + `"`)
	for i := 0; i < 20005; i++ {
		fmt.Fprintf(&sb, `,"k%d":%d`, i, i)
	}
	sb.WriteString(`,"diff":"a"}`)
	c := wave3Case()
	c.OwnerResponse = resp(sb.String())
	c.AttackerResp = resp(strings.Replace(sb.String(), `"diff":"a"`, `"diff":"b"`, 1))
	row := wave3Verdict(t, c) // round-trip asserted inside
	if row.SimilarityBefore != 99.99 || row.SimilarityAfter != 99.99 ||
		row.Unexplained != 1 {
		t.Fatalf("similarity row %+v", row)
	}
	if pct(5, 5) != 100 || pct(0, 0) != 100 {
		t.Error("identical similarity must stay 100")
	}
}

// A rotating token identical across identities is risky.
func TestWave3SameLearnedVolatileRisky(t *testing.T) {
	c := wave3Case()
	c.OwnerResponse = resp(`{"note":"` + wave3Marker + `","csrfToken":"tok-owner-123"}`)
	c.OwnerRepeats = []Response{
		resp(`{"note":"` + wave3Marker + `","csrfToken":"tok-owner-456"}`),
		resp(`{"note":"` + wave3Marker + `","csrfToken":"tok-owner-789"}`),
	}
	c.AttackerResp = resp(`{"note":"` + wave3Marker + `","csrfToken":"tok-owner-123"}`)
	if row := wave3Verdict(t, c); row.Verdict != "risky_normalisation" {
		t.Fatalf("same csrf verdict %s %+v", row.Verdict, row)
	}
	// Positive control: attacker holds its own token.
	c.AttackerResp = resp(`{"note":"` + wave3Marker + `","csrfToken":"tok-bob-999"}`)
	if row := wave3Verdict(t, c); row.Verdict != "safe_normalisation" {
		t.Fatalf("own csrf control verdict %s %+v", row.Verdict, row)
	}
}

// Invisible-split labels are refused, not a second
// identity.
func TestWave3InvisibleLabelsRefused(t *testing.T) {
	c := wave3Case()
	c.Owner = "alice\U000e0041"
	c.Attacker = "alice"
	if _, err := Build(Input{Cases: []Case{c}}, Options{}); err == nil {
		t.Fatal("tag-char identity accepted")
	}
	c = wave3Case()
	c.ID = "case\ufe0f1"
	if _, err := Build(Input{Cases: []Case{c}}, Options{}); err == nil {
		t.Fatal("variation-selector id accepted")
	}
	// Positive control: plain labels build.
	_ = wave3Verdict(t, wave3Case())
}

// Forged report shapes Build cannot produce.
func TestWave3ParseReportForgedShapes(t *testing.T) {
	mutate := func(name string, fn func(*Report)) {
		rep, err := Build(Input{Cases: []Case{wave3Case()}}, Options{})
		if err != nil {
			t.Fatal(err)
		}
		fn(&rep)
		raw, _ := json.Marshal(rep)
		if _, err := ParseReport(raw); err == nil {
			t.Errorf("%s: forged report accepted", name)
		}
	}
	mutate("inconclusive-with-leaves", func(rep *Report) {
		rep.Rows[0].Verdict = "inconclusive"
		rep.Rows[0].Reason = verdictReason["inconclusive"]
		rep.Safe, rep.Inconclusive = 0, 1
	})
	// Learned volatile without repeats, on a row whose
	// arithmetic otherwise fits.
	c := wave3Case()
	c.OwnerResponse = resp(`{"note":"` + wave3Marker + `","requestId":"r1"}`)
	c.AttackerResp = resp(`{"note":"` + wave3Marker + `","requestId":"r2"}`)
	rep, err := Build(Input{Cases: []Case{c}}, Options{})
	if err != nil {
		t.Fatal(err)
	}
	rep.Rows[0].LearnedVolatile = 1
	rep.Rows[0].KnownVolatile = 0
	raw, _ := json.Marshal(rep)
	if _, err := ParseReport(raw); err == nil {
		t.Error("learned-without-repeats forged report accepted")
	}
	mutate("dangerous-risky-overlap", func(rep *Report) {
		rep.Rows[0].Verdict = "dangerous_normalisation"
		rep.Rows[0].Reason = verdictReason["dangerous_normalisation"]
		rep.Rows[0].DangerousPaths = []string{"$.note"}
		rep.Rows[0].RiskyPaths = []string{"$.note"}
		rep.Safe, rep.Dangerous = 0, 1
	})
	mutate("stale-broad-rule", func(rep *Report) {
		rep.Rows[0].StaleIgnoreRules = []string{"$.*"}
	})
	// Large disjoint dangerous/risky lists parse in
	// linear time (set overlap check, not nested loop).
	rep, err = Build(Input{Cases: []Case{wave3Case()}}, Options{})
	if err != nil {
		t.Fatal(err)
	}
	row := &rep.Rows[0]
	row.Verdict = "dangerous_normalisation"
	row.Reason = verdictReason["dangerous_normalisation"]
	row.LeafPaths = 20000
	row.SimilarityBefore = 100
	row.SimilarityAfter = 100
	row.DangerousPaths = make([]string, 0, 20000)
	row.RiskyPaths = make([]string, 0, 20000)
	for i := 0; i < 20000; i++ {
		row.DangerousPaths = append(row.DangerousPaths, fmt.Sprintf("$.d%05d", i))
		row.RiskyPaths = append(row.RiskyPaths, fmt.Sprintf("$.r%05d", i))
	}
	rep.Safe, rep.Dangerous = 0, 1
	raw, _ = json.Marshal(rep)
	if _, err := ParseReport(raw); err != nil {
		t.Fatalf("large disjoint lists refused: %v", err)
	}
}

// Marker-bearing paths are hashed in reports however
// the marker is respelled, and homoglyph JSON keys in
// input are duplicate-key refusals.
func TestWave3ReportPathAndInputKeys(t *testing.T) {
	if got := reportPath("$.alice_private_note_xyz",
		[]string{wave3Marker}); got == "$.alice_private_note_xyz" {
		t.Fatalf("respelled marker path published verbatim: %s", got)
	}
	if got := reportPath("$.note", []string{wave3Marker}); got != "$.note" {
		t.Fatalf("ordinary path redacted: %s", got)
	}
	raw := []byte(`{"cases":[],"сases":[]}`)
	if _, err := ParseInput(raw); err == nil {
		t.Fatal("homoglyph duplicate key accepted")
	}
}

// Deterministic property sweep (wave3 lane A).
func TestWave3PropertyRoundTrip(t *testing.T) {
	seed := uint64(0xB01A)
	next := func(n int) int {
		seed = seed*6364136223846793005 + 1442695040888963407
		return int((seed >> 33) % uint64(n))
	}
	fields := []string{"note", "NOTE", "requestId", "csrfToken", "email",
		"balance", "quantity", "role", "a.b", "items", "viewer", "otpTimestamp"}
	values := []string{wave3Marker, "redacted", "alice", "bob", "admin",
		"user", "tok-12345678", "x", "alice_private_note_xyz"}
	rules := []string{"$.note", "$.requestId", "$.*", "$.items[*].*",
		"$.email", "$.a", "$.NOTE", "$.csrfToken"}
	body := func() string {
		m := map[string]any{}
		for i := 0; i < 1+next(5); i++ {
			f := fields[next(len(fields))]
			if f == "items" {
				m[f] = []any{map[string]any{"note": values[next(len(values))]}}
			} else if next(4) == 0 {
				m[f] = next(300)
			} else {
				m[f] = values[next(len(values))]
			}
		}
		raw, _ := json.Marshal(m)
		return string(raw)
	}
	verdictsSeen := map[string]int{}
	for i := 0; i < 3000; i++ {
		c := wave3Case()
		c.ID = fmt.Sprintf("prop-%d", i)
		if next(3) == 0 {
			c.Owner, c.Attacker = "101", "202"
		}
		if next(4) == 0 {
			c.PrivateMarkers = nil
		}
		if next(4) == 0 {
			c.PrivatePaths = nil
			c.PrivateMarkers = []string{wave3Marker}
		}
		c.OwnerResponse = resp(body())
		c.AttackerResp = resp(body())
		if next(2) == 0 {
			c.IgnorePaths = []string{rules[next(len(rules))]}
		}
		for r := 0; r < next(3); r++ {
			c.OwnerRepeats = append(c.OwnerRepeats, resp(body()))
		}
		if next(3) == 0 {
			own := Response{Status: []int{200, 403, 500}[next(3)], Body: body()}
			c.AttackerOwn = &own
		}
		rep, err := Build(Input{Cases: []Case{c}}, Options{FailOnDangerous: true})
		if err != nil {
			t.Fatalf("case %d build error: %v (%+v)", i, err, c)
		}
		verdictsSeen[rep.Rows[0].Verdict]++
		raw, _ := json.Marshal(rep)
		if _, err := ParseReport(raw); err != nil {
			t.Fatalf("case %d roundtrip: %v\ncase=%+v\nreport=%s", i, err, c, raw)
		}
		row := rep.Rows[0]
		if row.SimilarityBefore < 0 || row.SimilarityBefore > 100 ||
			row.SimilarityAfter < 0 || row.SimilarityAfter > 100 {
			t.Fatalf("case %d similarity out of range %+v", i, row)
		}
		if row.Unexplained > 0 && row.SimilarityAfter >= 100 {
			t.Fatalf("case %d unexplained beside 100%% %+v", i, row)
		}
		if strings.Contains(RenderText(rep), "\x1b") {
			t.Fatalf("case %d render carries ESC", i)
		}
		if strings.Contains(string(raw), wave3Marker) &&
			!strings.Contains(c.ID+c.Path, wave3Marker) {
			// Marker may only appear if... it must not:
			// paths are hashed, labels checked.
			t.Fatalf("case %d report leaks marker: %s", i, raw)
		}
	}
	t.Logf("verdicts: %v", verdictsSeen)
}
