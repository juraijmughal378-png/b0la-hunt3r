package actionlevel

// Hardening tests, 2026-12-15. Bugs found are encoded as
// failing tests and reported, not fixed here:
//   - opaque/separator/negative IDs are not ID-shaped, so
//     their families vanish entirely;
//   - UUID case splits one object into two, hiding a
//     cross-identity write;
//   - an ID-shaped or email collection segment is recorded
//     verbatim in Family.Collection (values never recorded).

import (
	"fmt"
	"reflect"
	"strings"
	"sync"
	"testing"

	"github.com/juraijmughal378-png/b0la-hunt3r/go/internal/models"
)

func hardeningOnly(t *testing.T, families []Family) Family {
	t.Helper()
	if len(families) != 1 {
		t.Fatalf("want 1 family, got %d: %+v", len(families), families)
	}
	return families[0]
}

func TestHardeningStatusBoundaries(t *testing.T) {
	// Success is exactly 200-299; refusal exactly
	// 401/403/404; everything else cross is inconclusive.
	cases := []struct {
		status  int
		verdict string
	}{
		{-1, VerdictCrossWriteInconclusive}, {0, VerdictCrossWriteInconclusive},
		{199, VerdictCrossWriteInconclusive}, {200, VerdictCrossWriteSucceeded},
		{201, VerdictCrossWriteSucceeded}, {204, VerdictCrossWriteSucceeded},
		{299, VerdictCrossWriteSucceeded}, {300, VerdictCrossWriteInconclusive},
		{301, VerdictCrossWriteInconclusive}, {400, VerdictCrossWriteInconclusive},
		{401, VerdictCrossWriteRefused}, {403, VerdictCrossWriteRefused},
		{404, VerdictCrossWriteRefused}, {405, VerdictCrossWriteInconclusive},
		{409, VerdictCrossWriteInconclusive}, {422, VerdictCrossWriteInconclusive},
		{429, VerdictCrossWriteInconclusive}, {500, VerdictCrossWriteInconclusive},
	}
	for _, tc := range cases {
		f := hardeningOnly(t, Analyze([]models.Exchange{
			ex("alice", "GET", "http://lab/api/documents/9", 200),
			ex("bob", "PUT", "http://lab/api/documents/9", tc.status),
		}))
		if f.Verdict != tc.verdict {
			t.Errorf("status %d verdict = %s, want %s", tc.status, f.Verdict, tc.verdict)
		}
	}
	// One success outranks refusals; one inconclusive
	// outranks all-refused.
	f := hardeningOnly(t, Analyze([]models.Exchange{
		ex("alice", "GET", "http://lab/api/documents/9", 200),
		ex("bob", "PUT", "http://lab/api/documents/9", 403),
		ex("bob", "PATCH", "http://lab/api/documents/9", 200),
	}))
	if f.Verdict != VerdictCrossWriteSucceeded || f.CrossWrites != 2 ||
		f.CrossWriteSuccesses != 1 || f.CrossWriteRefusals != 1 {
		t.Fatalf("mixed = %+v", f)
	}
}

func TestHardeningMethodBoundaries(t *testing.T) {
	for _, method := range []string{"PUT", "PATCH", "DELETE", "POST", "put", "Patch", "delete", "post"} {
		f := hardeningOnly(t, Analyze([]models.Exchange{
			ex("alice", "GET", "http://lab/api/documents/9", 200),
			ex("bob", method, "http://lab/api/documents/9", 200),
		}))
		if f.Verdict != VerdictCrossWriteSucceeded || f.Writes != 1 {
			t.Errorf("method %q = %+v", method, f)
		}
	}
	for _, method := range []string{"GET", "HEAD"} {
		f := hardeningOnly(t, Analyze([]models.Exchange{
			ex("alice", method, "http://lab/api/documents/9", 200),
		}))
		if f.Writes != 0 || f.Reads != 1 {
			t.Errorf("method %q = %+v, want one read", method, f)
		}
	}
	for _, method := range []string{"OPTIONS", "TRACE", "CONNECT", ""} {
		if families := Analyze([]models.Exchange{
			ex("alice", method, "http://lab/api/documents/9", 200),
		}); len(families) != 0 {
			t.Errorf("method %q inventoried: %+v", method, families)
		}
	}
	// Collection creates and query-only IDs name no object.
	if families := Analyze([]models.Exchange{
		ex("alice", "POST", "http://lab/api/documents?id=9", 201),
		ex("bob", "PUT", "http://lab/api/documents", 200),
	}); len(families) != 0 {
		t.Fatalf("collection-only = %+v, want none", families)
	}
}

func TestHardeningOpaqueIDFamilies(t *testing.T) {
	// Opaque/separator/negative IDs are object IDs: the
	// family must exist, template collapsed, value absent.
	for _, id := range []string{"wallet-abcdef-123", "wallet_abcdef_123", "wallet.abcdef.123", "a1b2c3d4e5", "-123456"} {
		families := Analyze([]models.Exchange{
			ex("alice", "GET", "http://lab/api/wallets/"+id, 200),
			ex("bob", "PUT", "http://lab/api/wallets/"+id, 200),
		})
		if len(families) != 1 {
			t.Errorf("id %q: families = %+v, want 1", id, families)
			continue
		}
		f := families[0]
		if f.Template != "/api/wallets/{id}" || f.Verdict != VerdictCrossWriteSucceeded {
			t.Errorf("id %q: family = %+v", id, f)
		}
		if strings.Contains(fmt.Sprintf("%+v", f), id) || strings.Contains(f.Detail(), id) {
			t.Errorf("id %q printed verbatim in %+v", id, f)
		}
	}
}

func TestHardeningUUIDCaseOneObject(t *testing.T) {
	f := hardeningOnly(t, Analyze([]models.Exchange{
		ex("alice", "GET", "http://lab/api/orders/550e8400-e29b-41d4-a716-446655440000", 200),
		ex("bob", "PUT", "http://lab/api/orders/550E8400-E29B-41D4-A716-446655440000", 200),
	}))
	if f.Objects != 1 || f.Verdict != VerdictCrossWriteSucceeded {
		t.Fatalf("UUID case split object: %+v", f)
	}
}

func TestHardeningCollectionValueNeverRecorded(t *testing.T) {
	// Collection segment before the ID must not record a
	// value: numeric parent ID or email segment.
	f := hardeningOnly(t, Analyze([]models.Exchange{
		ex("alice", "GET", "http://lab/api/12345678/9", 200),
	}))
	if strings.Contains(f.Collection, "12345678") {
		t.Fatalf("collection records ID value: %+v", f)
	}
	f = hardeningOnly(t, Analyze([]models.Exchange{
		ex("alice", "GET", "http://lab/api/alice@example.test/9", 200),
	}))
	if strings.Contains(fmt.Sprintf("%+v", f), "alice@example.test") {
		t.Fatalf("email segment recorded: %+v", f)
	}
}

func TestHardeningTemplateHygiene(t *testing.T) {
	secret := "s3cr3t-value-1234567890"
	f := hardeningOnly(t, Analyze([]models.Exchange{
		ex("alice", "GET", "http://user:"+secret+"@lab/api/documents/9?token="+secret+"#"+secret, 200),
		ex("bob", "PUT", "http://lab/api/documents/9", 200),
	}))
	rendered := fmt.Sprintf("%+v %s", f, f.Detail())
	if strings.Contains(rendered, secret) || strings.Contains(rendered, "user:") {
		t.Fatalf("secret in family: %s", rendered)
	}
	if f.Template != "/api/documents/{id}" {
		t.Fatalf("template = %s", f.Template)
	}
	// Token segment before the ID folds to {redacted}.
	f = hardeningOnly(t, Analyze([]models.Exchange{
		ex("alice", "GET", "http://lab/api/reset/abcdef0123456789abcdef0123456789/9", 200),
	}))
	if !strings.Contains(f.Template, "{redacted}") {
		t.Fatalf("token segment template = %s", f.Template)
	}
}

func TestHardeningCrossDefinition(t *testing.T) {
	// Other identity touching after the write still makes
	// it cross (documented: anywhere in the recordings).
	f := hardeningOnly(t, Analyze([]models.Exchange{
		ex("bob", "PUT", "http://lab/api/documents/9", 200),
		ex("alice", "GET", "http://lab/api/documents/9", 200),
	}))
	if f.Verdict != VerdictCrossWriteSucceeded {
		t.Fatalf("later touch = %+v", f)
	}
	// Same identity repeatedly is never cross.
	f = hardeningOnly(t, Analyze([]models.Exchange{
		ex("alice", "GET", "http://lab/api/documents/9", 200),
		ex("alice", "PUT", "http://lab/api/documents/9", 200),
		ex("alice", "DELETE", "http://lab/api/documents/9", 204),
	}))
	if f.Verdict != VerdictOwnOnly || f.CrossWrites != 0 || f.Writes != 2 {
		t.Fatalf("own only = %+v", f)
	}
	// Different objects in one family do not cross.
	f = hardeningOnly(t, Analyze([]models.Exchange{
		ex("alice", "GET", "http://lab/api/documents/9", 200),
		ex("bob", "PUT", "http://lab/api/documents/10", 200),
	}))
	if f.Verdict != VerdictOwnOnly || f.Objects != 2 {
		t.Fatalf("different objects = %+v", f)
	}
	// Verb stats split cross vs own exactly.
	f = hardeningOnly(t, Analyze([]models.Exchange{
		ex("alice", "GET", "http://lab/api/documents/9", 200),
		ex("bob", "PUT", "http://lab/api/documents/9", 200),
		ex("carol", "PUT", "http://lab/api/documents/9", 403),
		ex("alice", "PUT", "http://lab/api/documents/9", 200),
	}))
	if len(f.Verbs) != 1 {
		t.Fatalf("verbs = %+v", f.Verbs)
	}
	v := f.Verbs[0]
	if v.Attempts != 3 || v.Successes != 2 || v.Refusals != 1 ||
		v.CrossAttempts != 3 || v.CrossSuccesses != 2 || v.CrossRefusals != 1 ||
		strings.Join(v.Identities, ",") != "alice,bob,carol" {
		t.Fatalf("verb stat = %+v", v)
	}
}

func TestHardeningRereadRules(t *testing.T) {
	// Re-read before the write does not count.
	f := hardeningOnly(t, Analyze([]models.Exchange{
		ex("alice", "GET", "http://lab/api/documents/9", 200),
		ex("bob", "PUT", "http://lab/api/documents/9", 200),
	}))
	if f.RereadAfterCrossWrite {
		t.Fatal("pre-write read counted as re-read")
	}
	// HEAD by another identity after counts; re-read of a
	// different object does not.
	f = hardeningOnly(t, Analyze([]models.Exchange{
		ex("alice", "GET", "http://lab/api/documents/9", 200),
		ex("bob", "PUT", "http://lab/api/documents/9", 200),
		ex("alice", "HEAD", "http://lab/api/documents/10", 200),
	}))
	if f.RereadAfterCrossWrite {
		t.Fatal("other-object re-read counted")
	}
	f = hardeningOnly(t, Analyze([]models.Exchange{
		ex("alice", "GET", "http://lab/api/documents/9", 200),
		ex("bob", "PUT", "http://lab/api/documents/9", 200),
		ex("alice", "HEAD", "http://lab/api/documents/9", 200),
	}))
	if !f.RereadAfterCrossWrite {
		t.Fatal("HEAD re-read not counted")
	}
	// Refused cross write never sets the flag.
	f = hardeningOnly(t, Analyze([]models.Exchange{
		ex("alice", "GET", "http://lab/api/documents/9", 200),
		ex("bob", "PUT", "http://lab/api/documents/9", 403),
		ex("alice", "GET", "http://lab/api/documents/9", 200),
	}))
	if f.RereadAfterCrossWrite {
		t.Fatal("refused write set re-read flag")
	}
}

func TestHardeningFamilyShapes(t *testing.T) {
	// Last ID wins: sub-resource family.
	f := hardeningOnly(t, Analyze([]models.Exchange{
		ex("alice", "GET", "http://lab/api/documents/9/comments/5", 200),
	}))
	if f.Template != "/api/documents/{id}/comments/{id}" || f.Collection != "comments" {
		t.Fatalf("nested = %+v", f)
	}
	// Trailing verb after ID stays in the same family.
	f = hardeningOnly(t, Analyze([]models.Exchange{
		ex("alice", "GET", "http://lab/api/documents/9", 200),
		ex("bob", "POST", "http://lab/api/documents/9/share", 200),
		ex("bob", "POST", "http://lab/api/documents/9/share/extra", 200),
	}))
	if f.Writes != 2 || f.Objects != 1 {
		t.Fatalf("sub-action = %+v", f)
	}
	// Relative and scheme-relative URLs work; root ID
	// collection is "/".
	f = hardeningOnly(t, Analyze([]models.Exchange{
		ex("alice", "GET", "/api/documents/9", 200),
	}))
	if f.Template != "/api/documents/{id}" {
		t.Fatalf("relative = %+v", f)
	}
	f = hardeningOnly(t, Analyze([]models.Exchange{
		ex("alice", "GET", "http://lab/9", 200),
	}))
	if f.Template != "/{id}" || f.Collection != "/" {
		t.Fatalf("root id = %+v", f)
	}
	// Percent-encoded digits decode to the same object.
	f = hardeningOnly(t, Analyze([]models.Exchange{
		ex("alice", "GET", "http://lab/api/documents/%39", 200),
		ex("bob", "PUT", "http://lab/api/documents/9", 200),
	}))
	if f.Objects != 1 || f.Verdict != VerdictCrossWriteSucceeded {
		t.Fatalf("encoded id = %+v", f)
	}
	// Empty/malformed inputs: non-nil empty, no panic.
	if got := Analyze(nil); got == nil || len(got) != 0 {
		t.Fatalf("nil = %+v", got)
	}
	if got := Analyze([]models.Exchange{
		ex("alice", "GET", "://bad url", 200),
		ex("alice", "GET", "", 200),
		ex("alice", "GET", "http://lab/", 200),
	}); len(got) != 0 {
		t.Fatalf("malformed = %+v", got)
	}
}

func TestHardeningDeterministicImmutableConcurrent(t *testing.T) {
	input := []models.Exchange{
		ex("carol", "PUT", "http://lab/api/documents/9", 403),
		ex("alice", "GET", "http://lab/api/documents/9", 200),
		ex("bob", "PATCH", "http://lab/api/orders/7", 200),
		ex("alice", "GET", "http://lab/api/orders/7", 200),
		ex("bob", "DELETE", "http://lab/api/documents/10", 204),
	}
	snapshot := append([]models.Exchange{}, input...)
	base := Analyze(input)
	for i := 0; i < 50; i++ {
		if got := Analyze(input); !reflect.DeepEqual(got, base) {
			t.Fatalf("run %d differs", i)
		}
	}
	if !reflect.DeepEqual(input, snapshot) {
		t.Fatal("input mutated")
	}
	// Mutating a returned family must not poison re-runs.
	if len(base) > 0 && len(base[0].Identities) > 0 {
		base[0].Identities[0] = "MUTATED"
		if got := Analyze(input); len(got) > 0 && len(got[0].Identities) > 0 && got[0].Identities[0] == "MUTATED" {
			t.Fatal("returned slice aliases internal state")
		}
	}
	var wg sync.WaitGroup
	for g := 0; g < 16; g++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			for i := 0; i < 25; i++ {
				Analyze(input)
			}
		}()
	}
	wg.Wait()
}

func TestHardeningVolumeCounts(t *testing.T) {
	input := []models.Exchange{}
	for i := 0; i < 1000; i++ {
		input = append(input, ex("alice", "GET", "http://lab/api/documents/9", 200))
		input = append(input, ex("bob", "PUT", "http://lab/api/documents/9", 200))
	}
	f := hardeningOnly(t, Analyze(input))
	if f.Reads != 1000 || f.Writes != 1000 || f.CrossWrites != 1000 ||
		f.CrossWriteSuccesses != 1000 || f.Objects != 1 {
		t.Fatalf("volume = %+v", f)
	}
}
