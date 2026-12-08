package actionlevel

import (
	"fmt"
	"strings"
	"testing"

	"github.com/juraijmughal378-png/b0la-hunt3r/go/internal/models"
)

func ex(identity, method, url string, status int) models.Exchange {
	return models.Exchange{
		IdentityLabel: identity,
		Method:        method,
		URL:           url,
		Status:        status,
		ResponseBody:  "{}",
	}
}

func only(t *testing.T, families []Family) Family {
	t.Helper()
	if len(families) != 1 {
		t.Fatalf("want 1 family, got %d: %+v", len(families), families)
	}
	return families[0]
}

func TestCrossIdentityWriteSucceeded(t *testing.T) {
	f := only(t, Analyze([]models.Exchange{
		ex("alice", "GET", "http://lab/api/documents/9", 200),
		ex("bob", "PUT", "http://lab/api/documents/9", 200),
	}))
	if f.Verdict != VerdictCrossWriteSucceeded {
		t.Fatalf("verdict = %s, want %s", f.Verdict, VerdictCrossWriteSucceeded)
	}
	if f.Template != "/api/documents/{id}" || f.Collection != "documents" {
		t.Fatalf("family = %s / %s", f.Template, f.Collection)
	}
	if f.CrossWrites != 1 || f.CrossWriteSuccesses != 1 || f.Writes != 1 || f.Reads != 1 {
		t.Fatalf("counts = %+v", f)
	}
	if len(f.Verbs) != 1 || f.Verbs[0].Verb != "PUT" || f.Verbs[0].CrossSuccesses != 1 {
		t.Fatalf("verbs = %+v", f.Verbs)
	}
}

func TestCrossIdentityWriteRefused(t *testing.T) {
	f := only(t, Analyze([]models.Exchange{
		ex("alice", "GET", "http://lab/api/documents/9", 200),
		ex("bob", "DELETE", "http://lab/api/documents/9", 403),
		ex("bob", "PATCH", "http://lab/api/documents/9", 404),
	}))
	if f.Verdict != VerdictCrossWriteRefused {
		t.Fatalf("verdict = %s, want %s", f.Verdict, VerdictCrossWriteRefused)
	}
	if f.CrossWrites != 2 || f.CrossWriteRefusals != 2 || f.CrossWriteSuccesses != 0 {
		t.Fatalf("counts = %+v", f)
	}
}

func TestCrossIdentityWriteInconclusive(t *testing.T) {
	f := only(t, Analyze([]models.Exchange{
		ex("alice", "GET", "http://lab/api/documents/9", 200),
		ex("bob", "PUT", "http://lab/api/documents/9", 400),
		ex("bob", "PUT", "http://lab/api/documents/9", 403),
	}))
	if f.Verdict != VerdictCrossWriteInconclusive {
		t.Fatalf("verdict = %s, want %s", f.Verdict, VerdictCrossWriteInconclusive)
	}
}

func TestOwnIdentityOnly(t *testing.T) {
	f := only(t, Analyze([]models.Exchange{
		ex("alice", "GET", "http://lab/api/documents/9", 200),
		ex("alice", "PUT", "http://lab/api/documents/9", 200),
		ex("bob", "PUT", "http://lab/api/documents/10", 200),
	}))
	if f.Verdict != VerdictOwnOnly {
		t.Fatalf("verdict = %s, want %s", f.Verdict, VerdictOwnOnly)
	}
	if f.Objects != 2 || f.CrossWrites != 0 {
		t.Fatalf("counts = %+v", f)
	}
}

func TestWriteUnexercised(t *testing.T) {
	f := only(t, Analyze([]models.Exchange{
		ex("alice", "GET", "http://lab/api/documents/9", 200),
		ex("bob", "GET", "http://lab/api/documents/9", 403),
	}))
	if f.Verdict != VerdictUnexercised {
		t.Fatalf("verdict = %s, want %s", f.Verdict, VerdictUnexercised)
	}
	if len(f.Verbs) != 0 || f.Reads != 2 {
		t.Fatalf("family = %+v", f)
	}
}

func TestVerbPriorityOrder(t *testing.T) {
	f := only(t, Analyze([]models.Exchange{
		ex("alice", "POST", "http://lab/api/documents/9/share", 200),
		ex("alice", "DELETE", "http://lab/api/documents/9", 204),
		ex("alice", "PATCH", "http://lab/api/documents/9", 200),
		ex("alice", "PUT", "http://lab/api/documents/9", 200),
	}))
	got := []string{}
	for _, v := range f.Verbs {
		got = append(got, v.Verb)
	}
	want := "PUT,PATCH,DELETE,POST"
	if strings.Join(got, ",") != want {
		t.Fatalf("verb order = %v, want %s", got, want)
	}
}

func TestSubActionPostJoinsFamily(t *testing.T) {
	f := only(t, Analyze([]models.Exchange{
		ex("alice", "GET", "http://lab/api/documents/9", 200),
		ex("bob", "POST", "http://lab/api/documents/9/share", 200),
	}))
	if f.Verdict != VerdictCrossWriteSucceeded {
		t.Fatalf("verdict = %s, want %s", f.Verdict, VerdictCrossWriteSucceeded)
	}
}

func TestCollectionCreateIgnored(t *testing.T) {
	families := Analyze([]models.Exchange{
		ex("alice", "POST", "http://lab/api/documents", 201),
		ex("alice", "GET", "http://lab/api/documents", 200),
	})
	if len(families) != 0 {
		t.Fatalf("want no families, got %+v", families)
	}
}

func TestNestedPathFamily(t *testing.T) {
	f := only(t, Analyze([]models.Exchange{
		ex("alice", "GET", "http://lab/api/users/5/documents/9", 200),
		ex("bob", "PUT", "http://lab/api/users/5/documents/9", 200),
	}))
	if f.Template != "/api/users/{id}/documents/{id}" || f.Collection != "documents" {
		t.Fatalf("family = %s / %s", f.Template, f.Collection)
	}
	if f.Verdict != VerdictCrossWriteSucceeded {
		t.Fatalf("verdict = %s", f.Verdict)
	}
}

func TestUUIDAndObjectIDs(t *testing.T) {
	families := Analyze([]models.Exchange{
		ex("alice", "GET", "http://lab/api/orders/550e8400-e29b-41d4-a716-446655440000", 200),
		ex("bob", "PATCH", "http://lab/api/orders/550e8400-e29b-41d4-a716-446655440000", 200),
		ex("alice", "GET", "http://lab/api/items/507f1f77bcf86cd799439011", 200),
		ex("alice", "DELETE", "http://lab/api/items/507f1f77bcf86cd799439011", 204),
	})
	if len(families) != 2 {
		t.Fatalf("want 2 families, got %+v", families)
	}
	if families[0].Verdict != VerdictCrossWriteSucceeded || families[1].Verdict != VerdictOwnOnly {
		t.Fatalf("verdicts = %s, %s", families[0].Verdict, families[1].Verdict)
	}
}

func TestRereadAfterCrossWrite(t *testing.T) {
	f := only(t, Analyze([]models.Exchange{
		ex("alice", "GET", "http://lab/api/documents/9", 200),
		ex("bob", "PUT", "http://lab/api/documents/9", 200),
		ex("alice", "GET", "http://lab/api/documents/9", 200),
	}))
	if !f.RereadAfterCrossWrite {
		t.Fatal("want RereadAfterCrossWrite true")
	}
}

func TestRereadByWriterDoesNotCount(t *testing.T) {
	f := only(t, Analyze([]models.Exchange{
		ex("alice", "GET", "http://lab/api/documents/9", 200),
		ex("bob", "PUT", "http://lab/api/documents/9", 200),
		ex("bob", "GET", "http://lab/api/documents/9", 200),
	}))
	if f.RereadAfterCrossWrite {
		t.Fatal("writer re-read must not count as owner verification")
	}
}

func TestSeveritySort(t *testing.T) {
	families := Analyze([]models.Exchange{
		ex("alice", "GET", "http://lab/api/aaa/1", 200),
		ex("alice", "GET", "http://lab/api/bbb/2", 200),
		ex("alice", "PUT", "http://lab/api/bbb/2", 200),
		ex("alice", "GET", "http://lab/api/ccc/3", 200),
		ex("bob", "PUT", "http://lab/api/ccc/3", 403),
		ex("alice", "GET", "http://lab/api/ddd/4", 200),
		ex("bob", "PUT", "http://lab/api/ddd/4", 200),
	})
	want := []string{VerdictCrossWriteSucceeded, VerdictCrossWriteRefused, VerdictOwnOnly, VerdictUnexercised}
	if len(families) != len(want) {
		t.Fatalf("want %d families, got %+v", len(want), families)
	}
	for i, verdict := range want {
		if families[i].Verdict != verdict {
			t.Fatalf("families[%d].Verdict = %s, want %s", i, families[i].Verdict, verdict)
		}
	}
}

func TestIdentitiesSorted(t *testing.T) {
	f := only(t, Analyze([]models.Exchange{
		ex("carol", "GET", "http://lab/api/documents/9", 200),
		ex("alice", "GET", "http://lab/api/documents/9", 200),
		ex("bob", "PUT", "http://lab/api/documents/9", 200),
	}))
	if strings.Join(f.Identities, ",") != "alice,bob,carol" {
		t.Fatalf("identities = %v", f.Identities)
	}
}

func TestHeadCountsAsReadOptionsIgnored(t *testing.T) {
	f := only(t, Analyze([]models.Exchange{
		ex("alice", "HEAD", "http://lab/api/documents/9", 200),
		ex("alice", "OPTIONS", "http://lab/api/documents/9", 200),
	}))
	if f.Reads != 1 || f.Writes != 0 || f.Verdict != VerdictUnexercised {
		t.Fatalf("family = %+v", f)
	}
}

func TestEmptyInput(t *testing.T) {
	if families := Analyze(nil); len(families) != 0 {
		t.Fatalf("want no families, got %+v", families)
	}
}

func TestDetailMentionsSignalLimits(t *testing.T) {
	f := only(t, Analyze([]models.Exchange{
		ex("alice", "GET", "http://lab/api/documents/9", 200),
		ex("bob", "PUT", "http://lab/api/documents/9", 200),
	}))
	detail := f.Detail()
	for _, want := range []string{"/api/documents/{id}", "cross-identity", "oracle"} {
		if !strings.Contains(detail, want) {
			t.Fatalf("detail %q missing %q", detail, want)
		}
	}
}

func BenchmarkAnalyze(b *testing.B) {
	exchanges := []models.Exchange{}
	for i := 0; i < 100; i++ {
		id := fmt.Sprint(i)
		exchanges = append(exchanges,
			ex("alice", "GET", "http://lab/api/documents/"+id, 200),
			ex("bob", "PUT", "http://lab/api/documents/"+id, 200),
			ex("alice", "GET", "http://lab/api/orders/"+id, 200),
			ex("alice", "PATCH", "http://lab/api/orders/"+id, 200),
		)
	}
	b.ResetTimer()
	for i := 0; i < b.N; i++ {
		Analyze(exchanges)
	}
}
