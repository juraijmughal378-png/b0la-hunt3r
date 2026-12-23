package hpp

import (
	"reflect"
	"strings"
	"testing"

	"github.com/juraijmughal378-png/b0la-hunt3r/go/internal/models"
)

// Lane AA adversarial review (2026-12-23).

// Entries are origin-scoped: the same path on two hosts
// must not merge hits, and one host's served shape must
// not suppress another host's refused-only shape.
// Origin spellings of one surface still aggregate.
func TestLaneAAOriginGrouping(t *testing.T) {
	entries := Analyze([]models.Exchange{
		ex("alice", "GET", "https://a.example.test/v1/x?id=1&id=2", 200, ""),
		ex("bob", "GET", "https://b.example.test/v1/x?id=3&id=4", 403, ""),
	})
	if len(entries) != 2 {
		t.Fatalf("cross-host shapes merged/suppressed: %+v", entries)
	}
	var verdicts []string
	for _, e := range entries {
		verdicts = append(verdicts, e.Verdict)
		if e.Hits != 1 {
			t.Errorf("cross-host hits merged: %+v", e)
		}
	}
	if find(entries, VerdictSecurityDuplicated, "id", SourceQuery) == nil ||
		find(entries, VerdictRefusedOnly, "id", SourceQuery) == nil {
		t.Fatalf("verdicts = %v, want served + refused-only", verdicts)
	}
	entries = Analyze([]models.Exchange{
		ex("alice", "GET", "https://localhost/v1/x?id=1&id=2", 200, ""),
		ex("alice", "GET", "https://127.0.0.1/v1/x?id=3&id=4", 200, ""),
		ex("alice", "GET", "https://api.example.test:0443/v1/x?id=1&id=2", 200, ""),
		ex("alice", "GET", "https://api.example.test./v1/x?id=3&id=4", 200, ""),
	})
	if len(entries) != 2 {
		t.Fatalf("origin spellings split: %+v", entries)
	}
	for _, e := range entries {
		if e.Hits != 2 {
			t.Errorf("origin spelling hits = %+v, want 2 each", entries)
		}
	}
}

// Distinct secret/long parameter names all display
// "{redacted}" but are distinct parameters: they must
// not duplicate against each other, while the same
// redacted name still duplicates and collides across
// sources.
func TestLaneAARedactedNamesNotConflated(t *testing.T) {
	longA := strings.Repeat("a", 60)
	longB := strings.Repeat("b", 60)
	if entries := Analyze([]models.Exchange{
		ex("alice", "GET", "https://api.example.test/v1/x?"+longA+"=1&"+longB+"=2", 200, ""),
		ex("alice", "GET", "https://api.example.test/v1/y?ghp_aaaaaaaaaaaa=1&sk-live-bbbbbbbbbb=2", 200, ""),
	}); len(entries) != 0 {
		t.Fatalf("distinct redacted names conflated: %+v", entries)
	}
	entries := Analyze([]models.Exchange{
		ex("alice", "GET", "https://api.example.test/v1/x?"+longA+"=1&"+longA+"=2", 200, ""),
		ex("alice", "POST", "https://api.example.test/v1/y?"+longB+"=1", 200, longB+"=2"),
	})
	if len(entries) != 2 {
		t.Fatalf("same redacted name not inventoried: %+v", entries)
	}
	for _, e := range entries {
		if e.Param != "{redacted}" {
			t.Errorf("param = %q, want {redacted}", e.Param)
		}
	}
}

// A malformed path escape must not hide a duplicated
// query; a "?" inside the fragment is not a query.
func TestLaneAAMalformedURLQueryRecovered(t *testing.T) {
	entries := Analyze([]models.Exchange{
		ex("alice", "GET", "https://api.example.test/v1/%zz?id=1&id=2", 200, ""),
	})
	if len(entries) != 1 || entries[0].Verdict != VerdictSecurityDuplicated {
		t.Fatalf("malformed-URL query lost: %+v", entries)
	}
	if entries := Analyze([]models.Exchange{
		ex("alice", "GET", "https://api.example.test/v1/%zz#frag?id=1&id=2", 200, ""),
	}); len(entries) != 0 {
		t.Fatalf("fragment query flagged: %+v", entries)
	}
}

// Nested spellings are judged by their leaf: dotted
// security leaves and a duplicated indexed element are
// loud, a bracketed privilege leaf is loud, while
// nested identity stays quiet inventory (wave 50 pin)
// and distinct indices stay quiet.
func TestLaneAANestedSecurityLeaf(t *testing.T) {
	for _, q := range []string{
		"account.role=user&account.role=admin",
		"id[0]=1&id[0]=2",
		"user[role]=user&user[role]=admin",
		"account[balance]=1&account[balance]=2",
	} {
		entries := Analyze([]models.Exchange{
			ex("alice", "GET", "https://api.example.test/v1/x?"+q, 200, ""),
		})
		if len(entries) != 1 || !entries[0].Loud ||
			entries[0].Verdict != VerdictSecurityDuplicated {
			t.Errorf("%s: %+v, want loud security duplicate", q, entries)
		}
	}
	for _, q := range []string{
		"user[id]=1&user[id]=2",
		"id[0]=1&id[1]=2",
		"user[tag]=a&user[tag]=b",
	} {
		entries := Analyze([]models.Exchange{
			ex("alice", "GET", "https://api.example.test/v1/x?"+q, 200, ""),
		})
		for _, e := range entries {
			if e.Loud {
				t.Errorf("%s: %+v, want quiet at most", q, entries)
			}
		}
	}
}

// Duplicate multipart fields are inventoried like form
// fields (including cross-source against the query);
// repeated file parts and same-value fields stay quiet.
func TestLaneAAMultipartDuplicates(t *testing.T) {
	field := func(name, value string) string {
		return "--b\r\nContent-Disposition: form-data; name=\"" + name +
			"\"\r\n\r\n" + value + "\r\n"
	}
	body := field("id", "1") + field("id", "2") + "--b--\r\n"
	entries := Analyze([]models.Exchange{
		exCT("alice", "POST", "https://api.example.test/v1/x", 200, body,
			"multipart/form-data; boundary=b"),
	})
	if find(entries, VerdictSecurityDuplicated, "id", SourceBody) == nil {
		t.Fatalf("multipart duplicate lost: %+v", entries)
	}
	// Cross-source: query copy against multipart copy.
	entries = Analyze([]models.Exchange{
		exCT("alice", "POST", "https://api.example.test/v1/x?id=1", 200,
			field("id", "2")+"--b--\r\n", "multipart/form-data; boundary=b"),
	})
	if find(entries, VerdictCrossSource, "id", SourceQueryBody) == nil {
		t.Fatalf("query/multipart collision lost: %+v", entries)
	}
	// Same value twice, and repeated file parts: quiet.
	file := func(content string) string {
		return "--b\r\nContent-Disposition: form-data; name=\"id\"; filename=\"f.txt\"\r\n" +
			"Content-Type: text/plain\r\n\r\n" + content + "\r\n"
	}
	if entries := Analyze([]models.Exchange{
		exCT("alice", "POST", "https://api.example.test/v1/x", 200,
			field("id", "1")+field("id", "1")+"--b--\r\n",
			"multipart/form-data; boundary=b"),
		exCT("alice", "POST", "https://api.example.test/v1/y", 200,
			file("one")+file("two")+"--b--\r\n",
			"multipart/form-data; boundary=b"),
	}); len(entries) != 0 {
		t.Fatalf("same-value/file multipart flagged: %+v", entries)
	}
	// No recorded content-type: disposition shape infers.
	entries = Analyze([]models.Exchange{
		ex("alice", "POST", "https://api.example.test/v1/x", 200, body),
	})
	if find(entries, VerdictSecurityDuplicated, "id", SourceBody) == nil {
		t.Fatalf("inferred multipart duplicate lost: %+v", entries)
	}
}

// Dot segments and matrix parameters normalise so one
// route aggregates; output stays deterministic when
// entries differ only by origin.
func TestLaneAATemplateNormalisationAndDeterminism(t *testing.T) {
	entries := Analyze([]models.Exchange{
		ex("alice", "GET", "https://api.example.test/v1/../x?id=1&id=2", 200, ""),
		ex("alice", "GET", "https://api.example.test/x;jsessionid=zzz999?id=3&id=4", 200, ""),
	})
	if len(entries) != 1 || entries[0].Template != "/x" || entries[0].Hits != 2 {
		t.Fatalf("route split by dot/matrix dressing: %+v", entries)
	}
	in := []models.Exchange{
		ex("alice", "GET", "https://a.example.test/v1/x?id=1&id=2", 200, ""),
		ex("alice", "GET", "https://b.example.test/v1/x?id=1&id=2", 200, ""),
		ex("alice", "GET", "https://c.example.test/v1/x?id=1&id=2", 200, ""),
	}
	first := Analyze(in)
	if len(first) != 3 {
		t.Fatalf("entries=%+v, want 3 origins", first)
	}
	for i := 0; i < 50; i++ {
		if got := Analyze(in); !reflect.DeepEqual(got, first) {
			t.Fatalf("run %d order differs", i)
		}
	}
	// All-bracketed shape: quiet on security grounds at
	// two copies, duplicated-many loud at three.
	entries = Analyze([]models.Exchange{
		ex("alice", "GET", "https://api.example.test/v1/x?id[]=1&id[]=2", 200, ""),
		ex("alice", "GET", "https://api.example.test/v1/y?id[]=1&id[]=2&id[]=3", 200, ""),
	})
	if len(entries) != 2 {
		t.Fatalf("entries=%+v", entries)
	}
	for _, e := range entries {
		if e.Template == "/v1/x" && e.Loud {
			t.Errorf("two bracketed copies loud: %+v", e)
		}
		if e.Template == "/v1/y" && (e.Verdict != VerdictDuplicatedMany || !e.Loud) {
			t.Errorf("three bracketed copies = %+v, want duplicated-many loud", e)
		}
	}
}
