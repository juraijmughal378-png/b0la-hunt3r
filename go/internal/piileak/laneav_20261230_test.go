package piileak

import (
	"fmt"
	"strings"
	"testing"

	"github.com/juraijmughal378-png/b0la-hunt3r/go/internal/models"
)

// Lane AV wave7 (2026-12-30): duplicate JSON keys were
// judged last-wins through the ordered-object map, so a
// real password followed by a masked duplicate read as
// quiet inventory — parsers disagree on first vs last, so
// occurrences judge worst-first (apicost's rule). A
// secret-shaped value under a metadata/descriptor field
// name (apiKeyId carrying a full key) was likewise
// suppressed by the name, and a BOM-prefixed JSON body
// was not judged at all.
func TestLaneAVDuplicateKeysWorstFirst(t *testing.T) {
	fake := "fake" + "-pass-" + fmt.Sprintf("%d", 3000+7)
	aws := "AKIA" + strings.Repeat("A1", 8)
	for _, tc := range []struct {
		body    string
		verdict string
		loud    bool
	}{
		{`{"password":"` + fake + `","password":"********"}`,
			VerdictSecretField, true},
		{`{"note":"a@example.test","note":"hello"}`,
			VerdictPIIValue, false},
		{`{"data":{"password":"` + fake + `"},"data":{"theme":"dark"}}`,
			VerdictSecretField, true},
		{`{"apiKeyId":"` + aws + `"}`, VerdictPIIValue, true},
		{`{"passwordChangedAt":"` + aws + `"}`, VerdictPIIValue, true},
		{"\ufeff" + `{"password":"` + fake + `"}`,
			VerdictSecretField, true},
	} {
		entries := Analyze([]models.Exchange{
			ex("alice", "GET", "https://api.example.test/v1/me", 200, tc.body),
		})
		found := false
		for _, e := range entries {
			if e.Verdict == tc.verdict && e.Loud == tc.loud {
				found = true
			}
			if strings.Contains(e.Detail(), fake) ||
				strings.Contains(e.Detail(), aws) {
				t.Errorf("detail leaked a value: %s", e.Detail())
			}
		}
		if !found {
			t.Errorf("body %q: entries=%+v, want %s loud=%v",
				tc.body, entries, tc.verdict, tc.loud)
		}
	}
	// Positive controls: duplicate keys still count once,
	// a masked-only duplicate stays quiet, descriptor
	// metadata with an ordinary value stays quiet, and the
	// plain object still flags.
	dup := Analyze([]models.Exchange{
		ex("alice", "GET", "https://api.example.test/v1/me", 200,
			`{"email":"a@example.test","email":"b@example.test"}`),
	})
	if len(dup) != 1 || dup[0].Hits != 1 {
		t.Errorf("duplicate keys counted twice: %+v", dup)
	}
	for _, body := range []string{
		`{"password":"********","password":"********"}`,
		`{"apiKeyId":"key-1234"}`,
		`{"theme":"dark"}`,
	} {
		for _, e := range Analyze([]models.Exchange{
			ex("alice", "GET", "https://api.example.test/v1/me", 200, body),
		}) {
			if e.Loud {
				t.Errorf("control body %q loud: %+v", body, e)
			}
		}
	}
	entries := Analyze([]models.Exchange{
		ex("alice", "GET", "https://api.example.test/v1/me", 200,
			`{"password":"`+fake+`"}`),
	})
	if len(entries) != 1 || entries[0].Verdict != VerdictSecretField ||
		!entries[0].Loud {
		t.Errorf("plain control: entries=%+v, want loud secret field", entries)
	}
}
