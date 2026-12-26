package fieldvis

import (
	"strings"
	"testing"

	"github.com/juraijmughal378-png/b0la-hunt3r/go/internal/models"
)

// Wave-9 review 2026-12-26.
func TestReviewDisguisedSensitiveFieldNames(t *testing.T) {
	for _, field := range []string{"𝐩assword", "ᴘassword", "pass\u0301word", "ⓟassword"} {
		tmpl := only(t, Analyze([]models.Exchange{
			ex("alice", "GET", "https://api.example.test/users/42", 200,
				`{"`+field+`":"x","name":"a"}`),
		}))
		if tmpl.Verdict != VerdictSensitive {
			t.Fatalf("field %q verdict = %s, want sensitive (%+v)", field, tmpl.Verdict, tmpl)
		}
	}
	// Positive control: ordinary field stays uniform.
	tmpl := only(t, Analyze([]models.Exchange{
		ex("alice", "GET", "https://api.example.test/users/42", 200, `{"name":"a"}`),
	}))
	if tmpl.Verdict != VerdictUniform {
		t.Fatalf("positive control verdict = %s", tmpl.Verdict)
	}
}

func TestReviewIdentityLeaksAndTwin(t *testing.T) {
	for _, label := range []string{
		"whsec_4f8c2e91a7b34d05", "alice@localhost", "password=hunter2secret",
	} {
		tmpl := only(t, Analyze([]models.Exchange{
			ex(label, "GET", "https://api.example.test/users/42", 200, `{"name":"a"}`),
		}))
		joined := strings.Join(tmpl.Identities, ",") + tmpl.Detail()
		if strings.Contains(joined, label) || strings.Contains(joined, "hunter2secret") {
			t.Fatalf("label %q leaked: %s", label, joined)
		}
	}
	// Math-bold twin aggregates with the plain identity.
	tmpl := only(t, Analyze([]models.Exchange{
		ex("alice", "GET", "https://api.example.test/users/42", 200, `{"name":"a"}`),
		ex("𝐚lice", "GET", "https://api.example.test/users/42", 200, `{"name":"a"}`),
	}))
	if len(tmpl.Identities) != 1 {
		t.Fatalf("math twin split identity: %+v", tmpl.Identities)
	}
}

func TestReviewTemplateSegmentsAndHandBuiltDetail(t *testing.T) {
	for _, seg := range []string{"usr_41", "42.json", "doc-9", "-42"} {
		tmpl := only(t, Analyze([]models.Exchange{
			ex("alice", "GET", "https://api.example.test/"+seg+"/profile", 200, `{"name":"a"}`),
		}))
		if strings.Contains(tmpl.Template, seg) {
			t.Fatalf("segment %q leaked in template %q", seg, tmpl.Template)
		}
	}
	d := Template{
		Method: "GET", Template: "/users/{id}", Verdict: VerdictDiffers,
		Identities: []string{"alice", "alice", "whsec_4f8c2e91a7b34d05"},
	}.Detail()
	if strings.Contains(d, "whsec_") || strings.Count(d, "alice") != 1 {
		t.Fatalf("hand-built Detail not scrubbed/deduped: %s", d)
	}
}
