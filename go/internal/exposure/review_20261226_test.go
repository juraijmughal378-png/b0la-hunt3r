package exposure

import (
	"strings"
	"testing"

	"github.com/juraijmughal378-png/b0la-hunt3r/go/internal/models"
)

func TestReview20261226DisguisedSensitiveNames(t *testing.T) {
	for _, name := range []string{"𝐩assword", "ᴘassword", "ⓟassword", "pass\u0301word", "🄿assword", "𝐚piKey"} {
		if !IsSensitiveName(name) {
			t.Errorf("IsSensitiveName(%q) = false, want true", name)
		}
	}
	for _, name := range []string{"author", "shipping", "passwordChangedAt"} {
		// passwordChangedAt is sensitive-named but metadata;
		// IsSensitiveName itself stays true for it, so only
		// the lookalikes are pinned quiet here.
		if name != "passwordChangedAt" && IsSensitiveName(name) {
			t.Errorf("IsSensitiveName(%q) = true, want false", name)
		}
	}
	// End to end: math-bold password field is a finding, and a
	// math-bold method aggregates with the plain verb.
	report := ScanExchanges([]models.Exchange{
		{IdentityLabel: "alice", Method: "𝐆𝐄𝐓", URL: "https://lab.test/api/users/42", Status: 200,
			ResponseBody: `{"𝐩assword":"hunter2secret"}`},
		{IdentityLabel: "𝐚lice", Method: "GET", URL: "https://lab.test/api/users/43", Status: 200,
			ResponseBody: `{"password":"hunter2secret"}`},
	}, nil)
	found := 0
	for _, f := range report.Findings {
		if f.Kind == "sensitive_field" {
			found++
			if len(f.Identities) != 1 {
				t.Errorf("identity twin split: %+v", f.Identities)
			}
		}
		if strings.Contains(f.FieldPath+f.URL+f.IdentityLabel, "hunter2secret") {
			t.Errorf("value leaked: %+v", f)
		}
	}
	if found == 0 {
		t.Errorf("no sensitive_field finding: %+v", report.Findings)
	}
}

func TestReview20261226SecretLabelsAndSegments(t *testing.T) {
	for _, label := range []string{"whsec_abc123secret", "npm_abc123secret", "hf_abc123secret", "alice,bob", "alice@localhost"} {
		report := ScanExchanges([]models.Exchange{
			{IdentityLabel: label, Method: "GET", URL: "https://lab.test/api/users", Status: 200,
				ResponseBody: `{"password":"hunter2secret"}`},
		}, nil)
		if len(report.Findings) == 0 {
			t.Fatalf("%q: no findings", label)
		}
		for _, f := range report.Findings {
			joined := f.IdentityLabel + strings.Join(f.Identities, ",") + f.URL + f.FieldPath
			if strings.Contains(joined, label) || strings.Contains(joined, "abc123") {
				t.Errorf("label %q leaked: %s", label, joined)
			}
		}
	}
	for _, seg := range []string{"whsec_abc123secret", "usr_41", "42.json", "doc-9", "alice@localhost"} {
		report := ScanExchanges([]models.Exchange{
			{IdentityLabel: "alice", Method: "GET", URL: "https://lab.test/api/" + seg, Status: 200,
				ResponseBody: `{"password":"hunter2secret"}`},
		}, nil)
		for _, f := range report.Findings {
			if strings.Contains(f.URL, seg) {
				t.Errorf("segment %q leaked in URL %q", seg, f.URL)
			}
		}
	}
	// Dynamic JSON key carrying a webhook secret must not print.
	report := ScanExchanges([]models.Exchange{
		{IdentityLabel: "alice", Method: "GET", URL: "https://lab.test/api/users", Status: 200,
			ResponseBody: `{"whsec_abc123secret":{"password":"hunter2secret"}}`},
	}, nil)
	for _, f := range report.Findings {
		if strings.Contains(f.FieldPath, "abc123") {
			t.Errorf("dynamic key leaked in field path %q", f.FieldPath)
		}
	}
}
