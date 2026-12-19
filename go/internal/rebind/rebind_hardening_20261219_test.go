package rebind

import (
	"strings"
	"testing"
	"unicode"

	"github.com/juraijmughal378-png/b0la-hunt3r/go/internal/models"
)

// Hardening 2026-12-19: provenance symmetry for flat
// binding names, form/BOM body recovery, field-name
// folding vs credential segments, value-spelling
// canonicalisation, identity format/unlabelled handling,
// field canonical grouping, template/field caps, and
// POST method-override grouping. Values never printed.

func TestH19FlatBindingNameProvenance(t *testing.T) {
	// A flat workspace/owner value disclosed in a response
	// is provenance for the same flat binding in a request:
	// cross-identity when another caller binds it, omitted
	// when the disclosed-to caller binds it.
	cross := Analyze([]models.Exchange{
		ex("alice", "GET", "http://lab/api/me", 200, "", `{"workspace":"ws-12345678","owner":"owner-123456"}`),
		ex("bob", "POST", "http://lab/api/docs", 200, `{"workspace":"ws-12345678"}`, `{}`),
	})
	if len(cross) != 1 || cross[0].Verdict != VerdictCrossServed ||
		cross[0].SourceIdentity != "alice" || cross[0].Field != "workspace" {
		t.Fatalf("flat workspace cross = %+v", cross)
	}
	own := Analyze([]models.Exchange{
		ex("bob", "GET", "http://lab/api/me", 200, "", `{"tenant":"tenant-123456"}`),
		ex("bob", "POST", "http://lab/api/docs", 200, `{"tenant":"tenant-123456"}`, `{}`),
	})
	if len(own) != 0 {
		t.Fatalf("own flat tenant flagged: %+v", own)
	}
	// Nested guid binds like nested id; assigned_to /
	// created_by / owned_by are owner-style bindings.
	entries := Analyze([]models.Exchange{
		ex("bob", "POST", "http://lab/api/docs", 200,
			`{"workspace":{"guid":"ws-12345678"},"assigned_to":"user-123456","created_by":"user-654321","owned_by":"user-111111"}`, `{}`),
	})
	fields := map[string]bool{}
	for _, e := range entries {
		fields[e.Field] = true
	}
	if len(entries) != 4 || !fields["workspace_id"] || !fields["assigned_to"] ||
		!fields["created_by"] || !fields["owned_by"] {
		t.Fatalf("entries = %+v", entries)
	}
}

func TestH19FormPartialAndBOM(t *testing.T) {
	// One malformed form pair must not discard the whole
	// body; semicolon separators carry the same shape.
	for _, body := range []string{
		"note=100%&project_id=proj-123456",
		"note=x;project_id=proj-123456",
	} {
		entries := Analyze([]models.Exchange{
			ex("bob", "POST", "http://lab/api/docs", 200, body, `{}`),
		})
		if len(entries) != 1 || entries[0].Field != "project_id" {
			t.Fatalf("form body %q = %+v", body, entries)
		}
	}
	// A BOM before a JSON body/response is transport noise,
	// not a different shape.
	entries := Analyze([]models.Exchange{
		ex("bob", "POST", "http://lab/api/docs", 200, "\ufeff{\"project_id\":\"proj-123456\"}", `{}`),
	})
	if len(entries) != 1 || entries[0].Field != "project_id" {
		t.Fatalf("BOM request = %+v", entries)
	}
	own := Analyze([]models.Exchange{
		ex("bob", "GET", "http://lab/api/projects", 200, "", "\ufeff[{\"id\":\"proj-123456\"}]"),
		ex("bob", "POST", "http://lab/api/docs", 200, `{"project_id":"proj-123456"}`, `{}`),
	})
	if len(own) != 0 {
		t.Fatalf("BOM disclosure own binding flagged: %+v", own)
	}
}

func TestH19FieldNameFoldingAndCredentialSegments(t *testing.T) {
	// Homoglyph, fullwidth and zero-width spellings of a
	// reference field are the same field.
	entries := Analyze([]models.Exchange{
		ex("bob", "POST", "http://lab/api/docs", 200,
			"{\"project_іd\":\"proj-111111\",\"ｐroject_id\":\"proj-222222\",\"project\u200b_id\":\"proj-333333\",\"project＿id\":\"proj-444444\"}", `{}`),
	})
	if len(entries) != 1 || entries[0].DistinctValues != 4 {
		t.Fatalf("folded field spellings = %+v, want one entry, 4 values", entries)
	}
	for _, r := range entries[0].Field + entries[0].Detail() {
		if unicode.Is(unicode.Cf, r) {
			t.Fatalf("format character survived in field/detail: %q", entries[0].Detail())
		}
	}
	// Credential substrings inside ordinary words are not
	// credential fields (footprint/secretary/cookiecutter),
	// while credential segments and credential-material
	// names stay quiet.
	entries = Analyze([]models.Exchange{
		ex("bob", "POST", "http://lab/api/docs", 200,
			`{"footprint_id":"foot-123456","secretary_id":"secr-123456","cookiecutter_id":"cook-123456","x_session_id":"sess-123456","refresh_token_id":"tok-1234567","api_key_id":"key-1234567","access_key_id":"acc-1234567","totp_id":"totp-123456","passcode_id":"pass-123456","passphrase_id":"phra-123456","mnemonic_id":"mnem-123456"}`, `{}`),
	})
	fields := map[string]bool{}
	for _, e := range entries {
		fields[e.Field] = true
	}
	if len(entries) != 3 || !fields["footprint_id"] || !fields["secretary_id"] ||
		!fields["cookiecutter_id"] {
		t.Fatalf("entries = %+v, want footprint/secretary/cookiecutter only", entries)
	}
}

func TestH19ValueSpellingCanonicalisation(t *testing.T) {
	bare := strings.ReplaceAll(projectID, "-", "")
	cross := Analyze([]models.Exchange{
		ex("alice", "GET", "http://lab/api/projects", 200, "", `[{"id":"`+projectID+`"}]`),
		ex("bob", "PATCH", "http://lab/api/docs/123456", 200,
			`{"project_id":"`+strings.ToUpper(bare)+`"}`, `{}`),
	})
	if len(cross) != 1 || cross[0].Verdict != VerdictCrossServed {
		t.Fatalf("bare-hex UUID cross = %+v", cross)
	}
	own := Analyze([]models.Exchange{
		ex("bob", "GET", "http://lab/api/projects", 200, "", `[{"id":"`+bare+`"}]`),
		ex("bob", "PATCH", "http://lab/api/docs/123456", 200,
			`{"project_id":"{`+projectID+`}"}`, `{}`),
		ex("bob", "PATCH", "http://lab/api/docs/123456", 200,
			`{"project_id":"urn:uuid:`+projectID+`"}`, `{}`),
	})
	if len(own) != 0 {
		t.Fatalf("own braced/urn UUID flagged: %+v", own)
	}
	// A leading + on a numeric id is the same number.
	cross = Analyze([]models.Exchange{
		ex("alice", "GET", "http://lab/api/projects", 200, "", `[{"id":123456}]`),
		ex("bob", "POST", "http://lab/api/docs", 200, `{"project_id":"+123456"}`, `{}`),
	})
	if len(cross) != 1 || cross[0].Verdict != VerdictCrossServed {
		t.Fatalf("+numeric cross = %+v", cross)
	}
}

func TestH19IdentityFormatAndUnlabelled(t *testing.T) {
	// Format characters in a label do not mint a second
	// identity, and never reach the Detail sentence.
	own := Analyze([]models.Exchange{
		ex("alice\u200b\u202e", "GET", "http://lab/api/projects", 200, "", `[{"id":"proj-123456"}]`),
		ex("alice", "POST", "http://lab/api/docs", 200, `{"project_id":"proj-123456"}`, `{}`),
	})
	if len(own) != 0 {
		t.Fatalf("format-spelled own identity flagged: %+v", own)
	}
	// An unlabelled disclosure and an unlabelled binding
	// cannot be proven the same identity: the binding is
	// inventoried as unknown provenance, not omitted.
	entries := Analyze([]models.Exchange{
		ex("", "GET", "http://lab/api/projects", 200, "", `[{"id":"proj-123456"}]`),
		ex("", "POST", "http://lab/api/docs", 200, `{"project_id":"proj-123456"}`, `{}`),
	})
	if len(entries) != 1 || entries[0].Verdict != VerdictUnknownServed ||
		entries[0].UsingIdentity != "(unlabelled)" {
		t.Fatalf("unlabelled pair = %+v", entries)
	}
	// Unlabelled on either side downgrades cross to
	// unknown: the unlabelled party might be the other.
	entries = Analyze([]models.Exchange{
		ex("", "GET", "http://lab/api/projects", 200, "", `[{"id":"proj-123456"}]`),
		ex("bob", "POST", "http://lab/api/docs", 200, `{"project_id":"proj-123456"}`, `{}`),
	})
	if len(entries) != 1 || entries[0].Verdict != VerdictUnknownServed {
		t.Fatalf("unlabelled disclosure = %+v", entries)
	}
	entries = Analyze([]models.Exchange{
		ex("alice", "GET", "http://lab/api/projects", 200, "", `[{"id":"proj-123456"}]`),
		ex("", "POST", "http://lab/api/docs", 200, `{"project_id":"proj-123456"}`, `{}`),
	})
	if len(entries) != 1 || entries[0].Verdict != VerdictUnknownServed ||
		entries[0].UsingIdentity != "(unlabelled)" ||
		strings.Contains(entries[0].Detail(), "never to the caller") {
		t.Fatalf("unlabelled caller = %+v detail %q", entries, entries[0].Detail())
	}
}

func TestH19FieldCanonicalGrouping(t *testing.T) {
	// project_id[] and project_id in one query are one
	// reference, counted once.
	entries := Analyze([]models.Exchange{
		ex("bob", "POST", "http://lab/api/docs?project_id[]=proj-123456&project_id=proj-123456", 200, "", `{}`),
	})
	if len(entries) != 1 || entries[0].Hits != 1 || entries[0].Field != "project_id" {
		t.Fatalf("bracket-array grouping = %+v", entries)
	}
	// project[id] (query) and {"project":{"id":…}} (body)
	// name the same field; locations stay separate entries
	// with one hit each.
	entries = Analyze([]models.Exchange{
		ex("bob", "POST", "http://lab/api/docs?project[id]=proj-123456", 200,
			`{"project":{"id":"proj-123456"},"project_id":"proj-123456"}`, `{}`),
	})
	if len(entries) != 2 {
		t.Fatalf("bracket/nested entries = %+v, want 2 (query+body)", entries)
	}
	for _, e := range entries {
		if e.Field != "project_id" || e.Hits != 1 {
			t.Fatalf("entry = %+v, want project_id with 1 hit", e)
		}
	}
}

func TestH19TemplateFieldCapsAndFormat(t *testing.T) {
	long := strings.Repeat("a", 500)
	entries := Analyze([]models.Exchange{
		ex("bob", "POST", "http://lab/api/"+long+"\u202e/docs", 200,
			`{"project_id":"proj-123456"}`, `{}`),
	})
	if len(entries) != 1 || strings.Contains(entries[0].Template, long) ||
		strings.ContainsRune(entries[0].Template, '\u202e') ||
		len(entries[0].Detail()) > 400 {
		t.Fatalf("long/bidi template = %+v", entries)
	}
	// A trailing bidi override does not hide the field,
	// and a hostile over-long field name folds.
	entries = Analyze([]models.Exchange{
		ex("bob", "POST", "http://lab/api/docs", 200,
			"{\"project_id\u202e\":\"proj-123456\",\""+long+"_id\":\"proj-654321\"}", `{}`),
	})
	if len(entries) != 2 {
		t.Fatalf("entries = %+v, want 2", entries)
	}
	for _, e := range entries {
		if strings.Contains(e.Field, long) || strings.ContainsRune(e.Field, '\u202e') ||
			len(e.Detail()) > 400 {
			t.Fatalf("field leaked: %+v detail %q", e, e.Detail())
		}
	}
}

func TestH19PostMethodOverrideGrouping(t *testing.T) {
	// A POST tunnelling DELETE via _method is the DELETE
	// route for grouping; an override to GET is ignored by
	// frameworks and stays POST.
	entries := Analyze([]models.Exchange{
		ex("bob", "POST", "http://lab/api/docs/123456", 200,
			"_method=DELETE&project_id=proj-123456", `{}`),
		ex("bob", "DELETE", "http://lab/api/docs/123456", 200,
			`{"project_id":"proj-123456"}`, `{}`),
		ex("bob", "POST", "http://lab/api/docs", 200,
			`{"_method":"GET","project_id":"proj-654321"}`, `{}`),
	})
	if len(entries) != 2 {
		t.Fatalf("entries = %+v, want DELETE group + POST", entries)
	}
	byMethod := map[string]Entry{}
	for _, e := range entries {
		byMethod[e.Method] = e
	}
	if byMethod["DELETE"].Hits != 2 || byMethod["POST"].Hits != 1 {
		t.Fatalf("entries = %+v", entries)
	}
}
