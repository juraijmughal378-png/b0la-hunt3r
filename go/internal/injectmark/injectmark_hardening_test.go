package injectmark

import (
	"strings"
	"testing"

	"github.com/juraijmughal378-png/b0la-hunt3r/go/internal/models"
)

// Hardening wave 13 (2026-12-16): adversarial FP/TP shapes.

func hard13Ex(status int, url, req, resp string) models.Exchange {
	return models.Exchange{IdentityLabel: "alice", Method: "POST", Status: status,
		URL: url, RequestBody: req, ResponseBody: resp}
}

func hard13Verdicts(entries []Entry) map[string]Entry {
	out := map[string]Entry{}
	for _, e := range entries {
		out[e.Verdict] = e
	}
	return out
}

// A surname or product name containing a short marker as a
// substring is not an error signature.
func TestHardeningMarkerSubstringsAreNotSignatures(t *testing.T) {
	for _, body := range []string{
		`<p>Gibson guitars and Saxon history</p>`,
		`<p>Our bsonville office</p>`,
	} {
		if got := Analyze([]models.Exchange{
			hard13Ex(200, "https://api.example.test/page", "", body)}); len(got) != 0 {
			t.Fatalf("body %q flagged %+v", body, got)
		}
	}
	// The real shapes still flag.
	for _, body := range []string{"BSON type error", "net.sf.saxon.trans.XPathException"} {
		got := Analyze([]models.Exchange{
			hard13Ex(200, "https://api.example.test/page", "", body)})
		if len(got) != 1 || got[0].Verdict != VerdictSoftError {
			t.Fatalf("body %q entries = %+v", body, got)
		}
	}
}

// Operator keys are JSON keys as a JSON parser reads them:
// unicode-escaped keys and $or/$expr count; the same text
// inside a JSON string value or prose does not.
func TestHardeningOperatorKeysAreParsedJSON(t *testing.T) {
	loud := []string{
		`{"user":{"$n\u0065":null}}`,
		`{"user":{"\u0024ne":null}}`,
		`{"$or":[{"a":1}]}`,
		`{"$expr":{"$eq":["$a","$b"]}}`,
		`[{"id":{"$gt":""}}]`,
	}
	for _, body := range loud {
		got := Analyze([]models.Exchange{
			hard13Ex(200, "https://api.example.test/find", body, `{"ok":true}`)})
		if len(got) != 1 || got[0].Verdict != VerdictOperatorAccepted {
			t.Fatalf("body %s entries = %+v", body, got)
		}
	}
	quiet := []string{
		`{"q":"\"$ne\": 1"}`,
		`note="$ne":x`,
		`{"$network":"lan"}`,
	}
	for _, body := range quiet {
		if got := Analyze([]models.Exchange{
			hard13Ex(200, "https://api.example.test/find", body, `{"ok":true}`)}); len(got) != 0 {
			t.Fatalf("body %s flagged %+v", body, got)
		}
	}
}

// A probe in the URL fragment never reaches the server; a
// double-encoded probe that a second decode exposes does.
// An operator object plus a soft error are two signals, not
// one hiding the other.
func TestHardeningProbeFragmentDoubleEncodingAndPrecedence(t *testing.T) {
	frag := hard13Ex(500, "https://api.example.test/x#q=' OR '1'='1", "", "sqlstate 42P01")
	if got := Analyze([]models.Exchange{frag}); len(got) != 0 {
		t.Fatalf("fragment probe flagged %+v", got)
	}
	double := hard13Ex(500,
		"https://api.example.test/x?q=%2527%2520OR%2520%25271%2527%253D%25271",
		"", "sqlstate 42P01")
	got := Analyze([]models.Exchange{double})
	if len(got) != 1 || got[0].Verdict != VerdictProbeError {
		t.Fatalf("double-encoded probe entries = %+v", got)
	}
	both := hard13Ex(200, "https://api.example.test/find",
		`{"id":{"$ne":null}}`, "MongoError: bad query")
	by := hard13Verdicts(Analyze([]models.Exchange{both}))
	if _, ok := by[VerdictOperatorAccepted]; !ok {
		t.Fatalf("operator hidden by soft error: %+v", by)
	}
	if _, ok := by[VerdictSoftError]; !ok {
		t.Fatalf("soft error missing: %+v", by)
	}
}

// Signatures a client decodes (HTML entities, JSON unicode
// escapes) are still signatures; a signature beyond the
// scan bound and a nonsense status do not flag.
func TestHardeningSignatureDecodingAndBounds(t *testing.T) {
	for _, body := range []string{
		`error: sql&#32;syntax near x`,
		`{"error":"sql\u0020syntax"}`,
	} {
		got := Analyze([]models.Exchange{
			hard13Ex(200, "https://api.example.test/x", "", body)})
		if len(got) != 1 || got[0].Verdict != VerdictSoftError {
			t.Fatalf("body %s entries = %+v", body, got)
		}
	}
	huge := hard13Ex(200, "https://api.example.test/x", "",
		strings.Repeat("x", 300*1024)+" sqlstate")
	if got := Analyze([]models.Exchange{huge}); len(got) != 0 {
		t.Fatalf("signature beyond scan bound flagged %+v", got)
	}
	weird := hard13Ex(999, "https://api.example.test/x?q=' OR '1'='1", "", "sqlstate")
	if got := Analyze([]models.Exchange{weird}); len(got) != 0 {
		t.Fatalf("status 999 flagged %+v", got)
	}
}
