package normaudit

import (
	"encoding/base32"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"testing"
)

// Lane D 2027-01-01: LINK, UNLINK and PURGE are real
// state-changing methods (Rack override verbs, cache
// eviction), but a case naming one was rejected outright
// in Build and again in ParseReport, so its
// normalisation could not be audited at all.
func TestLaneDLinkUnlinkPurgeCases(t *testing.T) {
	for _, method := range []string{"LINK", "UNLINK", "PURGE"} {
		c := baseCase()
		c.Method = method
		rep, err := Build(Input{Cases: []Case{c}}, Options{})
		if err != nil {
			t.Fatalf("%s: %v", method, err)
		}
		if rep.Rows[0].Method != method {
			t.Fatalf("%s: row method %q", method, rep.Rows[0].Method)
		}
		raw, _ := json.Marshal(rep)
		if _, err := ParseReport(raw); err != nil {
			t.Fatalf("%s report roundtrip: %v", method, err)
		}
	}
	// Positive control: an unlisted method is still
	// rejected.
	c := baseCase()
	c.Method = "TRACE"
	if _, err := Build(Input{Cases: []Case{c}}, Options{}); err == nil {
		t.Fatal("TRACE case accepted")
	}
}

// A path carrying an encoded rendering of the private
// marker (base64/hex/base32) is marker-bearing exactly
// as the plain spelling is: an ignore rule stripping it
// must rate dangerous, not slip past as safe/risky.
func TestLaneDEncodedMarkerBearingPath(t *testing.T) {
	marker := "alice-private-note-xyz"
	forms := []string{
		base64.StdEncoding.EncodeToString([]byte(marker)),
		hex.EncodeToString([]byte(marker)),
		base32.StdEncoding.EncodeToString([]byte(marker)),
	}
	for _, form := range forms {
		if !containsMarker(form, []string{marker}) {
			t.Errorf("encoded marker %q not recognised", form)
		}
		c := baseCase()
		c.PrivatePaths = nil
		c.AttackerResp = resp(`{"id":101,"note":"redacted","copy":"` +
			form + `","csrfToken":"b1","ts":9,"viewer":"bob"}`)
		c.IgnorePaths = []string{"$.copy"}
		row := buildOne(t, c)
		if row.Verdict != "dangerous_normalisation" {
			t.Errorf("encoded copy %q: verdict %s dangerous=%v risky=%v",
				form, row.Verdict, row.DangerousPaths, row.RiskyPaths)
		}
	}
	// Positive control: an unrelated encoded blob is not
	// marker-bearing.
	other := base64.StdEncoding.EncodeToString([]byte("bob-public-note-abc"))
	if containsMarker(other, []string{marker}) {
		t.Fatal("unrelated blob judged marker-bearing")
	}
}

// QUERY is a safe read verb; a case naming it was
// rejected outright instead of audited.
func TestLaneDQueryCase(t *testing.T) {
	c := baseCase()
	c.Method = "QUERY"
	rep, err := Build(Input{Cases: []Case{c}}, Options{})
	if err != nil {
		t.Fatal(err)
	}
	raw, _ := json.Marshal(rep)
	if _, err := ParseReport(raw); err != nil {
		t.Fatalf("QUERY report roundtrip: %v", err)
	}
}
