package profilediff

import (
	"testing"

	"github.com/juraijmughal378-png/b0la-hunt3r/go/internal/differ"
)

// Lane F (2026-12-23): bogus Content-Type essences fall
// back to the stricter auto profile through the adapter
// too, and duplicate header spellings keep their
// deterministic pick.

func TestLaneFBogusContentTypeFallsBackToAuto(t *testing.T) {
	headers := map[string]string{"Content-Type": "application/+json"}
	a := `{"id":42,"request_id":"req-aaa"}`
	b := `{"id":42,"request_id":"req-bbb"}`
	res := Compare(headers, a, b)
	if res.Profile != differ.ProfileAuto {
		t.Errorf("profile=%q, want auto for bogus essence", res.Profile)
	}
	if res.Equal {
		t.Error("bogus +json essence masked request_id into equality")
	}
	if !res.TriageOnly || res.HonestyNote != HonestyNote {
		t.Error("honesty contract dropped")
	}
}

func TestLaneFContentTypeDeterministicSpelling(t *testing.T) {
	headers := map[string]string{
		"content-type": "text/plain",
		"CONTENT-TYPE": "application/json",
		"Content_Type": "text/html", // not a spelling variant: underscore
	}
	// Exact "Content-Type" absent: lexicographically first
	// fold-spelling wins ("CONTENT-TYPE" < "content-type").
	ct, ok := ContentType(headers)
	if !ok || ct != "application/json" {
		t.Errorf("ContentType=%q,%v want application/json,true", ct, ok)
	}
	headers["Content-Type"] = "text/html"
	ct, ok = ContentType(headers)
	if !ok || ct != "text/html" {
		t.Errorf("exact spelling: ContentType=%q,%v want text/html,true", ct, ok)
	}
}
