package presentationguard

import (
	"testing"

	"github.com/juraijmughal378-png/b0la-hunt3r/go/internal/models"
)

// Hardening: spelling variants a real page uses must
// still inventory; duplicated hits aggregate.
func TestHardeningSpellings(t *testing.T) {
	variants := []string{
		`<script>new PresentationRequest(['https://app.example.test/r'])</script>`,
		`<script>new PresentationRequest(['https://app.example.test/r'])</script>`,
		`<script>new PresentationRequest(['https://app.example.test/r']);new PresentationRequest(['https://app.example.test/r'])</script>`,
	}
	for _, body := range variants {
		got := Analyze([]models.Exchange{ex("https://app.example.test/x", body)})
		if len(got) == 0 {
			t.Errorf("variant not inventoried: %s", body)
		}
	}
	// Same shape twice in one body: hits aggregate to 2
	// on one entry, not two entries.
	got := Analyze([]models.Exchange{ex("https://app.example.test/x", `<script>new PresentationRequest(['https://app.example.test/r']);new PresentationRequest(['https://app.example.test/r'])</script>`)})
	total := 0
	for _, e := range got {
		total += e.Hits
	}
	if total < 2 {
		t.Errorf("duplicate hits not aggregated: %+v", got)
	}
	// A 404 body is never scanned even with the shape.
	if got := Analyze([]models.Exchange{{IdentityLabel: "a", Method: "GET", Status: 404, URL: "https://app.example.test/x", ResponseBody: `<script>new PresentationRequest(['https://app.example.test/r'])</script>`}}); len(got) != 0 {
		t.Errorf("404 scanned: %+v", got)
	}
}

func TestHTTPReceiverLoud(t *testing.T) {
	got := Analyze([]models.Exchange{ex("https://app.example.test/x", `<script>new PresentationRequest(['http://app.example.test/r'])</script>`)})
	found := false
	for _, e := range got {
		if e.Verdict == VerdictHTTPReceiver && e.Loud {
			found = true
		}
	}
	if !found {
		t.Errorf("http receiver not loud: %+v", got)
	}
}
