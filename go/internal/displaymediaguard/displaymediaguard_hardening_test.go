package displaymediaguard

import (
	"testing"

	"github.com/juraijmughal378-png/b0la-hunt3r/go/internal/models"
)

// Hardening: spelling variants a real page uses must
// still inventory; duplicated hits aggregate.
func TestHardeningSpellings(t *testing.T) {
	variants := []string{
		`<script>navigator.mediaDevices.getDisplayMedia({video:true})</script>`,
		`<script>navigator?.mediaDevices.getDisplayMedia({video:true})</script>`,
		`<script>navigator.mediaDevices.getDisplayMedia({video:true});navigator.mediaDevices.getDisplayMedia({video:true})</script>`,
	}
	for _, body := range variants {
		got := Analyze([]models.Exchange{ex("https://app.example.test/x", body)})
		if len(got) == 0 {
			t.Errorf("variant not inventoried: %s", body)
		}
	}
	got := Analyze([]models.Exchange{ex("https://app.example.test/x", `<script>navigator.mediaDevices.getDisplayMedia({video:true});navigator.mediaDevices.getDisplayMedia({video:true})</script>`)})
	total := 0
	for _, e := range got {
		total += e.Hits
	}
	if total < 2 {
		t.Errorf("duplicate hits not aggregated: %+v", got)
	}
	if got := Analyze([]models.Exchange{{IdentityLabel: "a", Method: "GET", Status: 404, URL: "https://app.example.test/x", ResponseBody: `<script>navigator.mediaDevices.getDisplayMedia({video:true})</script>`}}); len(got) != 0 {
		t.Errorf("404 scanned: %+v", got)
	}
}
