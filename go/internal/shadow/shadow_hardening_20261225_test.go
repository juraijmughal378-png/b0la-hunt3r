package shadow

import (
	"testing"

	"github.com/juraijmughal378-png/b0la-hunt3r/go/internal/models"
)

// Wave5 Lane Z (2026-12-25): a HEAD recording on a
// declared GET route was a shadow_route_open beside a
// zombie GET — HEAD is GET without a body and frameworks
// serve it from the GET handler; specs rarely declare it.
func TestWave5ZHeadOnDeclaredGetIsExercised(t *testing.T) {
	report := Analyze(parseSpec(t, baseSpec), []models.Exchange{
		ex("alice", "HEAD", "http://lab/api/documents/9", 200),
	})
	if len(report.Shadow) != 0 {
		t.Fatalf("HEAD on declared GET shadowed: %+v", report.Shadow)
	}
	if report.MatchedExchanges != 1 || report.ExercisedOps != 1 {
		t.Fatalf("counts = %+v, want matched/exercised 1", report)
	}
	for _, z := range report.Zombie {
		if z.Operation.Method == "GET" && z.Operation.Path == "/api/documents/{id}" {
			t.Fatalf("GET still zombie after HEAD: %+v", report.Zombie)
		}
	}
}

// A declared HEAD operation wins its own recordings, and
// a HEAD on no declared route stays shadow.
func TestWave5ZDeclaredHeadAndShadowHead(t *testing.T) {
	spec := parseSpec(t, `{"paths":{
		"/api/docs/{id}":{"head":{"responses":{"200":{}}},
			"get":{"responses":{"200":{}}}}
	}}`)
	report := Analyze(spec, []models.Exchange{
		ex("alice", "HEAD", "http://lab/api/docs/9", 200),
		ex("alice", "HEAD", "http://lab/api/legacy/9", 200),
	})
	if report.ExercisedOps != 1 {
		t.Fatalf("exercised=%d, want 1 (declared HEAD only): %+v",
			report.ExercisedOps, report)
	}
	if len(report.Shadow) != 1 || report.Shadow[0].Method != "HEAD" ||
		report.Shadow[0].Template != "/api/legacy/{id}" {
		t.Fatalf("shadow=%+v, want HEAD /api/legacy/{id}", report.Shadow)
	}
	// The GET twin was not exercised by the HEAD recording
	// when a HEAD operation is declared.
	foundZombieGET := false
	for _, z := range report.Zombie {
		if z.Operation.Method == "GET" {
			foundZombieGET = true
		}
	}
	if !foundZombieGET {
		t.Fatalf("GET should stay zombie: %+v", report.Zombie)
	}
}
