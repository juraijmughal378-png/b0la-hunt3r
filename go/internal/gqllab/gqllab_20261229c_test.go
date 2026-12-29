package gqllab

// Lane BD third pass 2026-12-29: a hand-built Server
// (zero value, or a Mode spelling New would refuse)
// panicked in Handler on the nil Requests map, and an
// unknown Mode fell through enforces() to vulnerable —
// a typo'd "Defended" silently served cross-owner reads
// instead of failing closed. A nil *Server panicked in
// RequestCount/Replant/Handler too.

import (
	"net/http/httptest"
	"strings"
	"testing"
)

func TestLaneBD20261229cHandBuiltServerFailsClosed(t *testing.T) {
	query := `{"query":"{ document(id:\"1\") { id body } }"}`
	serve := func(s *Server) (int, string) {
		req := httptest.NewRequest("POST", "/graphql", strings.NewReader(query))
		req.Header.Set("Authorization", "Bearer "+bobToken)
		rec := httptest.NewRecorder()
		s.Handler().ServeHTTP(rec, req)
		return rec.Code, rec.Body.String()
	}

	// Unknown/typo'd modes must not execute at all.
	for _, mode := range []Mode{"", "Defended", "defended ", "vulnerabl"} {
		code, body := serve(&Server{Mode: mode})
		if code < 400 {
			t.Errorf("mode %q: status %d body %s, want refusal", mode, code, body)
		}
	}
	// A hand-built valid-mode server has no seed docs and
	// no Requests map: it must answer, not panic, and
	// must not serve alice's document to bob.
	code, body := serve(&Server{Mode: Defended})
	if code != 200 || strings.Contains(body, "alice private") {
		t.Errorf("hand-built defended: status %d body %s", code, body)
	}
	// Nil server: no panic anywhere.
	var nilSrv *Server
	if got := nilSrv.RequestCount("document"); got != 0 {
		t.Errorf("nil RequestCount = %d", got)
	}
	nilSrv.Replant()
	if code, _ := serve(nilSrv); code < 400 {
		t.Errorf("nil server Handler status = %d, want refusal", code)
	}

	// Positive controls: New-built labs behave as before —
	// defended refuses bob, vulnerable serves him.
	defended, err := New(Defended)
	if err != nil {
		t.Fatal(err)
	}
	if code, body := serve(defended); code != 200 || strings.Contains(body, defended.AliceMarker) {
		t.Errorf("defended control: status %d body %s", code, body)
	}
	vuln, err := New(Vulnerable)
	if err != nil {
		t.Fatal(err)
	}
	if code, body := serve(vuln); code != 200 || !strings.Contains(body, vuln.AliceMarker) {
		t.Errorf("vulnerable control: status %d, marker not served", code)
	}
	if vuln.RequestCount("document") != 1 {
		t.Errorf("vulnerable RequestCount = %d, want 1", vuln.RequestCount("document"))
	}
}
