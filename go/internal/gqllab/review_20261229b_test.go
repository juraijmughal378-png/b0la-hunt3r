package gqllab

// Second pass 2026-12-29 (lane AL): duplicate keys via
// case variants. The envelope duplicate scan compares
// keys exactly, but the envelope decodes into a struct
// and encoding/json matches struct fields
// case-insensitively, so {"query":"<benign>","Query":
// "<other>"} executed the second query last-wins — the
// smuggle the duplicate-key guard exists to refuse,
// spelled with a capital. A lone "Query" was likewise
// executed as the query member.

import (
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
)

func labRaw20261229b(t *testing.T, srv *Server, body string) (int, string) {
	t.Helper()
	req := httptest.NewRequest(http.MethodPost, "/graphql", strings.NewReader(body))
	req.Header.Set("Authorization", "Bearer "+bobToken)
	rec := httptest.NewRecorder()
	srv.Handler().ServeHTTP(rec, req)
	return rec.Code, rec.Body.String()
}

func TestLaneAL20261229bCaseVariantEnvelopeKeysRefused(t *testing.T) {
	srv, _ := labServer(t, Defended)
	for name, body := range map[string]string{
		"query then Query": `{"query":"query { viewer { documents { id } } }","Query":"query { document(id: \"2\") { body } }"}`,
		"Query then query": `{"Query":"query { document(id: \"2\") { body } }","query":"query { viewer { documents { id } } }"}`,
		"lone Query":       `{"Query":"query { viewer { documents { id } } }"}`,
		"batch QUERY":      `[{"query":"query { viewer { documents { id } } }","QUERY":"query { document(id: \"2\") { body } }"}]`,
		"variables variant": `{"query":"query($id: ID!) { document(id: $id) { id } }",` +
			`"variables":{"id":"2"},"Variables":{"id":"1"}}`,
		"operationName variant": `{"query":"query { viewer { documents { id } } }","operationName":null,"OperationName":"x"}`,
	} {
		code, out := labRaw20261229b(t, srv, body)
		if code != http.StatusBadRequest {
			t.Errorf("%s: status=%d body=%s, want 400 bad envelope", name, code, out)
		}
		if strings.Contains(out, srv.BobMarker) {
			t.Errorf("%s: case-variant query executed: %s", name, out)
		}
	}
}

func TestLaneAL20261229bExactEnvelopeControls(t *testing.T) {
	srv, _ := labServer(t, Defended)
	code, out := labRaw20261229b(t, srv, `{"query":"query { viewer { documents { id } } }"}`)
	if code != http.StatusOK || !strings.Contains(out, `"documents"`) {
		t.Errorf("exact envelope broke: %d %s", code, out)
	}
	// Case-distinct variable names are distinct GraphQL
	// variables, not envelope duplicates.
	code, out = labRaw20261229b(t, srv,
		`{"query":"query($id: ID!) { document(id: $id) { id owner } }","variables":{"id":"2","ID":"1"}}`)
	if code != http.StatusOK || !strings.Contains(out, `"owner":"bob"`) {
		t.Errorf("case-distinct variables refused: %d %s", code, out)
	}
	// Unknown extension keys stay tolerated.
	code, out = labRaw20261229b(t, srv,
		`{"query":"query { viewer { documents { id } } }","extensions":{"trace":true}}`)
	if code != http.StatusOK || !strings.Contains(out, `"documents"`) {
		t.Errorf("extensions key refused: %d %s", code, out)
	}
}
