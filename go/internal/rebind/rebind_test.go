package rebind

import (
	"strings"
	"testing"

	"github.com/juraijmughal378-png/b0la-hunt3r/go/internal/models"
)

const projectID = "209f5b8b-b06b-4434-8a64-2b7060612186"

func ex(identity, method, url string, status int, requestBody, responseBody string) models.Exchange {
	return models.Exchange{
		IdentityLabel: identity,
		Method:        method,
		URL:           url,
		Status:        status,
		RequestBody:   requestBody,
		ResponseBody:  responseBody,
	}
}

func TestCrossIdentityBodyReferenceServed(t *testing.T) {
	entries := Analyze([]models.Exchange{
		ex("alice", "GET", "http://lab/api/projects", 200, "", `[{"project_id":"`+projectID+`"}]`),
		ex("bob", "PATCH", "http://lab/api/documents/123456", 200, `{"project_id":"`+projectID+`"}`, `{}`),
	})
	if len(entries) != 1 {
		t.Fatalf("entries = %+v", entries)
	}
	e := entries[0]
	if e.Verdict != VerdictCrossServed || e.SourceIdentity != "alice" || e.UsingIdentity != "bob" {
		t.Fatalf("entry = %+v", e)
	}
	if e.Template != "/api/documents/{id}" || e.Field != "project_id" || e.Location != LocationBody {
		t.Fatalf("entry = %+v", e)
	}
	if strings.Contains(e.Detail(), projectID) {
		t.Fatalf("detail leaked identifier value: %s", e.Detail())
	}
}

func TestCrossIdentityReferenceRefused(t *testing.T) {
	entries := Analyze([]models.Exchange{
		ex("alice", "GET", "http://lab/api/projects", 200, "", `[{"id":123456}]`),
		ex("bob", "POST", "http://lab/api/documents", 403, `{"project_id":123456}`, `{}`),
	})
	if len(entries) != 1 || entries[0].Verdict != VerdictCrossRefused {
		t.Fatalf("entries = %+v", entries)
	}
}

func TestUnknownProvenanceReferenceServed(t *testing.T) {
	entries := Analyze([]models.Exchange{
		ex("bob", "POST", "http://lab/api/documents", 201, `{"parent_id":"parent-123456"}`, `{}`),
	})
	if len(entries) != 1 || entries[0].Verdict != VerdictUnknownServed || entries[0].SourceIdentity != "" {
		t.Fatalf("entries = %+v", entries)
	}
}

func TestOwnDisclosedReferenceOmitted(t *testing.T) {
	entries := Analyze([]models.Exchange{
		ex("bob", "GET", "http://lab/api/projects", 200, "", `[{"project_id":"`+projectID+`"}]`),
		ex("bob", "PATCH", "http://lab/api/documents/123456", 200, `{"project_id":"`+projectID+`"}`, `{}`),
	})
	if len(entries) != 0 {
		t.Fatalf("entries = %+v", entries)
	}
}

func TestSharedDisclosureOmitted(t *testing.T) {
	entries := Analyze([]models.Exchange{
		ex("alice", "GET", "http://lab/api/projects", 200, "", `[{"project_id":"`+projectID+`"}]`),
		ex("bob", "GET", "http://lab/api/projects", 200, "", `[{"project_id":"`+projectID+`"}]`),
		ex("bob", "PATCH", "http://lab/api/documents/123456", 200, `{"project_id":"`+projectID+`"}`, `{}`),
	})
	if len(entries) != 0 {
		t.Fatalf("entries = %+v", entries)
	}
}

func TestReadRequestIgnored(t *testing.T) {
	entries := Analyze([]models.Exchange{
		ex("bob", "GET", "http://lab/api/documents?project_id="+projectID, 200, "", `{}`),
	})
	if len(entries) != 0 {
		t.Fatalf("entries = %+v", entries)
	}
}

func TestQueryReferenceAndFormBody(t *testing.T) {
	entries := Analyze([]models.Exchange{
		ex("bob", "POST", "http://lab/api/documents?project_id="+projectID, 200, "owner_id=owner-123456", `{}`),
	})
	if len(entries) != 2 {
		t.Fatalf("entries = %+v", entries)
	}
	locations := map[string]bool{}
	for _, e := range entries {
		locations[e.Location] = true
	}
	if !locations[LocationQuery] || !locations[LocationBody] {
		t.Fatalf("entries = %+v", entries)
	}
}

func TestArrayReferenceValuesCountedNotListed(t *testing.T) {
	entries := Analyze([]models.Exchange{
		ex("bob", "POST", "http://lab/api/documents", 200, `{"project_ids":["project-111111","project-222222"]}`, `{}`),
	})
	if len(entries) != 1 || entries[0].DistinctValues != 2 || entries[0].Hits != 2 {
		t.Fatalf("entries = %+v", entries)
	}
}

func TestWeakAndBareAndSecretFieldsIgnored(t *testing.T) {
	entries := Analyze([]models.Exchange{
		ex("bob", "POST", "http://lab/api/orders", 200, `{"id":123456,"product_id":3,"session_id":"session-123456"}`, `{}`),
	})
	if len(entries) != 0 {
		t.Fatalf("entries = %+v", entries)
	}
}

func TestInconclusiveOutcome(t *testing.T) {
	entries := Analyze([]models.Exchange{
		ex("alice", "GET", "http://lab/api/projects", 200, "", `[{"project_id":"`+projectID+`"}]`),
		ex("bob", "PATCH", "http://lab/api/documents/123456", 500, `{"project_id":"`+projectID+`"}`, `{}`),
	})
	if len(entries) != 1 || entries[0].Verdict != VerdictCrossInconclusive {
		t.Fatalf("entries = %+v", entries)
	}
}

func TestEmptyInput(t *testing.T) {
	if entries := Analyze(nil); len(entries) != 0 {
		t.Fatalf("entries = %+v", entries)
	}
}
