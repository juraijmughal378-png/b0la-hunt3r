package grants

import (
	"fmt"
	"reflect"
	"strings"
	"testing"

	"github.com/juraijmughal378-png/b0la-hunt3r/go/internal/models"
)

// Hardening tests for the documented behaviour in the
// package comment: grant detection (method, path words,
// body action, export/schedule, notify/alert object rule),
// object attribution (path IDs first, then body id/*_id,
// never the response), and the lifetime verdicts
// (revocation, post-revocation delivery, re-validation).

func TestHardeningEmptyAndMetadata(t *testing.T) {
	for _, in := range [][]models.Exchange{nil, {}} {
		got := Analyze(in)
		if got == nil || len(got) != 0 {
			t.Fatalf("Analyze(%v) = %v, want empty non-nil", in, got)
		}
	}
	// Chronological order is kept (not sorted), indexes
	// point at the creating exchange, ID-shaped segments
	// collapse in Family/Endpoint, and the method is
	// upper-cased in Endpoint even when recorded lowercase.
	got := Analyze([]models.Exchange{
		ex("alice", "GET", "/api/documents/123", 200, "", `{"id": 123}`),
		ex("bob", "post", "/api/documents/550e8400-e29b-41d4-a716-446655440000/follow", 201, "", `{"id": 9}`),
		ex("alice", "POST", "/api/documents/507f1f77bcf86cd799439011/watch", 201, "", `{"id": 10}`),
	})
	if len(got) != 2 {
		t.Fatalf("want 2 grants, got %+v", got)
	}
	if got[0].IdentityLabel != "bob" || got[0].CreatedIndex != 1 ||
		got[0].ObjectID != "550e8400-e29b-41d4-a716-446655440000" ||
		got[0].Family != "/api/documents/{id}/follow" ||
		got[0].Endpoint != "POST /api/documents/{id}/follow" ||
		got[0].RevokedIndex != -1 || got[0].DeliveryAfterRev || got[0].Revalidated {
		t.Errorf("first grant = %+v", got[0])
	}
	if got[1].IdentityLabel != "alice" || got[1].CreatedIndex != 2 ||
		got[1].ObjectID != "507f1f77bcf86cd799439011" ||
		got[1].Family != "/api/documents/{id}/watch" {
		t.Errorf("second grant = %+v", got[1])
	}
}

func TestHardeningKindAliasesAndNormalisation(t *testing.T) {
	cases := []struct{ segment, kind, beneficiary string }{
		{"follows", "follow", BeneficiarySelf},
		{"FOLLOW", "follow", BeneficiarySelf},
		{"subscription", "subscribe", BeneficiarySelf},
		{"subscriptions", "subscribe", BeneficiarySelf},
		{"watcher", "watch", BeneficiarySelf},
		{"watchers", "watch", BeneficiarySelf},
		{"sharing", "share", BeneficiaryOther},
		{"notification", "notify", BeneficiarySelf},
		{"notifications", "notify", BeneficiarySelf},
		{"alert", "alert", BeneficiarySelf},
		{"digest", "digest", BeneficiarySelf},
		{"webhooks", "webhook", BeneficiaryExternal},
		{"hook", "webhook", BeneficiaryExternal},
		{"hooks", "webhook", BeneficiaryExternal},
		{"scheduled", "schedule", BeneficiarySelf},
		{"reminders", "reminder", BeneficiarySelf},
		{"saved-search", "saved-search", BeneficiarySelf},
		{"saved_search", "saved-search", BeneficiarySelf},
		{"SavedSearch", "saved-search", BeneficiarySelf},
	}
	for _, tc := range cases {
		got := Analyze([]models.Exchange{
			ex("alice", "POST", "/api/documents/123/"+tc.segment, 201, "", `{"id": 9}`),
		})
		if len(got) != 1 || got[0].Kind != tc.kind ||
			got[0].Beneficiary != tc.beneficiary || got[0].ObjectID != "123" {
			t.Errorf("segment %q: got %+v, want kind %q beneficiary %q",
				tc.segment, got, tc.kind, tc.beneficiary)
		}
	}
}

func TestHardeningNonCreatingRequests(t *testing.T) {
	// Only POST/PUT create; revocation words never create,
	// whichever surface they arrive on; near-miss words and
	// a grant word in the query string or host do not count.
	cases := []models.Exchange{
		ex("alice", "GET", "/api/documents/123/follow", 200, "", ""),
		ex("alice", "DELETE", "/api/documents/123/follow", 200, "", ""),
		ex("alice", "PATCH", "/api/documents/123/follow", 200, "", ""),
		ex("alice", "HEAD", "/api/documents/123/subscribe", 200, "", ""),
		ex("alice", "POST", "/api/documents/123/unfollow", 200, "", ""),
		ex("alice", "POST", "/api/documents/123/unsubscribe", 200, "", ""),
		ex("alice", "PUT", "/api/documents/123/unwatch", 200, "", ""),
		ex("alice", "POST", "/api/documents/123/unshare", 200, "", ""),
		// Path revocation overrides a body grant action...
		ex("alice", "POST", "/api/documents/123/unfollow", 200, `{"action": "subscribe", "document_id": 123}`, ""),
		// ...and a body revocation overrides a path grant.
		ex("alice", "POST", "/api/documents/123/follow", 200, `{"action": "unfollow", "document_id": 123}`, ""),
		ex("alice", "POST", "/api/documents/123/follower", 201, "", ""),
		ex("alice", "POST", "/api/documents/123/followers", 201, "", ""),
		ex("alice", "POST", "/api/documents/123/follow.json", 201, "", ""),
		ex("alice", "POST", "/api/documents/123/saved-searches", 201, "", ""),
		ex("alice", "POST", "/api/documents/123/recurring", 201, "", ""),
		ex("alice", "POST", "/api/documents/123?next=follow", 201, "", ""),
		ex("alice", "POST", "https://follow.example.test/api/documents/123", 201, "", ""),
	}
	for _, in := range cases {
		if got := Analyze([]models.Exchange{in}); len(got) != 0 {
			t.Errorf("%s %s body %q: want no grant, got %+v",
				in.Method, in.URL, in.RequestBody, got)
		}
	}
}

func TestHardeningBodyActionRules(t *testing.T) {
	// The body action is the precise signal and wins over
	// the path; `type` is the fallback field; a non-string
	// action does not block `type`; malformed or non-object
	// bodies fall back to the path instead of failing.
	cases := []struct {
		name, url, body, kind, object string
	}{
		{"action beats path", "/api/documents/123/follow", `{"action": "share"}`, "share", "123"},
		{"type field", "/api/notifications", `{"type": "subscribe", "document_id": 123}`, "subscribe", "123"},
		{"non-string action, type used", "/api/notifications", `{"action": 42, "type": "watch", "document_id": 123}`, "watch", "123"},
		{"unknown action, path used", "/api/documents/123/follow", `{"action": "view"}`, "follow", "123"},
		{"malformed body, path used", "/api/documents/123/follow", `{bad`, "follow", "123"},
		{"array body, path used", "/api/documents/123/follow", `["subscribe"]`, "follow", "123"},
		{"action normalised", "/api/search", `{"action": "Saved-Search", "document_id": 123}`, "saved-search", "123"},
		{"body notify needs no path object", "/api/notifications", `{"action": "notify"}`, "notify", ""},
	}
	for _, tc := range cases {
		got := Analyze([]models.Exchange{ex("alice", "POST", tc.url, 201, tc.body, "")})
		if len(got) != 1 || got[0].Kind != tc.kind || got[0].ObjectID != tc.object {
			t.Errorf("%s: got %+v, want kind %q object %q", tc.name, got, tc.kind, tc.object)
		}
	}
	// An unscoped body-action grant is inventoried as
	// inconclusive, not dropped.
	got := Analyze([]models.Exchange{
		ex("alice", "POST", "/api/notifications", 201, `{"action": "notify"}`, ""),
	})
	if len(got) != 1 || got[0].Verdict != VerdictInconclusive {
		t.Errorf("unscoped body notify = %+v, want inconclusive", got)
	}
}

func TestHardeningExportAndCollectionNouns(t *testing.T) {
	cases := []struct {
		name, url, body, kind string // kind "" means no grant
	}{
		{"export+recurring", "/api/documents/123/export/recurring", "", "schedule"},
		{"export+scheduled", "/api/documents/123/export/scheduled", "", "schedule"},
		{"recurring+export", "/api/documents/123/recurring/export", "", "schedule"},
		{"export then follow", "/api/documents/123/export/follow", "", "follow"},
		{"follow then export", "/api/documents/123/follow/export", "", "follow"},
		{"notifications with body object", "/api/notifications", `{"document_id": 123}`, "notify"},
		{"alerts with body object", "/api/alerts", `{"document_id": 123}`, "alert"},
		{"notifications then follow, no object", "/api/notifications/follow", "", "follow"},
		{"alerts then share, no object", "/api/alerts/share", "", "share"},
		{"alerts alone, no object", "/api/alerts", `{"title": "hi"}`, ""},
	}
	for _, tc := range cases {
		got := Analyze([]models.Exchange{ex("alice", "POST", tc.url, 201, tc.body, "")})
		if tc.kind == "" {
			if len(got) != 0 {
				t.Errorf("%s: want no grant, got %+v", tc.name, got)
			}
			continue
		}
		if len(got) != 1 || got[0].Kind != tc.kind {
			t.Errorf("%s: got %+v, want kind %q", tc.name, got, tc.kind)
		}
	}
}

func TestHardeningObjectIDSelection(t *testing.T) {
	cases := []struct {
		name, url, body, resp, object string
	}{
		// Path IDs beat body IDs; the first path ID wins.
		{"path beats body", "/api/documents/123/follow", `{"document_id": 999}`, "", "123"},
		{"first path id wins", "/api/orgs/111/documents/222/follow", "", "", "111"},
		// The response names the subscription record, not
		// the granted object: never used for attribution.
		{"response id ignored", "/api/follow", `{}`, `{"document_id": 123}`, ""},
		// Query-string IDs are not request object IDs.
		{"query id ignored", "/api/follow?document_id=123", `{}`, "", ""},
		// A slug is not an ID-shaped segment.
		{"slug unscoped", "/api/documents/my-doc/follow", "", "", ""},
		// Body id/*_id keys are case-insensitive.
		{"Document_ID key", "/api/follow", `{"Document_ID": 123}`, "", "123"},
		{"ID key", "/api/follow", `{"ID": "abc-123"}`, "", "abc-123"},
		// Non-integer / non-string / empty id values are
		// skipped, not attributed.
		{"float id skipped", "/api/follow", `{"id": 1.5, "document_id": 123}`, "", "123"},
		{"bool id skipped", "/api/follow", `{"id": true, "document_id": 123}`, "", "123"},
		{"null id skipped", "/api/follow", `{"id": null, "document_id": 123}`, "", "123"},
		{"empty id skipped", "/api/follow", `{"id": "", "document_id": 123}`, "", "123"},
		{"overflow id skipped", "/api/follow", `{"id": 9999999999999999999, "document_id": 123}`, "", "123"},
		// A key merely ending in "id" is not an id/*_id key.
		{"valid key ignored", "/api/follow", `{"valid": 123}`, "", ""},
	}
	for _, tc := range cases {
		got := Analyze([]models.Exchange{ex("alice", "POST", tc.url, 201, tc.body, tc.resp)})
		if len(got) != 1 || got[0].ObjectID != tc.object {
			t.Errorf("%s: got %+v, want object %q", tc.name, got, tc.object)
		}
	}
}

func TestHardeningCreationStatusBoundaries(t *testing.T) {
	for _, tc := range []struct {
		status  int
		verdict string
	}{
		{0, VerdictInconclusive},
		{199, VerdictInconclusive},
		{200, VerdictUnvalidated},
		{204, VerdictUnvalidated},
		{299, VerdictUnvalidated},
		{300, VerdictInconclusive},
		{403, VerdictInconclusive},
		{500, VerdictInconclusive},
	} {
		got := Analyze([]models.Exchange{
			ex("alice", "POST", "/api/documents/123/follow", tc.status, "", ""),
		})
		if len(got) != 1 || got[0].Verdict != tc.verdict {
			t.Errorf("status %d: got %+v, want verdict %q", tc.status, got, tc.verdict)
		}
	}
	// A refused creation has no lifetime to track: later
	// revocation, delivery and re-checks change nothing.
	got := Analyze([]models.Exchange{
		ex("alice", "POST", "/api/documents/123/follow", 403, "", ""),
		ex("alice", "POST", "/api/documents/123/unfollow", 200, "", ""),
		ex("alice", "GET", "/api/digest", 200, "", `{"items": [{"document_id": 123}]}`),
		ex("alice", "GET", "/api/documents/123", 403, "", ""),
	})
	if len(got) != 1 || got[0].Verdict != VerdictInconclusive ||
		got[0].RevokedIndex != -1 || got[0].DeliveryAfterRev || got[0].Revalidated {
		t.Errorf("refused creation lifetime = %+v", got)
	}
	// Same for an unscoped grant.
	got = Analyze([]models.Exchange{
		ex("alice", "POST", "/api/digest/subscribe", 201, `{"frequency": "daily"}`, ""),
		ex("alice", "DELETE", "/api/subscriptions/456", 200, "", ""),
		ex("alice", "GET", "/api/digest", 200, "", `{"items": [{"document_id": 123}]}`),
	})
	if len(got) != 1 || got[0].Verdict != VerdictInconclusive || got[0].RevokedIndex != -1 {
		t.Errorf("unscoped grant lifetime = %+v", got)
	}
}

func TestHardeningRevocationMatching(t *testing.T) {
	create := ex("alice", "POST", "/api/documents/123/follow", 201, "", `{"id": 9}`)
	cases := []struct {
		name    string
		seq     []models.Exchange
		verdict string
	}{
		{"revocation before creation ignored", []models.Exchange{
			ex("alice", "POST", "/api/documents/123/unfollow", 200, "", ""), create,
		}, VerdictUnvalidated},
		{"unfollow wrong object", []models.Exchange{create,
			ex("alice", "POST", "/api/documents/999/unfollow", 200, "", ""),
		}, VerdictUnvalidated},
		{"unshare does not revoke follow", []models.Exchange{create,
			ex("alice", "POST", "/api/documents/123/unshare", 200, "", ""),
		}, VerdictUnvalidated},
		{"DELETE same route wrong object", []models.Exchange{create,
			ex("alice", "DELETE", "/api/documents/999/follow", 200, "", ""),
		}, VerdictUnvalidated},
		{"DELETE subscription record wrong kind", []models.Exchange{create,
			ex("alice", "DELETE", "/api/subscriptions/456", 200, "", ""),
		}, VerdictUnvalidated},
		{"DELETE unrelated route", []models.Exchange{create,
			ex("alice", "DELETE", "/api/documents/123", 200, "", ""),
		}, VerdictUnvalidated},
		{"lowercase delete revokes", []models.Exchange{create,
			ex("alice", "delete", "/api/documents/123/follow", 200, "", ""),
		}, VerdictRevokedCleanly},
		{"identity label is exact", []models.Exchange{create,
			ex("Alice", "POST", "/api/documents/123/unfollow", 200, "", ""),
		}, VerdictUnvalidated},
	}
	for _, tc := range cases {
		got := Analyze(tc.seq)
		if len(got) != 1 || got[0].Verdict != tc.verdict {
			t.Errorf("%s: got %+v, want verdict %q", tc.name, got, tc.verdict)
		}
	}
	// PUT unwatch revokes a watch; a `type` unsubscribe
	// revokes a subscribe.
	got := Analyze([]models.Exchange{
		ex("alice", "POST", "/api/documents/123/watch", 201, "", ""),
		ex("alice", "PUT", "/api/documents/123/unwatch", 200, "", ""),
		ex("alice", "POST", "/api/documents/456/subscribe", 201, "", ""),
		ex("alice", "POST", "/api/notifications", 200, `{"type": "unsubscribe", "document_id": 456}`, ""),
	})
	if len(got) != 2 || got[0].Verdict != VerdictRevokedCleanly ||
		got[1].Verdict != VerdictRevokedCleanly {
		t.Errorf("put/type revocations = %+v", got)
	}
}

func TestHardeningDeliveryAfterRevocation(t *testing.T) {
	create := ex("alice", "POST", "/api/documents/123/follow", 201, "", `{"id": 9}`)
	revoke := ex("alice", "POST", "/api/documents/123/unfollow", 200, "", `{"ok": true}`)
	delivery := ex("alice", "GET", "/api/digest", 200, "", `{"items": [{"document_id": 123}]}`)
	cases := []struct {
		name    string
		seq     []models.Exchange
		verdict string
	}{
		{"delivery before revocation", []models.Exchange{create, delivery, revoke}, VerdictRevokedCleanly},
		{"delivery in revocation response", []models.Exchange{create,
			ex("alice", "POST", "/api/documents/123/unfollow", 200, "", `{"document_id": 123}`),
		}, VerdictRevokedCleanly},
		{"non-2xx delivery 302", []models.Exchange{create, revoke,
			ex("alice", "GET", "/api/digest", 302, "", `{"items": [{"document_id": 123}]}`),
		}, VerdictRevokedCleanly},
		{"non-2xx delivery 403", []models.Exchange{create, revoke,
			ex("alice", "GET", "/api/documents/123", 403, "", `{"id": 123}`),
		}, VerdictRevokedCleanly},
		{"201 delivery counts", []models.Exchange{create, revoke,
			ex("alice", "GET", "/api/digest", 201, "", `{"items": [{"document_id": 123}]}`),
		}, VerdictOutlivesRevocation},
		{"exact path segment delivers", []models.Exchange{create, revoke,
			// Body required since review 2026-12-27:
			// empty 204-style delivery proves nothing.
			ex("alice", "GET", "/api/documents/123", 200, "", `{"title":"x"}`),
		}, VerdictOutlivesRevocation},
		{"longer path segment does not", []models.Exchange{create, revoke,
			ex("alice", "GET", "/api/documents/1234", 200, "", ""),
		}, VerdictRevokedCleanly},
		{"quoted id field delivers", []models.Exchange{create, revoke,
			ex("alice", "GET", "/api/digest", 200, "", `{"items": [{"document_id": "123"}]}`),
		}, VerdictOutlivesRevocation},
		{"id field with whitespace delivers", []models.Exchange{create, revoke,
			ex("alice", "GET", "/api/digest", 200, "", "{\n \"document_id\" :\n 123\n}"),
		}, VerdictOutlivesRevocation},
		{"other identity delivery ignored", []models.Exchange{create, revoke,
			ex("bob", "GET", "/api/digest", 200, "", `{"items": [{"document_id": 123}]}`),
		}, VerdictRevokedCleanly},
		{"id field with longer value ending in object", []models.Exchange{create, revoke,
			ex("alice", "GET", "/api/digest", 200, "", `{"items": [{"id": 9123}]}`),
		}, VerdictRevokedCleanly},
	}
	for _, tc := range cases {
		got := Analyze(tc.seq)
		if len(got) != 1 || got[0].Verdict != tc.verdict {
			t.Errorf("%s: got %+v, want verdict %q", tc.name, got, tc.verdict)
		}
		if tc.verdict == VerdictOutlivesRevocation && !got[0].DeliveryAfterRev {
			t.Errorf("%s: DeliveryAfterRev not set in %+v", tc.name, got[0])
		}
	}
	// Substring delivery starts at 8 characters: a 7-char
	// object ID appearing in prose is not delivery, an
	// 8-char one is (collision negligible at that length).
	for _, tc := range []struct{ object, verdict string }{
		{"abc1234", VerdictRevokedCleanly},
		{"abc12345", VerdictOutlivesRevocation},
	} {
		got := Analyze([]models.Exchange{
			ex("alice", "POST", "/api/follow", 201, `{"document_id": "`+tc.object+`"}`, ""),
			ex("alice", "POST", "/api/unfollow", 200, `{"document_id": "`+tc.object+`"}`, ""),
			ex("alice", "GET", "/api/digest", 200, "", `{"title": "see `+tc.object+` here"}`),
		})
		if len(got) != 1 || got[0].Verdict != tc.verdict {
			t.Errorf("object %q: got %+v, want verdict %q", tc.object, got, tc.verdict)
		}
	}
}

func TestHardeningRevalidation(t *testing.T) {
	create := ex("alice", "POST", "/api/documents/123/follow", 201, "", `{"id": 9}`)
	for _, tc := range []struct {
		status  int
		verdict string
	}{
		{401, VerdictRevalidated},
		{403, VerdictRevalidated},
		{404, VerdictRevalidated},
		{200, VerdictUnvalidated}, // a 2xx re-fetch is just a read
		{302, VerdictUnvalidated},
		{400, VerdictUnvalidated},
		{500, VerdictUnvalidated},
	} {
		got := Analyze([]models.Exchange{create,
			ex("alice", "GET", "/api/documents/123", tc.status, "", "")})
		if len(got) != 1 || got[0].Verdict != tc.verdict {
			t.Errorf("status %d: got %+v, want verdict %q", tc.status, got, tc.verdict)
		}
	}
	// Touching the object via a body ID counts; a re-check
	// before creation or by another identity does not.
	got := Analyze([]models.Exchange{create,
		ex("alice", "POST", "/api/documents/999/preview", 403, `{"document_id": 123}`, "")})
	if len(got) != 1 || got[0].Verdict != VerdictRevalidated {
		t.Errorf("body-id re-check = %+v", got)
	}
	got = Analyze([]models.Exchange{
		ex("alice", "GET", "/api/documents/123", 403, "", ""), create,
		ex("bob", "GET", "/api/documents/123", 403, "", "")})
	if len(got) != 1 || got[0].Verdict != VerdictUnvalidated || got[0].Revalidated {
		t.Errorf("before/other-identity re-check = %+v", got)
	}
	// A 403 after revocation is not a re-validation, and
	// revocation outranks an earlier re-validation.
	revoke := ex("alice", "POST", "/api/documents/123/unfollow", 200, "", "")
	got = Analyze([]models.Exchange{create, revoke,
		ex("alice", "GET", "/api/documents/123", 403, "", "")})
	if len(got) != 1 || got[0].Verdict != VerdictRevokedCleanly || got[0].Revalidated {
		t.Errorf("re-check after revocation = %+v", got)
	}
	got = Analyze([]models.Exchange{create,
		ex("alice", "GET", "/api/documents/123", 403, "", ""), revoke})
	if len(got) != 1 || got[0].Verdict != VerdictRevokedCleanly || !got[0].Revalidated {
		t.Errorf("re-validated then revoked = %+v", got)
	}
	got = Analyze([]models.Exchange{create,
		ex("alice", "GET", "/api/documents/123", 403, "", ""), revoke,
		ex("alice", "GET", "/api/digest", 200, "", `{"items": [{"document_id": 123}]}`)})
	if len(got) != 1 || got[0].Verdict != VerdictOutlivesRevocation {
		t.Errorf("re-validated, revoked, delivered = %+v", got)
	}
}

func TestHardeningRecipientAndCallbackValuesNotRecorded(t *testing.T) {
	// Guardrail: only the grant kind is recorded for shares
	// and webhooks — never the recipient value or the
	// webhook URL; token/email path segments are redacted
	// from the family template.
	got := Analyze([]models.Exchange{
		ex("alice", "POST", "/api/documents/123/share", 200,
			`{"recipient": "recipient-marker@example.test"}`, ""),
		ex("alice", "POST", "/api/documents/123/webhooks", 201,
			`{"url": "https://callback-marker.example.test/hook"}`, ""),
		ex("alice", "POST", "/api/alice@example.test/documents/123/follow", 201, "", ""),
	})
	if len(got) != 3 {
		t.Fatalf("want 3 grants, got %+v", got)
	}
	for _, g := range got {
		rendered := fmt.Sprintf("%+v %s", g, g.Detail())
		for _, marker := range []string{"recipient-marker", "callback-marker", "alice@example.test"} {
			if strings.Contains(rendered, marker) {
				t.Errorf("grant %+v leaks %q", g, marker)
			}
		}
	}
	if !strings.Contains(got[2].Family, "{redacted}") {
		t.Errorf("email segment not redacted in family %q", got[2].Family)
	}
}

func TestHardeningInputsNotMutatedAndDeterministic(t *testing.T) {
	in := []models.Exchange{
		ex("alice", "POST", "/api/documents/123/follow", 201, `{"document_id": 123}`, `{"id": 9}`),
		ex("alice", "POST", "/api/documents/123/unfollow", 200, "", `{"ok": true}`),
		ex("alice", "GET", "/api/digest", 200, "", `{"items": [{"document_id": 123}]}`),
	}
	snapshot := append([]models.Exchange(nil), in...)
	first := Analyze(in)
	second := Analyze(in)
	if !reflect.DeepEqual(in, snapshot) {
		t.Errorf("inputs mutated: %+v", in)
	}
	if !reflect.DeepEqual(first, second) {
		t.Errorf("Analyze not deterministic:\n%+v\n%+v", first, second)
	}
	// Mutating a returned grant does not poison later runs.
	first[0].Verdict = "tampered"
	if again := Analyze(in); again[0].Verdict != VerdictOutlivesRevocation {
		t.Errorf("re-run after mutating result = %+v", again[0])
	}
	// Malformed URLs and bodies never panic.
	_ = Analyze([]models.Exchange{
		ex("alice", "POST", "://bad url", 201, `{bad`, `{bad`),
		ex("alice", "POST", "", 201, "", ""),
		ex("alice", "", "", 0, "", ""),
	})
}
