package tenantid

import (
	"encoding/json"
	"fmt"
	"reflect"
	"strings"
	"testing"

	"github.com/juraijmughal378-png/b0la-hunt3r/go/internal/models"
)

// Hardening tests for the documented tenantid contract:
// the eight tenant-shaped field names (snake_case and
// camelCase), per-(template, field, location) aggregation,
// distinct-value counting without recording values, and
// the pure/offline, inputs-never-mutated guardrails.

func TestHardeningAllDocumentedFieldNames(t *testing.T) {
	fields := []string{
		"tenant_id", "tenantId",
		"org_id", "orgId",
		"organisation_id", "organisationId",
		"organization_id", "organizationId",
		"account_id", "accountId",
		"workspace_id", "workspaceId",
		"company_id", "companyId",
		"customer_id", "customerId",
	}
	for _, field := range fields {
		t.Run("query/"+field, func(t *testing.T) {
			e := only(t, Analyze([]models.Exchange{
				ex("alice", "GET", "http://lab/api/projects?"+field+"=v1", 200, ""),
			}))
			if e.Field != field || e.Location != LocationQuery || e.Hits != 1 {
				t.Fatalf("entry = %+v, want field %q in query", e, field)
			}
		})
		t.Run("body/"+field, func(t *testing.T) {
			e := only(t, Analyze([]models.Exchange{
				ex("alice", "POST", "http://lab/api/projects", 200,
					fmt.Sprintf(`{%q: "v1"}`, field)),
			}))
			if e.Field != field || e.Location != LocationBody || e.Hits != 1 {
				t.Fatalf("entry = %+v, want field %q in body", e, field)
			}
		})
	}
}

func TestHardeningFieldNameNormalisationVariants(t *testing.T) {
	// normaliseField documents that tenant_id, tenantId and
	// Tenant-ID compare equal for detection. Since
	// 2026-12-19 they also aggregate into one entry:
	// alternating spellings must not dodge the varies
	// verdict. The recorded spelling is deterministic.
	for _, field := range []string{"Tenant-ID", "TENANT_ID", "TenantId", "tenant-id"} {
		if !isTenantField(field) {
			t.Fatalf("isTenantField(%q) = false, want true", field)
		}
	}
	if got := normaliseField("Tenant-ID_x"); got != "tenantidx" {
		t.Fatalf("normaliseField = %q, want tenantidx", got)
	}
	entries := Analyze([]models.Exchange{
		ex("alice", "GET", "http://lab/api/projects?tenant_id=1", 200, ""),
		ex("alice", "GET", "http://lab/api/projects?tenantId=1", 200, ""),
	})
	if len(entries) != 1 || entries[0].Hits != 2 || entries[0].MaxDistinct != 1 {
		t.Fatalf("entries = %+v, want spellings aggregated into one entry", entries)
	}
}

func TestHardeningNearMissFieldNamesIgnored(t *testing.T) {
	// Only the eight documented names count; lookalikes that
	// merely contain a tenant word must not be inventoried.
	names := []string{
		"tenant", "tenants_id", "tenant_ids", "my_tenant_id",
		"tenant_id2", "org", "account", "customer_name",
		"workspace", "company", "id", "owner_id",
	}
	for _, name := range names {
		entries := Analyze([]models.Exchange{
			ex("alice", "GET", "http://lab/api/projects?"+name+"=v1", 200,
				fmt.Sprintf(`{%q: "v1"}`, name)),
		})
		if len(entries) != 0 {
			t.Fatalf("field %q produced entries %+v, want none", name, entries)
		}
	}
}

func TestHardeningValuesNeverRecorded(t *testing.T) {
	// The package promises values themselves are never
	// recorded, only distinct-value counts, so the inventory
	// cannot leak tenant identifiers.
	const secretA = "tenant-secret-alpha-9f27"
	const secretB = "tenant-secret-beta-41cd"
	entries := Analyze([]models.Exchange{
		ex("alice", "GET", "http://lab/api/projects?tenant_id="+secretA, 200, ""),
		ex("alice", "POST", "http://lab/api/projects", 200,
			fmt.Sprintf(`{"org_id": %q}`, secretB)),
		ex("alice", "GET", "http://lab/api/projects?tenant_id="+secretB, 200, ""),
	})
	if len(entries) != 2 {
		t.Fatalf("entries = %+v, want 2", entries)
	}
	for _, e := range entries {
		rendered := fmt.Sprintf("%+v %s", e, e.Detail())
		for _, secret := range []string{secretA, secretB} {
			if strings.Contains(rendered, secret) {
				t.Fatalf("entry leaks tenant value %q: %s", secret, rendered)
			}
		}
	}
}

func TestHardeningInputsNotMutatedAndDeterministic(t *testing.T) {
	input := []models.Exchange{
		ex("carol", "GET", "http://lab/api/projects?tenant_id=2&org_id=9", 200, `{"account_id": 5}`),
		ex("alice", "GET", "http://lab/api/projects?tenant_id=1", 403, ""),
		ex("bob", "POST", "http://lab/api/invoices", 201, `{"tenant_id": "t1"}`),
		ex("alice", "GET", "http://lab/api/projects?tenant_id=3", 200, ""),
	}
	snapshot := make([]models.Exchange, len(input))
	copy(snapshot, input)

	first := Analyze(input)
	if !reflect.DeepEqual(input, snapshot) {
		t.Fatalf("input mutated:\n got %+v\nwant %+v", input, snapshot)
	}
	// Map iteration order inside Analyze must not leak into
	// the result: repeated runs are byte-identical.
	for i := 0; i < 25; i++ {
		if got := Analyze(input); !reflect.DeepEqual(got, first) {
			t.Fatalf("run %d differs:\n got %+v\nwant %+v", i, got, first)
		}
	}
}

func TestHardeningRepeatedSameValueStaysClientSupplied(t *testing.T) {
	e := only(t, Analyze([]models.Exchange{
		ex("alice", "GET", "http://lab/api/projects?tenant_id=7", 200, ""),
		ex("alice", "GET", "http://lab/api/projects?tenant_id=7", 200, ""),
		ex("alice", "GET", "http://lab/api/projects?tenant_id=7", 200, ""),
	}))
	if e.Hits != 3 || e.MaxDistinct != 1 || e.DistinctByID["alice"] != 1 {
		t.Fatalf("entry = %+v, want 3 hits, 1 distinct", e)
	}
	if e.Verdict != VerdictClientSupplied || e.Successes != 3 {
		t.Fatalf("entry = %+v, want client-supplied with 3 successes", e)
	}
}

func TestHardeningMultiValueQueryInOneRequest(t *testing.T) {
	// One identity sending two distinct values in a single
	// request is still two distinct values for that identity.
	e := only(t, Analyze([]models.Exchange{
		ex("alice", "GET", "http://lab/api/projects?tenant_id=1&tenant_id=2", 200, ""),
	}))
	if e.Hits != 2 || e.MaxDistinct != 2 || e.Verdict != VerdictVaries {
		t.Fatalf("entry = %+v, want 2 hits and varies verdict", e)
	}
	// Review 2026-12-27: all-refused variation is not
	// acceptance.
	e = only(t, Analyze([]models.Exchange{
		ex("alice", "GET", "http://lab/api/projects?tenant_id=1&tenant_id=2", 403, ""),
	}))
	if e.Refusals != 2 || e.Successes != 0 || e.Verdict == VerdictVaries {
		t.Fatalf("entry = %+v, want 2 refusals, not varies", e)
	}
}

func TestHardeningQueryAndBodyInSameExchangeAreSeparate(t *testing.T) {
	entries := Analyze([]models.Exchange{
		ex("alice", "POST", "http://lab/api/projects?tenant_id=1", 200,
			`{"tenant_id": "1"}`),
	})
	if len(entries) != 2 {
		t.Fatalf("entries = %+v, want query and body entries", entries)
	}
	// Same verdict/template/field: body sorts before query.
	if entries[0].Location != LocationBody || entries[1].Location != LocationQuery {
		t.Fatalf("locations = %s, %s; want body, query",
			entries[0].Location, entries[1].Location)
	}
	for _, e := range entries {
		if e.Hits != 1 || e.MaxDistinct != 1 || e.Verdict != VerdictClientSupplied {
			t.Fatalf("entry = %+v", e)
		}
	}
}

func TestHardeningStatusBoundaries(t *testing.T) {
	statuses := []int{0, 199, 200, 299, 300, 400, 401, 403, 404, 500}
	exchanges := make([]models.Exchange, 0, len(statuses))
	for i, status := range statuses {
		exchanges = append(exchanges, ex("alice", "GET",
			fmt.Sprintf("http://lab/api/projects?tenant_id=%d", i), status, ""))
	}
	e := only(t, Analyze(exchanges))
	if e.Hits != len(statuses) {
		t.Fatalf("hits = %d, want %d", e.Hits, len(statuses))
	}
	// Success is exactly 2xx; refusals are exactly
	// 401/403/404; everything else is neither.
	if e.Successes != 2 || e.Refusals != 3 {
		t.Fatalf("successes=%d refusals=%d, want 2 and 3", e.Successes, e.Refusals)
	}
}

func TestHardeningIdentitiesSortedAndDistinctPerIdentity(t *testing.T) {
	e := only(t, Analyze([]models.Exchange{
		ex("carol", "GET", "http://lab/api/projects?tenant_id=1", 200, ""),
		ex("alice", "GET", "http://lab/api/projects?tenant_id=1", 200, ""),
		ex("bob", "GET", "http://lab/api/projects?tenant_id=1", 200, ""),
		ex("carol", "GET", "http://lab/api/projects?tenant_id=2", 200, ""),
		ex("bob", "GET", "http://lab/api/projects?tenant_id=2", 200, ""),
		ex("bob", "GET", "http://lab/api/projects?tenant_id=3", 200, ""),
	}))
	if want := []string{"alice", "bob", "carol"}; !reflect.DeepEqual(e.Identities, want) {
		t.Fatalf("identities = %v, want %v", e.Identities, want)
	}
	wantDistinct := map[string]int{"alice": 1, "bob": 3, "carol": 2}
	if !reflect.DeepEqual(e.DistinctByID, wantDistinct) {
		t.Fatalf("distinct = %v, want %v", e.DistinctByID, wantDistinct)
	}
	// The varies signal is per identity, driven by the max.
	if e.MaxDistinct != 3 || e.Verdict != VerdictVaries || e.Hits != 6 {
		t.Fatalf("entry = %+v", e)
	}
}

func TestHardeningValueComparisonIsCaseSensitive(t *testing.T) {
	e := only(t, Analyze([]models.Exchange{
		ex("alice", "GET", "http://lab/api/projects?tenant_id=T1", 200, ""),
		ex("alice", "GET", "http://lab/api/projects?tenant_id=t1", 200, ""),
	}))
	if e.MaxDistinct != 2 || e.Verdict != VerdictVaries {
		t.Fatalf("entry = %+v, want case-distinct values to vary", e)
	}
}

func TestHardeningQueryDecodingEquivalence(t *testing.T) {
	// Percent-encoded field names are still the field, and
	// values compare after decoding: t%31 is t1, and + is a
	// space, while %2B is a literal plus.
	e := only(t, Analyze([]models.Exchange{
		ex("alice", "GET", "http://lab/api/projects?tenant%5Fid=t1", 200, ""),
		ex("alice", "GET", "http://lab/api/projects?tenant_id=t%31", 200, ""),
	}))
	if e.Field != "tenant_id" || e.Hits != 2 || e.MaxDistinct != 1 {
		t.Fatalf("entry = %+v, want decoded name/value to merge", e)
	}
	e = only(t, Analyze([]models.Exchange{
		ex("alice", "GET", "http://lab/api/projects?tenant_id=a+b", 200, ""),
		ex("alice", "GET", "http://lab/api/projects?tenant_id=a%20b", 200, ""),
		ex("alice", "GET", "http://lab/api/projects?tenant_id=a%2Bb", 200, ""),
	}))
	if e.MaxDistinct != 2 {
		t.Fatalf("entry = %+v, want space forms merged, plus distinct", e)
	}
	// A fragment is not a query string.
	if entries := Analyze([]models.Exchange{
		ex("alice", "GET", "http://lab/api/projects#tenant_id=1", 200, ""),
	}); len(entries) != 0 {
		t.Fatalf("fragment produced entries %+v, want none", entries)
	}
	// An undecodable query pair is dropped, not recorded
	// under a mangled value.
	if entries := Analyze([]models.Exchange{
		ex("alice", "GET", "http://lab/api/projects?tenant_id=%zz", 200, ""),
	}); len(entries) != 0 {
		t.Fatalf("invalid escape produced entries %+v, want none", entries)
	}
}

func TestHardeningBodyShapes(t *testing.T) {
	// Top-level array bodies are walked.
	e := only(t, Analyze([]models.Exchange{
		ex("alice", "POST", "http://lab/api/import", 200,
			`[{"tenant_id": "t1"}, {"tenant_id": "t1"}]`),
	}))
	if e.Hits != 2 || e.MaxDistinct != 1 || e.Successes != 2 {
		t.Fatalf("entry = %+v, want 2 hits of one value", e)
	}
	// null is a non-scalar for this inventory: not recorded.
	if entries := Analyze([]models.Exchange{
		ex("alice", "POST", "http://lab/api/projects", 200, `{"tenant_id": null}`),
	}); len(entries) != 0 {
		t.Fatalf("null value produced entries %+v, want none", entries)
	}
	// A tenant field whose value is an object is not itself
	// recorded, but a tenant field nested inside it is.
	e = only(t, Analyze([]models.Exchange{
		ex("alice", "POST", "http://lab/api/projects", 200,
			`{"tenant_id": {"tenant_id": "inner"}}`),
	}))
	if e.Hits != 1 || e.MaxDistinct != 1 {
		t.Fatalf("entry = %+v, want only the inner scalar", e)
	}
	// Duplicate JSON keys: both values are recorded
	// (2026-12-23 review). First-wins and last-wins
	// parsers disagree about which tenant this request
	// named, so collapsing to the last value hid a
	// two-tenant request; xloc treats the same shape
	// as parameter pollution.
	e = only(t, Analyze([]models.Exchange{
		ex("alice", "POST", "http://lab/api/projects", 200,
			`{"tenant_id": "first", "tenant_id": "second"}`),
	}))
	if e.Hits != 2 || e.MaxDistinct != 2 || e.Verdict != VerdictVaries {
		t.Fatalf("entry = %+v, want both duplicate-key values", e)
	}
	// Trailing data after the JSON value invalidates the body.
	if entries := Analyze([]models.Exchange{
		ex("alice", "POST", "http://lab/api/projects", 200,
			`{"tenant_id": "t1"} {"tenant_id": "t2"}`),
	}); len(entries) != 0 {
		t.Fatalf("trailing-data body produced entries %+v, want none", entries)
	}
}

func TestHardeningValueStringScalars(t *testing.T) {
	cases := []struct {
		value any
		want  string
		ok    bool
	}{
		{"abc", "abc", true},
		{"", "", true},
		{json.Number("42"), "42", true},
		{json.Number("-7"), "-7", true},
		{json.Number("7.5"), "7.5", true},
		{true, "true", true},
		{false, "false", true},
		{nil, "", false},
		{[]any{"x"}, "", false},
		{map[string]any{"id": 1}, "", false},
	}
	for _, tc := range cases {
		got, ok := valueString(tc.value)
		if got != tc.want || ok != tc.ok {
			t.Fatalf("valueString(%#v) = %q, %v; want %q, %v",
				tc.value, got, ok, tc.want, tc.ok)
		}
	}
}

func TestHardeningTemplateIDShapes(t *testing.T) {
	cases := map[string]string{
		"http://lab/api/users/550E8400-E29B-41D4-A716-446655440000": "/api/users/{id}",
		"http://lab/api/users/507f1f77bcf86cd799439011":             "/api/users/{id}",
		"http://lab/api/users/12345":                                "/api/users/{id}",
		"http://lab/api/users/alice":                                "/api/users/alice",
		"http://lab/api/users/":                                     "/api/users",
		"http://lab/":                                               "/",
		"":                                                          "/",
		"?tenant_id=1":                                              "/",
	}
	for raw, want := range cases {
		if got := templateOf(raw); got != want {
			t.Fatalf("templateOf(%q) = %q, want %q", raw, got, want)
		}
	}
	// ID-shaped segments merge recordings of the same route
	// into one entry even across different concrete IDs.
	e := only(t, Analyze([]models.Exchange{
		ex("alice", "GET", "http://lab/api/tenants/5/projects?company_id=1", 200, ""),
		ex("alice", "GET", "http://lab/api/tenants/9/projects?company_id=1", 200, ""),
	}))
	if e.Template != "/api/tenants/{id}/projects" || e.Hits != 2 {
		t.Fatalf("entry = %+v", e)
	}
}

func TestHardeningUnparseableURLStillInventoriesBody(t *testing.T) {
	// A URL that does not parse yields template "/" and no
	// query inventory, but a tenant field in the body is
	// still recorded rather than silently dropped.
	e := only(t, Analyze([]models.Exchange{
		ex("alice", "POST", "://bad?tenant_id=query-value", 200,
			`{"org_id": "body-value"}`),
	}))
	if e.Template != "/" || e.Field != "org_id" || e.Location != LocationBody {
		t.Fatalf("entry = %+v, want body org_id under /", e)
	}
}

func TestHardeningEmptyAndTenantFreeTraffic(t *testing.T) {
	if entries := Analyze([]models.Exchange{}); len(entries) != 0 {
		t.Fatalf("entries = %+v, want none", entries)
	}
	entries := Analyze([]models.Exchange{
		ex("alice", "GET", "http://lab/api/projects?page=2", 200, `{"name": "x"}`),
		ex("bob", "DELETE", "http://lab/api/projects/5", 204, ""),
	})
	if len(entries) != 0 {
		t.Fatalf("entries = %+v, want none", entries)
	}
}
