package tenantid

// Lane M 2026-12-31: double-encoded tenant carriers and
// snowflake tenant values. A twice-decoding stack reads
// %2574enant_id as tenant_id and %2531 as tenant 1; the
// inventory judged only the once-decoded spelling, so
// the disguised field was invisible and the disguised
// value fabricated a second tenant.

import (
	"testing"

	"github.com/juraijmughal378-png/b0la-hunt3r/go/internal/models"
)

func TestLaneMDoubleEncodedTenantFieldInventoried(t *testing.T) {
	for _, u := range []string{
		"http://lab/api/projects?tenant_id=2",
		"http://lab/api/projects?%2574enant_id=2",
		"http://lab/api/projects?tenant%255fid=2",
	} {
		e := only(t, Analyze([]models.Exchange{
			ex("alice", "GET", "http://lab/api/projects?tenant_id=1", 200, ""),
			ex("alice", "GET", u, 200, ""),
		}))
		if e.Verdict != VerdictVaries || e.MaxDistinct != 2 {
			t.Fatalf("%s entry = %+v, want varies/2", u, e)
		}
	}
	// Form body double-encoded name.
	e := only(t, Analyze([]models.Exchange{
		ex("alice", "POST", "http://lab/api/projects", 200, "tenant_id=1"),
		ex("alice", "POST", "http://lab/api/projects", 200, "%2574enant_id=2"),
	}))
	if e.Verdict != VerdictVaries || e.Location != LocationBody {
		t.Fatalf("form double-encoded entry = %+v", e)
	}
}

func TestLaneMDoubleEncodedTenantValueIsSameTenant(t *testing.T) {
	e := only(t, Analyze([]models.Exchange{
		ex("alice", "GET", "http://lab/api/projects?tenant_id=1", 200, ""),
		ex("alice", "GET", "http://lab/api/projects?tenant_id=%2531", 200, ""),
	}))
	if e.Verdict != VerdictClientSupplied || e.MaxDistinct != 1 {
		t.Fatalf("double-encoded value entry = %+v, want one tenant", e)
	}
}

func TestLaneMSnowflakeTenantSpellings(t *testing.T) {
	const snow = "1234567890123456789"
	// JSON number and string spellings of one snowflake
	// tenant are one value; the neighbour is a second.
	e := only(t, Analyze([]models.Exchange{
		ex("alice", "POST", "http://lab/api/projects", 200, `{"tenant_id":`+snow+`}`),
		ex("alice", "POST", "http://lab/api/projects", 200, `{"tenant_id":"`+snow+`"}`),
	}))
	if e.MaxDistinct != 1 || e.Verdict != VerdictClientSupplied {
		t.Fatalf("snowflake spellings entry = %+v, want one tenant", e)
	}
	e = only(t, Analyze([]models.Exchange{
		ex("alice", "POST", "http://lab/api/projects", 200, `{"tenant_id":`+snow+`}`),
		ex("alice", "POST", "http://lab/api/projects", 200, `{"tenant_id":1234567890123456790}`),
	}))
	if e.MaxDistinct != 2 || e.Verdict != VerdictVaries {
		t.Fatalf("neighbour snowflake entry = %+v, want varies/2", e)
	}
	// Refused second tenant still does not vary (outcome
	// gate positive control).
	e = only(t, Analyze([]models.Exchange{
		ex("alice", "GET", "http://lab/api/projects?tenant_id=1", 200, ""),
		ex("alice", "GET", "http://lab/api/projects?tenant_id=2", 403, ""),
	}))
	if e.Verdict != VerdictClientSupplied {
		t.Fatalf("refused second tenant entry = %+v", e)
	}
}

func TestLaneMRedirectAcceptedTenantVaries(t *testing.T) {
	mk := func(location string) Entry {
		e := ex("alice", "POST", "http://lab/api/projects?tenant_id=2", 303, "")
		e.ResponseHeaders = []models.HeaderRecord{{Name: "Location", Value: location, Present: true}}
		return only(t, Analyze([]models.Exchange{
			ex("alice", "GET", "http://lab/api/projects?tenant_id=1", 200, ""), e,
		}))
	}
	if e := mk("/api/projects"); e.Verdict != VerdictVaries {
		t.Fatalf("303 to projects entry = %+v, want varies", e)
	}
	if e := mk("/login?next=/api/projects"); e.Verdict == VerdictVaries {
		t.Fatalf("303 to login entry = %+v, want not varies", e)
	}
}

func TestLaneMEncodedTenantHeaderName(t *testing.T) {
	e := ex("alice", "GET", "http://lab/api/projects", 200, "")
	e.RequestHeaders = []models.HeaderRecord{
		{Name: "X%252DTenant%252DId", Present: true},
	}
	entries := Analyze([]models.Exchange{e})
	if len(entries) != 1 || entries[0].Location != LocationHeader {
		t.Fatalf("encoded tenant header entries = %+v", entries)
	}
}

func TestLaneMRedirectStatusesAcceptedAndEncodedSeparators(t *testing.T) {
	for _, st := range []int{301, 302, 307, 308} {
		e := only(t, Analyze([]models.Exchange{
			ex("alice", "POST", "http://lab/api/p?tenant_id=1", 201, ""),
			ex("alice", "POST", "http://lab/api/p?tenant_id=2", st, ""),
		}))
		if e.Verdict != VerdictVaries {
			t.Fatalf("status %d verdict=%s, want varies", st, e.Verdict)
		}
	}
	for _, u := range []string{
		"http://lab/api/p?tenant_id%3D2",
		"http://lab/api/p?x=1%26tenant_id%3D2",
	} {
		e := only(t, Analyze([]models.Exchange{
			ex("alice", "GET", "http://lab/api/p?tenant_id=1", 200, ""),
			ex("alice", "GET", u, 200, ""),
		}))
		if e.Verdict != VerdictVaries {
			t.Fatalf("%s entry=%+v, want varies", u, e)
		}
	}
	// JSON encoded key + encoded string value merge.
	e := only(t, Analyze([]models.Exchange{
		ex("alice", "POST", "http://lab/api/p", 200, `{"tenant_id":12}`),
		ex("alice", "POST", "http://lab/api/p", 200, `{"tenant%5Fid":"%31%32"}`),
	}))
	if e.MaxDistinct != 1 {
		t.Fatalf("json encoded key/value entry=%+v, want one tenant", e)
	}
	// Exponent leading zeros canonicalise.
	e = only(t, Analyze([]models.Exchange{
		ex("alice", "POST", "http://lab/api/p", 200, `{"tenant_id":42}`),
		ex("alice", "POST", "http://lab/api/p", 200, `{"tenant_id":42e00000000000000000000}`),
	}))
	if e.MaxDistinct != 1 {
		t.Fatalf("exponent zeros entry=%+v, want one tenant", e)
	}
}

func TestLaneMHandBuiltEncodedFieldDetail(t *testing.T) {
	e := Entry{Template: "/api/p", Field: "%74enant_id", Location: LocationQuery,
		MaxDistinct: 1, Verdict: VerdictClientSupplied}
	if d := e.Detail(); !containsLaneM2(d, "tenant") {
		t.Fatalf("encoded field detail = %s", d)
	}
}

func containsLaneM2(s, sub string) bool {
	for i := 0; i+len(sub) <= len(s); i++ {
		if s[i:i+len(sub)] == sub {
			return true
		}
	}
	return false
}

func TestLaneMGroupedSnowflakeAndLoginSegmentWave2(t *testing.T) {
	for _, v := range []string{"1234_5678_9012_3456_789", "1,234,567,890,123,456,789", "0x112210f47de98115"} {
		e := only(t, Analyze([]models.Exchange{
			ex("alice", "POST", "http://lab/api/projects", 200, `{"tenant_id":"1234567890123456789"}`),
			ex("alice", "POST", "http://lab/api/projects", 200, `{"tenant_id":"`+v+`"}`),
		}))
		if e.MaxDistinct != 1 {
			t.Fatalf("grouped/hex snowflake %s MaxDistinct=%d, want 1", v, e.MaxDistinct)
		}
	}
	entries := Analyze([]models.Exchange{
		ex("alice", "GET", "http://lab/api/projects/1234_5678_9012_3456_789?tenant_id=1", 200, ""),
		ex("alice", "GET", "http://lab/api/projects/1234567890123456789?tenant_id=2", 200, ""),
	})
	if len(entries) != 1 || entries[0].Verdict != VerdictVaries {
		t.Fatalf("grouped path snowflake entries=%+v", entries)
	}
	entries = Analyze([]models.Exchange{
		ex("alice", "GET", "http://lab/api/projects?tenant_id=1", 200, ""),
		ex("alice", "GET", "http://lab/%2561pi/projects?tenant_id=2", 200, ""),
	})
	if len(entries) != 1 || entries[0].Verdict != VerdictVaries {
		t.Fatalf("double-encoded path entries=%+v", entries)
	}
	redir := ex("alice", "POST", "http://lab/api/projects?tenant_id=2", 303, "")
	redir.ResponseHeaders = []models.HeaderRecord{{Name: "Location", Value: "/api/authors/projects", Present: true}}
	e := only(t, Analyze([]models.Exchange{
		ex("alice", "GET", "http://lab/api/projects?tenant_id=1", 200, ""), redir,
	}))
	if e.Verdict != VerdictVaries {
		t.Fatalf("authors redirect verdict=%s, want varies", e.Verdict)
	}
}
