package versiondrift

import (
	"fmt"
	"strings"
	"testing"

	"github.com/juraijmughal378-png/b0la-hunt3r/go/internal/models"
)

func ex(identity, method, url string, status int) models.Exchange {
	return models.Exchange{
		IdentityLabel: identity,
		Method:        method,
		URL:           url,
		Status:        status,
		ResponseBody:  "{}",
	}
}

func only(t *testing.T, families []Family) Family {
	t.Helper()
	if len(families) != 1 {
		t.Fatalf("want 1 family, got %d: %+v", len(families), families)
	}
	return families[0]
}

func TestVersionStrippingAsymmetry(t *testing.T) {
	f := only(t, Analyze([]models.Exchange{
		ex("alice", "GET", "http://lab/api/v2/images/9", 401),
		ex("alice", "GET", "http://lab/api/images/9", 200),
	}))
	if f.Verdict != VerdictAsymmetry {
		t.Fatalf("verdict = %s, want %s", f.Verdict, VerdictAsymmetry)
	}
	if f.Template != "/api/images/{id}" {
		t.Fatalf("template = %s", f.Template)
	}
	if len(f.Variants) != 2 || f.Variants[0].Name != VariantUnversioned || f.Variants[1].Name != "v2" {
		t.Fatalf("variants = %+v", f.Variants)
	}
}

func TestOldVersionOpen(t *testing.T) {
	f := only(t, Analyze([]models.Exchange{
		ex("bob", "GET", "http://lab/api/v1/users/4", 200),
		ex("bob", "GET", "http://lab/api/v3/users/4", 403),
	}))
	if f.Verdict != VerdictAsymmetry {
		t.Fatalf("verdict = %s", f.Verdict)
	}
}

func TestUniformWhenAllRefuse(t *testing.T) {
	f := only(t, Analyze([]models.Exchange{
		ex("bob", "GET", "http://lab/api/v1/users/4", 403),
		ex("bob", "GET", "http://lab/api/v2/users/4", 403),
		ex("alice", "GET", "http://lab/api/v2/users/5", 200),
	}))
	// v2 both refused and served, v1 only refused: no variant
	// is open-without-refusal, so no asymmetry.
	if f.Verdict != VerdictUniform {
		t.Fatalf("verdict = %s, want %s", f.Verdict, VerdictUniform)
	}
}

func TestUniformWhenNoneRefuse(t *testing.T) {
	f := only(t, Analyze([]models.Exchange{
		ex("alice", "GET", "http://lab/api/v1/users/4", 200),
		ex("alice", "GET", "http://lab/api/v2/users/4", 200),
	}))
	if f.Verdict != VerdictUniform {
		t.Fatalf("verdict = %s", f.Verdict)
	}
}

func TestSingleVariantOmitted(t *testing.T) {
	families := Analyze([]models.Exchange{
		ex("alice", "GET", "http://lab/api/v2/users/4", 200),
		ex("alice", "GET", "http://lab/api/orders/3", 200),
	})
	if len(families) != 0 {
		t.Fatalf("want no families, got %+v", families)
	}
}

func TestDottedVersions(t *testing.T) {
	f := only(t, Analyze([]models.Exchange{
		ex("alice", "POST", "http://lab/identity/api/auth/v2.7/user/login-with-token", 200),
		ex("alice", "POST", "http://lab/identity/api/auth/v4.0/user/login-with-token", 401),
	}))
	if f.Template != "/identity/api/auth/user/login-with-token" {
		t.Fatalf("template = %s", f.Template)
	}
	names := []string{}
	for _, v := range f.Variants {
		names = append(names, v.Name)
	}
	if strings.Join(names, ",") != "v2.7,v4.0" {
		t.Fatalf("variants = %v", names)
	}
	if f.Verdict != VerdictAsymmetry {
		t.Fatalf("verdict = %s", f.Verdict)
	}
}

func TestLegacyAndBetaVariants(t *testing.T) {
	f := only(t, Analyze([]models.Exchange{
		ex("alice", "GET", "http://lab/api/legacy/reports", 200),
		ex("alice", "GET", "http://lab/api/beta/reports", 200),
		ex("alice", "GET", "http://lab/api/v2/reports", 403),
	}))
	names := []string{}
	for _, v := range f.Variants {
		names = append(names, v.Name)
	}
	if strings.Join(names, ",") != "legacy,beta,v2" {
		t.Fatalf("variants = %v", names)
	}
}

func TestIdentitiesAndMethods(t *testing.T) {
	f := only(t, Analyze([]models.Exchange{
		ex("bob", "PUT", "http://lab/api/v1/docs/9", 200),
		ex("alice", "GET", "http://lab/api/v1/docs/9", 200),
		ex("alice", "GET", "http://lab/api/v2/docs/9", 403),
	}))
	v1 := f.Variants[0]
	if strings.Join(v1.Identities, ",") != "alice,bob" || strings.Join(v1.Methods, ",") != "GET,PUT" {
		t.Fatalf("v1 = %+v", v1)
	}
}

func TestSeveritySort(t *testing.T) {
	families := Analyze([]models.Exchange{
		ex("alice", "GET", "http://lab/api/v1/aaa", 200),
		ex("alice", "GET", "http://lab/api/v2/aaa", 200),
		ex("alice", "GET", "http://lab/api/v1/zzz", 200),
		ex("alice", "GET", "http://lab/api/v2/zzz", 403),
	})
	if len(families) != 2 || families[0].Verdict != VerdictAsymmetry || families[1].Verdict != VerdictUniform {
		t.Fatalf("families = %+v", families)
	}
}

func TestEmptyInput(t *testing.T) {
	if families := Analyze(nil); len(families) != 0 {
		t.Fatalf("want no families, got %+v", families)
	}
}

func TestDetailNamesVariants(t *testing.T) {
	f := only(t, Analyze([]models.Exchange{
		ex("alice", "GET", "http://lab/api/v2/images/9", 401),
		ex("alice", "GET", "http://lab/api/images/9", 200),
	}))
	detail := f.Detail()
	for _, want := range []string{"/api/images/{id}", "unversioned", "v2", "version-stripping"} {
		if !strings.Contains(detail, want) {
			t.Fatalf("detail %q missing %q", detail, want)
		}
	}
}

func BenchmarkAnalyze(b *testing.B) {
	exchanges := []models.Exchange{}
	for i := 0; i < 100; i++ {
		id := fmt.Sprint(i)
		exchanges = append(exchanges,
			ex("alice", "GET", "http://lab/api/v1/documents/"+id, 200),
			ex("bob", "GET", "http://lab/api/v2/documents/"+id, 403),
			ex("alice", "GET", "http://lab/api/orders/"+id, 200),
			ex("alice", "GET", "http://lab/api/v2/orders/"+id, 200),
		)
	}
	b.ResetTimer()
	for i := 0; i < b.N; i++ {
		Analyze(exchanges)
	}
}
