package fieldvis

import (
	"fmt"
	"strings"
	"testing"

	"github.com/juraijmughal378-png/b0la-hunt3r/go/internal/models"
)

func ex(identity, method, url string, status int, body string) models.Exchange {
	return models.Exchange{
		IdentityLabel: identity,
		Method:        method,
		URL:           url,
		Status:        status,
		ResponseBody:  body,
	}
}

func only(t *testing.T, templates []Template) Template {
	t.Helper()
	if len(templates) != 1 {
		t.Fatalf("want 1 template, got %d: %+v", len(templates), templates)
	}
	return templates[0]
}

func TestSensitiveFieldsExposed(t *testing.T) {
	tmpl := only(t, Analyze([]models.Exchange{
		ex("alice", "GET", "http://lab/api/users/4", 200, `{"id":4,"name":"alice","passwordHash":"x","role":"member"}`),
	}))
	if tmpl.Verdict != VerdictSensitive {
		t.Fatalf("verdict = %s", tmpl.Verdict)
	}
	if strings.Join(tmpl.SensitiveFields, ",") != "passwordHash,role" {
		t.Fatalf("sensitive = %v", tmpl.SensitiveFields)
	}
}

func TestFieldSetDiffers(t *testing.T) {
	tmpl := only(t, Analyze([]models.Exchange{
		ex("alice", "GET", "http://lab/api/profile", 200, `{"id":1,"name":"alice","email":"a@x"}`),
		ex("bob", "GET", "http://lab/api/profile", 200, `{"id":2,"name":"bob"}`),
	}))
	if tmpl.Verdict != VerdictDiffers {
		t.Fatalf("verdict = %s", tmpl.Verdict)
	}
}

func TestFieldSetUniform(t *testing.T) {
	tmpl := only(t, Analyze([]models.Exchange{
		ex("alice", "GET", "http://lab/api/documents/9", 200, `{"id":9,"title":"a"}`),
		ex("bob", "GET", "http://lab/api/documents/10", 200, `{"id":10,"title":"b"}`),
	}))
	if tmpl.Verdict != VerdictUniform || tmpl.Template != "/api/documents/{id}" {
		t.Fatalf("template = %+v", tmpl)
	}
}

func TestNestedAndArrayFields(t *testing.T) {
	tmpl := only(t, Analyze([]models.Exchange{
		ex("alice", "GET", "http://lab/api/orders/3", 200, `{"id":3,"owner":{"id":1,"apiToken":"x"},"items":[{"sku":"a","price":5}]}`),
	}))
	if tmpl.Verdict != VerdictSensitive {
		t.Fatalf("verdict = %s", tmpl.Verdict)
	}
	if strings.Join(tmpl.SensitiveFields, ",") != "owner.apiToken" {
		t.Fatalf("sensitive = %v", tmpl.SensitiveFields)
	}
	fields := strings.Join(tmpl.FieldsByID["alice"], ",")
	for _, want := range []string{"owner.id", "items.sku", "items.price"} {
		if !strings.Contains(fields, want) {
			t.Fatalf("fields %q missing %q", fields, want)
		}
	}
}

func TestNon2xxIgnored(t *testing.T) {
	templates := Analyze([]models.Exchange{
		ex("alice", "GET", "http://lab/api/users/4", 403, `{"error":"forbidden","internalCode":7}`),
	})
	if len(templates) != 0 {
		t.Fatalf("templates = %+v", templates)
	}
}

func TestNonJSONIgnored(t *testing.T) {
	templates := Analyze([]models.Exchange{
		ex("alice", "GET", "http://lab/api/page", 200, `<html>hello</html>`),
	})
	if len(templates) != 0 {
		t.Fatalf("templates = %+v", templates)
	}
}

func TestMethodSeparatesTemplates(t *testing.T) {
	templates := Analyze([]models.Exchange{
		ex("alice", "GET", "http://lab/api/documents/9", 200, `{"id":9,"title":"a"}`),
		ex("alice", "PUT", "http://lab/api/documents/9", 200, `{"id":9,"title":"a","updated":true}`),
	})
	if len(templates) != 2 {
		t.Fatalf("templates = %+v", templates)
	}
}

func TestSeveritySort(t *testing.T) {
	templates := Analyze([]models.Exchange{
		ex("alice", "GET", "http://lab/api/aaa", 200, `{"id":1}`),
		ex("bob", "GET", "http://lab/api/aaa", 200, `{"id":2}`),
		ex("alice", "GET", "http://lab/api/mmm", 200, `{"id":1,"email":"a@x"}`),
		ex("bob", "GET", "http://lab/api/mmm", 200, `{"id":2}`),
		ex("alice", "GET", "http://lab/api/zzz", 200, `{"id":1,"secretKey":"x"}`),
	})
	want := []string{VerdictSensitive, VerdictDiffers, VerdictUniform}
	if len(templates) != len(want) {
		t.Fatalf("templates = %+v", templates)
	}
	for i, verdict := range want {
		if templates[i].Verdict != verdict {
			t.Fatalf("templates[%d].Verdict = %s, want %s", i, templates[i].Verdict, verdict)
		}
	}
}

func TestEmptyInput(t *testing.T) {
	if templates := Analyze(nil); len(templates) != 0 {
		t.Fatalf("templates = %+v", templates)
	}
}

func TestDetailNamesSensitiveFields(t *testing.T) {
	tmpl := only(t, Analyze([]models.Exchange{
		ex("alice", "GET", "http://lab/api/users/4", 200, `{"id":4,"isAdmin":false}`),
	}))
	if !strings.Contains(tmpl.Detail(), "isAdmin") {
		t.Fatalf("detail = %q", tmpl.Detail())
	}
}

func BenchmarkAnalyze(b *testing.B) {
	exchanges := []models.Exchange{}
	for i := 0; i < 100; i++ {
		id := fmt.Sprint(i)
		exchanges = append(exchanges,
			ex("alice", "GET", "http://lab/api/users/"+id, 200, `{"id":1,"name":"a","role":"member","owner":{"id":1}}`),
			ex("bob", "GET", "http://lab/api/users/"+id, 200, `{"id":2,"name":"b"}`),
			ex("alice", "GET", "http://lab/api/documents/"+id, 200, `{"id":1,"title":"t","items":[{"sku":"a"}]}`),
			ex("bob", "GET", "http://lab/api/documents/"+id, 200, `{"id":2,"title":"t","items":[{"sku":"b"}]}`),
		)
	}
	b.ResetTimer()
	for i := 0; i < b.N; i++ {
		Analyze(exchanges)
	}
}
