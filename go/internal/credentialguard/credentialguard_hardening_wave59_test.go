package credentialguard

import (
	"strings"
	"testing"
	"time"

	"github.com/juraijmughal378-png/b0la-hunt3r/go/internal/models"
)

// Wave 59: parseAttrs progress guard (stray ">" hang),
// asciiLower offset alignment, malformed/huge bounds.

func TestWave59ParseAttrsStrayGreaterThan(t *testing.T) {
	done := make(chan map[string]string, 1)
	go func() { done <- parseAttrs(`> > onclick="x()" >disabled >> title="a>b"`) }()
	select {
	case attrs := <-done:
		if attrs["onclick"] != "x()" || attrs["title"] != "a>b" {
			t.Fatalf("attrs = %v", attrs)
		}
		if _, ok := attrs["disabled"]; !ok {
			t.Fatalf("disabled missing: %v", attrs)
		}
	case <-time.After(5 * time.Second):
		t.Fatal("parseAttrs hung on stray >")
	}
	for _, s := range []string{">", ">>>", ">=", "= >", " > > >", "\x00>\x00"} {
		done := make(chan struct{}, 1)
		go func(s string) { parseAttrs(s); done <- struct{}{} }(s)
		select {
		case <-done:
		case <-time.After(5 * time.Second):
			t.Fatalf("parseAttrs hung on %q", s)
		}
	}
}

func TestWave59AnalyzeMalformedSrcdocNoHang(t *testing.T) {
	body := `<iframe srcdoc="&lt;div &gt; &gt; onclick=x&gt;"></iframe>` +
		`<script>navigator.credentials.get({password:true})</script>`
	done := make(chan []Entry, 1)
	go func() {
		done <- Analyze([]models.Exchange{{
			IdentityLabel: "alice", Method: "GET",
			URL: "https://app.example.test/", Status: 200,
			ResponseBody: body,
		}})
	}()
	select {
	case out := <-done:
		if len(out) == 0 {
			t.Fatal("expected credential entries")
		}
	case <-time.After(5 * time.Second):
		t.Fatal("Analyze hung on malformed srcdoc")
	}
}

func TestWave59UnicodeOffsetAlignment(t *testing.T) {
	body := strings.Repeat("\u212a", 64) +
		`<script>navigator.credentials.get({password:true})</script>`
	out := Analyze([]models.Exchange{{
		IdentityLabel: "alice", Method: "GET",
		URL: "http://app.example.test/", Status: 200,
		ResponseBody: body,
	}})
	found := false
	for _, e := range out {
		if e.Loud {
			found = true
		}
	}
	if !found {
		t.Fatalf("loud entry missing: %+v", out)
	}
}

func TestWave59HugeAndMalformedBounds(t *testing.T) {
	huge := "<div " + strings.Repeat(`a="b" `, 50000) + ">" +
		strings.Repeat("<span title='x'>", 20000)
	start := time.Now()
	_ = Analyze([]models.Exchange{{
		IdentityLabel: "alice", Method: "GET",
		URL: "https://app.example.test/", Status: 200,
		ResponseBody: huge,
	}})
	if elapsed := time.Since(start); elapsed > 10*time.Second {
		t.Fatalf("huge body took %v", elapsed)
	}
	for _, body := range []string{"", "<", "<>", "< >", "\x00\xff<script", "<script>\x00"} {
		_ = Analyze([]models.Exchange{{
			IdentityLabel: "alice", Method: "GET",
			URL: "https://app.example.test/", Status: 200,
			ResponseBody: body,
		}})
	}
}

func TestWave59DeterminismNoSecretLeak(t *testing.T) {
	ex := []models.Exchange{{
		IdentityLabel: " alice\nFAKE", Method: "G ET",
		URL: "http://app.example.test/", Status: 200,
		ResponseBody: `<script>navigator.credentials.store(new PasswordCredential({id:'u',password:'SECRETVALUE'}))</script>`,
	}}
	first := Analyze(ex)
	second := Analyze(ex)
	if len(first) == 0 || len(first) != len(second) {
		t.Fatalf("entries %v vs %v", first, second)
	}
	for i := range first {
		if first[i].Detail() != second[i].Detail() {
			t.Fatal("non-deterministic detail")
		}
		if strings.Contains(first[i].Detail(), "SECRETVALUE") ||
			strings.Contains(first[i].Detail(), "\n") {
			t.Fatalf("leak/injection: %q", first[i].Detail())
		}
	}
}
