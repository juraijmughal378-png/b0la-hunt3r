package matrixreport

import (
	"strings"
	"testing"
	"time"

	"github.com/juraijmughal378-png/b0la-hunt3r/go/internal/findingstore"
)

func TestProbe2(t *testing.T) {
	u := "https://api.example.com/api_key=ZZSECRETZZ123/users/123"
	tpl := findingstore.TemplateURL(u)
	t.Logf("tpl len=%d containsSecret=%v containsUsers=%v tpl=%q", len(tpl), strings.Contains(tpl, "ZZSECRETZZ"), strings.Contains(tpl, "users"), tpl)
	s := findingstore.New()
	s.Add(findingstore.Finding{Class: "object_read", OwnerLabel: "a", AccessedAs: "b", Method: "GET", URL: u})
	stored := s.All()[0].URL
	t.Logf("stored containsSecret=%v containsUsers=%v stored=%q", strings.Contains(stored, "ZZSECRETZZ"), strings.Contains(stored, "users"), stored)
	for _, n := range []int{1000, 10000, 100000} {
		big := "https://api.example.com/" + strings.Repeat("a", n)
		start := time.Now()
		_ = findingstore.TemplateURL(big)
		t.Logf("TemplateURL n=%d took %v", n, time.Since(start))
		f := findingstore.Finding{Class: "object_read", OwnerLabel: "a", AccessedAs: "b", Method: "GET", URL: big}
		start = time.Now()
		_ = findingstore.Fingerprint(f)
		t.Logf("Fingerprint n=%d took %v", n, time.Since(start))
		st := findingstore.New()
		start = time.Now()
		st.Add(f)
		t.Logf("Add n=%d took %v", n, time.Since(start))
		// title huge
		f2 := f
		f2.URL = "https://api.example.com/users/1"
		f2.Title = strings.Repeat("a", n)
		st2 := findingstore.New()
		start = time.Now()
		st2.Add(f2)
		t.Logf("Add title n=%d took %v storedTitleLen=%d", n, time.Since(start), len(st2.All()[0].Title))
		// owner huge
		f3 := f2
		f3.Title = "t"
		f3.OwnerLabel = strings.Repeat("a", n)
		st3 := findingstore.New()
		start = time.Now()
		st3.Add(f3)
		t.Logf("Add owner n=%d took %v storedOwnerLen=%d", n, time.Since(start), len(st3.All()[0].OwnerLabel))
	}
}
