package labplan

import (
	"strings"
	"testing"
)

// Hardening wave 15 (2026-12-16): Validate checked only that
// placeholders were present somewhere. A recipe could put
// {{marker}} in a URL (canary markers must never travel in a
// URL), carry unknown placeholders, broken-JSON bodies, a
// DELETE restored by PUT to the deleted object, or write
// checks aimed at a different host — and validate clean.

func TestHardeningValidateStructuralShapes(t *testing.T) {
	mutations := map[string]func(*Recipe){
		"marker in create URL": func(r *Recipe) {
			r.CreateURLTemplate += "?m={{marker}}"
		},
		"marker in read URL": func(r *Recipe) {
			r.ReadURLTemplate = strings.Replace(r.ReadURLTemplate, "{{id}}", "{{marker}}", 1)
		},
		"id in create body": func(r *Recipe) {
			r.CreateBodyTemplate = `{"id":"{{id}}","title":"{{marker}}"}`
		},
		"unknown placeholder": func(r *Recipe) {
			r.CreateBodyTemplate = `{"title":"{{marker}} {{owner}}"}`
		},
		"unbalanced placeholder": func(r *Recipe) {
			r.CreateBodyTemplate = `{"title":"{{marker}"}`
		},
		"create body not JSON": func(r *Recipe) {
			r.CreateBodyTemplate = `title={{marker}}`
		},
		"write body carries marker": func(r *Recipe) {
			r.WriteChecks[0].BodyTemplate = `{"title":"{{marker}}"}`
		},
		"write body not JSON": func(r *Recipe) {
			r.WriteChecks[0].BodyTemplate = `tampered`
		},
		"DELETE with a body": func(r *Recipe) {
			r.WriteChecks[1].BodyTemplate = `{"x":1}`
		},
		"PUT with empty body": func(r *Recipe) {
			r.WriteChecks[0].BodyTemplate = ""
		},
		"DELETE restored by PUT": func(r *Recipe) {
			r.WriteChecks[1].RestoreMethod = "PUT"
		},
		"update restored by POST": func(r *Recipe) {
			r.WriteChecks[0].RestoreMethod = "POST"
		},
		"duplicate write check name": func(r *Recipe) {
			r.WriteChecks[1].Name = r.WriteChecks[0].Name
		},
		"write check other host": func(r *Recipe) {
			r.WriteChecks[0].URLTemplate = "http://127.0.0.1:9999/identity/api/v2/community/posts/{{id}}"
		},
		"create URL not absolute": func(r *Recipe) {
			r.CreateURLTemplate = "/identity/api/v2/community/posts"
			r.ReadURLTemplate = "/identity/api/v2/community/posts/{{id}}"
		},
		"create URL userinfo": func(r *Recipe) {
			r.CreateURLTemplate = "http://user:pass@127.0.0.1:8888/identity/api/v2/community/posts"
		},
		"lab name newline": func(r *Recipe) { r.Lab = "crAPI\nforged" },
	}
	for name, mutate := range mutations {
		r := Recipes()[0]
		mutate(&r)
		if problems := Validate(r); len(problems) == 0 {
			t.Errorf("%s: Validate passed, want problems", name)
		}
	}
}

func TestHardeningValidateCleanShapesStillPass(t *testing.T) {
	for _, r := range Recipes() {
		if problems := Validate(r); len(problems) != 0 {
			t.Errorf("shipped recipe %s/%s flagged: %v", r.Lab, r.Name, problems)
		}
	}
	// Collection read with extra trailing slashes, a unicode
	// lab name and a huge notes field are not problems.
	r := Recipes()[0]
	r.ReadURLTemplate = r.CreateURLTemplate + "//"
	r.Lab = "crAPI-é用户"
	r.Notes = strings.Repeat("verify against the running lab. ", 5000)
	if problems := Validate(r); len(problems) != 0 {
		t.Errorf("clean variant flagged: %v", problems)
	}
	// An unknown placeholder buried at the end of a huge
	// restore body is still found.
	r.WriteChecks[0].RestoreBodyTemplate =
		`{"title":"{{marker}}","pad":"` + strings.Repeat("x", 100000) + `{{nope}}"}`
	if problems := Validate(r); len(problems) == 0 {
		t.Error("unknown placeholder in huge restore body missed")
	}
}

// TestCrAPICommunityRecipeMatchesLiveLab pins the recipe
// to the endpoint actually verified live on 2026-12-16
// (POST /community/api/v2/community/posts) and to the
// shared-feed warning: a community post is readable by
// every authenticated identity via the recent feed, so
// the recipe must never present a cross-identity read as
// a finding without the feed baseline.
func TestCrAPICommunityRecipeMatchesLiveLab(t *testing.T) {
	for _, r := range Recipes() {
		if r.Lab != "crAPI" {
			continue
		}
		if r.CreateURLTemplate != "http://127.0.0.1:8888/community/api/v2/community/posts" {
			t.Fatalf("create URL = %q, want live-verified community path", r.CreateURLTemplate)
		}
		for _, wc := range r.WriteChecks {
			if wc.URLTemplate != "http://127.0.0.1:8888/community/api/v2/community/posts/{{id}}" {
				t.Fatalf("write check %s URL = %q", wc.Name, wc.URLTemplate)
			}
		}
		for _, want := range []string{"shared by design", "posts/recent", "--baseline-export", "NOT"} {
			if !strings.Contains(r.Notes, want) {
				t.Fatalf("notes missing %q: %s", want, r.Notes)
			}
		}
		if problems := Validate(r); len(problems) != 0 {
			t.Fatalf("recipe no longer validates: %v", problems)
		}
	}
}
