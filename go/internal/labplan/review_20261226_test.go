package labplan

// Review 2026-12-26 adversarial pins: read/write legs
// bound to the create collection, cleartext http only on
// loopback, no credential/privilege fields in bodies,
// sane ports and path shapes, no placeholders or format
// characters in labels/notes, no duplicate or unbounded
// write checks.

import (
	"fmt"
	"strings"
	"testing"
)

func TestReview20261226LegsBoundToCreateCollection(t *testing.T) {
	cases := map[string]func(*Recipe){
		"read other collection": func(r *Recipe) {
			r.ReadURLTemplate = "http://127.0.0.1:8888/identity/api/v2/users/{{id}}"
		},
		"delete other collection": func(r *Recipe) {
			r.WriteChecks[1].URLTemplate = "http://127.0.0.1:8888/identity/api/v2/users/{{id}}"
		},
		"write nested under other id": func(r *Recipe) {
			r.WriteChecks[0].URLTemplate = r.CreateURLTemplate + "/{{id}}/comments/{{id}}"
		},
		"dot segment escape": func(r *Recipe) {
			r.WriteChecks[1].URLTemplate = "http://127.0.0.1:8888/community/api/v2/community/posts/../users/{{id}}"
		},
		"encoded separator": func(r *Recipe) {
			r.WriteChecks[1].URLTemplate = "http://127.0.0.1:8888/community%2fapi%2fusers/{{id}}"
		},
		"backslash path": func(r *Recipe) {
			r.WriteChecks[1].URLTemplate = `http://127.0.0.1:8888/community\api\users\{{id}}`
		},
	}
	for name, mutate := range cases {
		r := Recipes()[0]
		mutate(&r)
		if problems := Validate(r); len(problems) == 0 {
			t.Errorf("%s: Validate passed, want problems", name)
		}
	}
	// A custom-action suffix after the object id is a
	// legitimate write check shape.
	r := Recipes()[0]
	r.WriteChecks[0].URLTemplate = r.CreateURLTemplate + "/{{id}}/archive"
	if problems := Validate(r); len(problems) != 0 {
		t.Errorf("action-suffix write check flagged: %v", problems)
	}
}

func TestReview20261226CleartextOnlyLoopback(t *testing.T) {
	r := Recipes()[0]
	swap := func(old, new string) {
		r.CreateURLTemplate = strings.Replace(r.CreateURLTemplate, old, new, 1)
		r.ReadURLTemplate = strings.Replace(r.ReadURLTemplate, old, new, 1)
		for i := range r.WriteChecks {
			r.WriteChecks[i].URLTemplate = strings.Replace(r.WriteChecks[i].URLTemplate, old, new, 1)
		}
	}
	swap("http://127.0.0.1:8888", "http://lab.internal:8888")
	if problems := Validate(r); len(problems) == 0 {
		t.Error("cleartext http to non-loopback validated clean")
	}
	r = Recipes()[0]
	swap("http://127.0.0.1:8888", "https://lab.internal:8888")
	if problems := Validate(r); len(problems) != 0 {
		t.Errorf("https lab recipe flagged: %v", problems)
	}
	r = Recipes()[0]
	swap("http://127.0.0.1:8888", "http://localhost:8888")
	if problems := Validate(r); len(problems) != 0 {
		t.Errorf("http localhost recipe flagged: %v", problems)
	}
}

func TestReview20261226CredentialPrivilegeBodyFields(t *testing.T) {
	cases := map[string]func(*Recipe){
		"create plants admin": func(r *Recipe) {
			r.CreateBodyTemplate = `{"title":"{{marker}}","is_admin":true}`
		},
		"create sets password": func(r *Recipe) {
			r.CreateBodyTemplate = `{"title":"{{marker}}","password":"hunter2hunter2"}`
		},
		"write escalates role": func(r *Recipe) {
			r.WriteChecks[0].BodyTemplate = `{"role":"admin"}`
		},
		"restore carries api key": func(r *Recipe) {
			r.WriteChecks[0].RestoreBodyTemplate = `{"title":"{{marker}}","nested":{"api_key":"sekrit"}}`
		},
	}
	for name, mutate := range cases {
		r := Recipes()[0]
		mutate(&r)
		if problems := Validate(r); len(problems) == 0 {
			t.Errorf("%s: Validate passed, want problems", name)
		}
	}
}

func TestReview20261226ShapeBoundsAndLabels(t *testing.T) {
	cases := map[string]func(*Recipe){
		"port out of range": func(r *Recipe) {
			r.CreateURLTemplate = strings.Replace(r.CreateURLTemplate, ":8888", ":99999", 1)
			r.ReadURLTemplate = strings.Replace(r.ReadURLTemplate, ":8888", ":99999", 1)
			for i := range r.WriteChecks {
				r.WriteChecks[i].URLTemplate = strings.Replace(r.WriteChecks[i].URLTemplate, ":8888", ":99999", 1)
			}
		},
		"marker placeholder in name": func(r *Recipe) { r.Name = "post-{{marker}}" },
		"bidi format in notes":       func(r *Recipe) { r.Notes = "verify \u202eagainst the lab" },
		"bidi format in lab":         func(r *Recipe) { r.Lab = "crAPI\u202e" },
		"duplicate write leg": func(r *Recipe) {
			dup := r.WriteChecks[0]
			dup.Name = "update-post-again"
			r.WriteChecks = append(r.WriteChecks, dup)
		},
		"too many write checks": func(r *Recipe) {
			for i := 0; i < 20; i++ {
				r.WriteChecks = append(r.WriteChecks, WriteCheck{
					Name:                fmt.Sprintf("check-%d", i),
					Method:              "PUT",
					URLTemplate:         r.CreateURLTemplate + "/{{id}}/action" + fmt.Sprint(i),
					BodyTemplate:        `{"title":"tampered"}`,
					RestoreMethod:       "PUT",
					RestoreBodyTemplate: `{"title":"{{marker}}"}`,
				})
			}
		},
	}
	for name, mutate := range cases {
		r := Recipes()[0]
		mutate(&r)
		if problems := Validate(r); len(problems) == 0 {
			t.Errorf("%s: Validate passed, want problems", name)
		}
	}
	for _, r := range Recipes() {
		if problems := Validate(r); len(problems) != 0 {
			t.Errorf("shipped recipe %s/%s flagged: %v", r.Lab, r.Name, problems)
		}
	}
}
