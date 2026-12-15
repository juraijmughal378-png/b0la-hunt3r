package labplan

import (
	"reflect"
	"strings"
	"testing"
)

func TestRecipesBothLabsPresent(t *testing.T) {
	recipes := Recipes()
	if len(recipes) != 2 {
		t.Fatalf("Recipes() returned %d recipes, want 2", len(recipes))
	}
	if recipes[0].Lab != "crAPI" {
		t.Errorf("first recipe lab = %q, want crAPI", recipes[0].Lab)
	}
	if recipes[1].Lab != "Juice Shop" {
		t.Errorf("second recipe lab = %q, want Juice Shop", recipes[1].Lab)
	}
	// Loopback placeholder ports: crAPI 8888, Juice Shop 3000.
	if !strings.Contains(recipes[0].CreateURLTemplate, "127.0.0.1:8888") {
		t.Errorf("crAPI create URL %q does not use 127.0.0.1:8888", recipes[0].CreateURLTemplate)
	}
	if !strings.Contains(recipes[1].CreateURLTemplate, "127.0.0.1:3000") {
		t.Errorf("Juice Shop create URL %q does not use 127.0.0.1:3000", recipes[1].CreateURLTemplate)
	}
}

func TestRecipesValidateClean(t *testing.T) {
	for _, r := range Recipes() {
		if problems := Validate(r); len(problems) != 0 {
			t.Errorf("recipe %s/%s should validate clean, got problems: %v",
				r.Lab, r.Name, problems)
		}
	}
}

func TestRecipesDeterministic(t *testing.T) {
	first := Recipes()
	for i := 0; i < 5; i++ {
		if got := Recipes(); !reflect.DeepEqual(got, first) {
			t.Fatalf("Recipes() call %d differs from first call:\n got %+v\nwant %+v", i, got, first)
		}
	}
	// Mutating a returned recipe must not affect later calls.
	first[0].Name = "mutated"
	first[0].WriteChecks[0].Method = "GET"
	if got := Recipes(); got[0].Name == "mutated" || got[0].WriteChecks[0].Method == "GET" {
		t.Errorf("Recipes() shares state between calls: %+v", got[0])
	}
}

func TestValidateBrokenRecipeFlagged(t *testing.T) {
	broken := Recipe{
		Lab:                "",
		Name:               "",
		CreateMethod:       "GET",
		CreateURLTemplate:  "http://127.0.0.1:9999/things",
		CreateBodyTemplate: `{"title":"no marker here"}`,
		ReadURLTemplate:    "http://127.0.0.1:9999/other",
		WriteChecks: []WriteCheck{
			{
				Name:                "bad-write",
				Method:              "GET",
				URLTemplate:         "http://127.0.0.1:9999/things",
				BodyTemplate:        `{}`,
				RestoreMethod:       "DELETE",
				RestoreBodyTemplate: `{"title":"no marker"}`,
			},
		},
	}

	problems := Validate(broken)
	joined := strings.Join(problems, "\n")
	for _, want := range []string{
		"lab is empty",
		"name is empty",
		"create method",
		"create body template does not contain {{marker}}",
		"read URL template contains neither {{id}}",
		"write method",
		"URL template does not contain {{id}}",
		"restore method",
		"restore body template does not contain {{marker}}",
	} {
		if !strings.Contains(joined, want) {
			t.Errorf("Validate(broken) missing problem containing %q; got:\n%s", want, joined)
		}
	}
}

func TestValidateCollectionReadAccepted(t *testing.T) {
	r := Recipes()[0]
	// Reading the collection the object was created in is acceptable
	// instead of an {{id}} read.
	r.ReadURLTemplate = r.CreateURLTemplate
	if problems := Validate(r); len(problems) != 0 {
		t.Errorf("collection read should validate clean, got: %v", problems)
	}
}

func TestValidateNoWriteChecksFlagged(t *testing.T) {
	r := Recipes()[1]
	r.WriteChecks = nil
	problems := Validate(r)
	found := false
	for _, p := range problems {
		if strings.Contains(p, "no write checks") {
			found = true
		}
	}
	if !found {
		t.Errorf("Validate with no write checks should flag it, got: %v", problems)
	}
}
