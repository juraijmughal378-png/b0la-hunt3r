package ownership

import (
	"testing"

	"github.com/juraijmughal378-png/b0la-hunt3r/go/internal/models"
)

// Lane M review, 2026-12-23. Synthetic exchanges only.

// Identical shell bodies at a detail URL ({}, {"id":7},
// {"success":true}, [], null) carry no object content, so
// two identities receiving them must not mark the object
// shared — the path-ID digest needs the same content rule
// body-extracted ID-only slices already had. A body with
// real object content still marks shared.
func TestLaneMShellBodiesDoNotMarkShared(t *testing.T) {
	for _, body := range []string{
		`{"id":7}`, `{}`, `{"success":true}`, `[]`, `null`,
		`{"error":null}`, `[{"id":7}]`, `true`, `42`,
	} {
		m := NewOwnershipMap()
		for _, who := range []string{"alice", "bob"} {
			m.Observe(models.Exchange{
				IdentityLabel: who, Method: "GET",
				URL: "https://x/api/things/7", Status: 200,
				ResponseBody: body,
			})
		}
		if m.IsShared("7") {
			t.Errorf("identical shell body %s marked object shared", body)
		}
	}
	m := NewOwnershipMap()
	for _, who := range []string{"alice", "bob"} {
		m.Observe(models.Exchange{
			IdentityLabel: who, Method: "GET",
			URL: "https://x/api/things/7", Status: 200,
			ResponseBody: `{"id":7,"caption":"public thing"}`,
		})
	}
	if !m.IsShared("7") {
		t.Error("identical content body no longer marks object shared")
	}
	if fams := m.SharedFamilies("7"); len(fams) == 0 {
		t.Error("SharedFamilies empty for a shared object")
	}
	if fams := m.SharedFamilies("404"); len(fams) != 0 {
		t.Errorf("SharedFamilies(unknown) = %v, want empty", fams)
	}
}
