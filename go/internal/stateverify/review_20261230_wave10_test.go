package stateverify

// Lane BS wave10 (2026-12-30), admin-path angle: the
// markerless-delete admin-surface guard matched only
// the exact segments admin/administrator/manage/
// management, so matrix-parameter, compound, fullwidth
// and zero-width spellings of an admin path bound a
// DELETE at an unproven admin object class reusing the
// token id.

import "testing"

func TestWave10MarkerlessAdminPathSpellingsRefused(t *testing.T) {
	token := `{"id":12,"name":"widget"}`
	for _, u := range []string{
		"http://127.0.0.1/api/admin/users/12",
		"http://127.0.0.1/api/admin;/users/12",
		"http://127.0.0.1/api/wp-admin/users/12",
		"http://127.0.0.1/api/admin-panel/users/12",
		"http://127.0.0.1/api/sysadmin/users/12",
		"http://127.0.0.1/api/ａdmin/users/12",
		"http://127.0.0.1/api/adm\u200bin/users/12",
		"http://127.0.0.1/api/admin./users/12",
		"http://127.0.0.1/api/administration/users/12",
		"http://127.0.0.1/api/manager/users/12",
		"http://127.0.0.1/api/manage;/users/12",
	} {
		if writeURLBindsToken(u, token) {
			t.Errorf("%q bound a DELETE at an admin surface", u)
		}
	}
}

// Positive control: peer collections still bind,
// including one whose name merely contains the letters
// "admin" inside a longer word.
func TestWave10MarkerlessPeerPathStillBinds(t *testing.T) {
	token := `{"id":12,"name":"widget"}`
	for _, u := range []string{
		"http://127.0.0.1/api/items/12",
		"http://127.0.0.1/api/basketitems/12",
		"http://127.0.0.1/api/badminton/12",
		"http://127.0.0.1/api/Addresss/12",
	} {
		if !writeURLBindsToken(u, token) {
			t.Errorf("%q no longer binds a peer-collection DELETE", u)
		}
	}
}
