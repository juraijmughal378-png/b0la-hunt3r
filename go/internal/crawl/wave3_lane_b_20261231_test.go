package crawl

import "testing"

// Wave3 lane B: deeper bracket nesting, dotted names,
// nested impersonation dispatch and matrix-tailed
// impersonation routes slipped the seed gate while the
// shallow spellings were refused.
func TestWave3LaneBSeedCarriers(t *testing.T) {
	for _, u := range []string{
		"http://127.0.0.1/x?user[profile[api_key]]=secretvalue",
		"http://127.0.0.1/x?user.api_key=secretvalue",
		"http://127.0.0.1/switch-user;foo=bar",
		"http://127.0.0.1/x?user[action]=impersonate",
		"http://127.0.0.1/x?data[query]=mutation%7BdeleteUser%7D",
		"http://127.0.0.1/x?user[_method]=DELETE",
		"http://127.0.0.1/x?code=secretvalue",
	} {
		if !seedCarrierUnsafe(u) {
			t.Errorf("seedCarrierUnsafe(%q) = false, want true", u)
		}
	}
	for _, u := range []string{
		"http://127.0.0.1/notes?page=2&filter[status]=open",
		"http://127.0.0.1/x#api_key=secretvalue", // fragment never sent
	} {
		if seedCarrierUnsafe(u) {
			t.Errorf("seedCarrierUnsafe(%q) = true, want false", u)
		}
	}
}

// Redirect hops to the same nested/purpose carriers are
// write-shaped too, not only seeds.
func TestWave3LaneBRedirectHopShapes(t *testing.T) {
	for _, target := range []string{
		"http://127.0.0.1/notes?user[api_key]=secretvalue",
		"http://127.0.0.1/cb?magic=secretvalue",
		"http://127.0.0.1/share/secretvalue123",
		"http://127.0.0.1/x?user[_method]=DELETE",
	} {
		if !writeShapedRedirectTarget(target) {
			t.Errorf("writeShapedRedirectTarget(%q) = false, want true", target)
		}
	}
	if writeShapedRedirectTarget("http://127.0.0.1/notes?page=2") {
		t.Errorf("ordinary hop judged write-shaped")
	}
}
