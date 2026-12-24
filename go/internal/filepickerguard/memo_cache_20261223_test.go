package filepickerguard

import "testing"

// Adversarial review 2026-12-23: shadowCache was
// unbounded, its bound resting on callers passing
// constants. Only the fixed picker names may be stored.
func TestShadowCacheOnlyStoresPickerNames(t *testing.T) {
	name := "recordedNameProbe20261223"
	first := shadowResFor(name)
	second := shadowResFor(name)
	if first == second {
		t.Fatal("non-picker name served from cache; cache is unbounded")
	}
	if _, ok := shadowCache.Load(name); ok {
		t.Fatal("non-picker name retained in shadowCache")
	}
	if shadowResFor("showOpenFilePicker") != shadowResFor("showOpenFilePicker") {
		t.Fatal("picker name not memoised; perf fix lost")
	}
}
