package stateverify

import "testing"

func TestNestedSwapTarget(t *testing.T) {
	read := "http://127.0.0.1:8888/users/7/notes/42"
	if !nestedSwapTarget(read, "http://127.0.0.1:8888/users/9/notes/42") {
		t.Error("parent swap should bind")
	}
	for _, write := range []string{
		"http://127.0.0.1:8888/users/9/notes/43",   // child differs
		"http://127.0.0.1:8888/users/7/notes/42",   // identical: sameObjectTarget's job
		"http://127.0.0.1:8888/groups/9/notes/42",  // non-id differs
		"http://127.0.0.1:8888/users/9/items/42",   // resource differs
		"http://127.0.0.1:9999/users/9/notes/42",   // host differs
		"https://127.0.0.1:8888/users/9/notes/42",  // scheme differs
		"http://127.0.0.1:8888/users/9/notes/42/x", // segment count
	} {
		if nestedSwapTarget(read, write) {
			t.Errorf("nestedSwapTarget(%s) = true, want false", write)
		}
	}
	// Two id segments differing refuses.
	if nestedSwapTarget("http://h/a/1/b/2/c/3", "http://h/a/9/b/8/c/3") {
		t.Error("two differing ids should not bind")
	}
	if !nestedSwapTarget("http://h/a/1/b/2/c/3", "http://h/a/9/b/2/c/3") {
		t.Error("one differing earlier id should bind")
	}
}
