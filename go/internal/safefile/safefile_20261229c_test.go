package safefile

import "testing"

// Third pass, encoding aliases: entry names carrying bidi /
// zero-width format characters, a combining mark (the
// decomposed spelling that aliases the composed name on
// normalising filesystems) or fullwidth ASCII were accepted
// as plain names.
func TestReview29cUnicodeAliasEntryNamesRefused(t *testing.T) {
	d, err := CreateDir(t.TempDir()+"/pack", 0o700)
	if err != nil {
		t.Fatal(err)
	}
	defer d.Close()
	for _, name := range []string{
		"manifest\u202ejson.txt", // bidi override
		"manifest\u200b.json",    // zero-width space
		"cafe\u0301.txt",         // decomposed e-acute
		"ｍanifest.json",           // fullwidth m
	} {
		if err := d.WriteFileAtomic(name, []byte("x"), 0o600); err == nil {
			t.Errorf("alias entry name %q accepted", name)
		}
	}
	// Controls: composed unicode and ordinary names still write.
	for _, name := range []string{"café.txt", "manifest.json"} {
		if err := d.WriteFileAtomic(name, []byte("hello"), 0o600); err != nil {
			t.Errorf("ordinary entry %q refused: %v", name, err)
		}
	}
}
