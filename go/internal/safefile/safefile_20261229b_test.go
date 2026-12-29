package safefile

import "testing"

// Lane AN 2026-12-29 second pass, duplicate aliases: entry
// names that alias another name or a device on a
// Windows/NTFS extraction of the pack — reserved device
// names (CON, nul.txt, COM1), a trailing dot or space
// (manifest.json. is manifest.json there), an alternate
// data stream colon (manifest.json:hidden), and control
// characters — were accepted as plain names.
func TestReview29bWindowsAliasEntryNamesRefused(t *testing.T) {
	d, err := CreateDir(t.TempDir()+"/pack", 0o700)
	if err != nil {
		t.Fatal(err)
	}
	defer d.Close()
	for _, name := range []string{
		"CON", "con.txt", "nul.txt", "AUX", "COM1", "lpt9.log",
		"manifest.json.", "manifest.json ", "manifest.json:hidden",
		"bad\x1b[31mname.txt", "bad\nname.txt",
	} {
		if err := d.WriteFileAtomic(name, []byte("x"), 0o600); err == nil {
			t.Errorf("alias entry name %q accepted", name)
		}
	}
	// Positive controls: ordinary pack names, an internal
	// space, and near-reserved spellings still write/read.
	for _, name := range []string{
		"manifest.json", "my report.md", "console.txt", "com10.txt",
	} {
		if err := d.WriteFileAtomic(name, []byte("hello"), 0o600); err != nil {
			t.Errorf("ordinary entry %q refused: %v", name, err)
			continue
		}
		data, err := d.ReadRegular(name, 16)
		if err != nil || string(data) != "hello" {
			t.Errorf("ReadRegular(%q) = %q, %v", name, data, err)
		}
	}
}
