package main

import (
	"bytes"
	"strings"
	"testing"
)

// The shared flag parser must never panic on operator
// input, and must reject anything it does not know.
func FuzzParseFlags(f *testing.F) {
	f.Add("--owner alice --allow-writes")
	f.Add("--bogus")
	f.Add("--owner")
	f.Add("positional")
	f.Add("--allow a,b --owner bob")
	f.Fuzz(func(t *testing.T, line string) {
		argv := strings.Fields(line)
		var stderr bytes.Buffer
		fs, ok := parseFlags(argv,
			[]string{"--owner", "--allow"}, []string{"--allow-writes"},
			"usage", &stderr)
		if ok && fs == nil {
			t.Fatal("ok with nil flagSet")
		}
		if !ok && stderr.Len() == 0 {
			t.Fatal("rejected without usage message")
		}
	})
}
