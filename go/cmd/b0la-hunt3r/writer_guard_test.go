package main

import (
	"bytes"
	"errors"
	"io"
	"path/filepath"
	"testing"
)

type failWriter struct{ after int }

func (f *failWriter) Write(p []byte) (int, error) {
	if f.after <= 0 {
		return 0, errors.New("disk full")
	}
	if len(p) > f.after {
		n := f.after
		f.after = 0
		return n, errors.New("disk full")
	}
	f.after -= len(p)
	return len(p), nil
}

func TestAuditCommandsFailingWriterExit2(t *testing.T) {
	ex := func(name string) string { return filepath.Join("..", "..", "..", "examples", name) }
	cases := []struct {
		name string
		fn   func([]string, io.Writer, io.Writer) int
		args []string
	}{
		{"norm-audit", cmdNormAudit, []string{ex("norm-audit.json")}},
		{"fp-triage", cmdFPTriage, []string{ex("fp-triage.json")}},
		{"telemetry-bola", cmdTelemetryBola, []string{ex("telemetry-bola.json")}},
		{"perm-trend", cmdPermTrend, []string{ex("perm-trend-1.json"), ex("perm-trend-2.json"), ex("perm-trend-3.json")}},
		{"perm-diff", cmdPermDiff, []string{ex("perm-diff-baseline.json"), ex("perm-diff-current.json")}},
		{"mutation-audit", cmdMutationAudit, []string{ex("mutation-audit.json")}},
	}
	for _, c := range cases {
		for _, after := range []int{0, 10} {
			var stderr bytes.Buffer
			if code := c.fn(c.args, &failWriter{after: after}, &stderr); code != 2 {
				t.Errorf("%s failing writer after=%d exit=%d want 2 (stderr %q)", c.name, after, code, stderr.String())
			}
		}
		var out, stderr bytes.Buffer
		if code := c.fn(c.args, &out, &stderr); code == 2 {
			t.Errorf("%s healthy writer exit=2 stderr %q", c.name, stderr.String())
		}
	}
}
