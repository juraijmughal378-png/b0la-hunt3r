package main

import (
	"fmt"
	"io"
)

// checkedWriter records the first write error so a
// gate-bearing audit command never returns 0/1/3 for a
// report nobody received (2027-01-01, sibling fix for
// the mutation-audit writer bug Lane F found). Not
// goroutine-safe: no command writes stdout from more
// than one goroutine (matrix workers return rows; the
// printing loop is sequential).
type checkedWriter struct {
	w   io.Writer
	err error
}

func (c *checkedWriter) Write(p []byte) (int, error) {
	if c.err != nil {
		return 0, c.err
	}
	n, err := c.w.Write(p)
	if n < 0 || n > len(p) {
		// A writer claiming an impossible count
		// cannot be trusted to have delivered the
		// report; clamp so callers slicing by n
		// stay in bounds.
		n = 0
		c.err = io.ErrShortWrite
	} else if err != nil {
		c.err = err
	} else if n < len(p) {
		// A short write with a nil error still lost
		// bytes; surface it as the error it is so
		// callers checking err (JSON encoders, CSV
		// writers) cannot report success either.
		c.err = io.ErrShortWrite
	}
	return n, c.err
}

// checkedExit converts a 0/1/3 result to 2 when the
// report write failed; exit 2 already means failure
// and is left alone. Used by run() for every command
// and, as defence in depth for direct/menu calls, by
// the gate-bearing and report-printing commands
// outside the guard-inventory block in main.go, which
// run() covers (lane I 2027-01-01).
func checkedExit(cw *checkedWriter, stderr io.Writer, code int) int {
	if cw.err != nil && code != 2 {
		fmt.Fprintf(stderr, "ERROR: output write failed: %v\n", cw.err)
		return 2
	}
	return code
}
