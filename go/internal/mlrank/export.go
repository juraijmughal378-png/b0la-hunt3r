package mlrank

import (
	"bufio"
	"fmt"
	"io"
)

// WriteCSV writes header + rows, validating each row so
// a malformed dataset can never reach Kaggle silently.
func WriteCSV(w io.Writer, rows []Row) error {
	bw := bufio.NewWriter(w)
	if _, err := fmt.Fprintln(bw, CSVHeader()); err != nil {
		return err
	}
	for i, r := range rows {
		if err := r.Validate(); err != nil {
			return fmt.Errorf("row %d: %w", i, err)
		}
		if _, err := fmt.Fprintln(bw, r.CSV()); err != nil {
			return err
		}
	}
	return bw.Flush()
}
