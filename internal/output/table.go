package output

import (
	"fmt"
	"io"
	"strings"
	"text/tabwriter"
)

// Table writes tab-aligned columnar output.
type Table struct {
	w       *tabwriter.Writer
	headers []string
}

// NewTable creates a table writer with the given headers.
func NewTable(out io.Writer, headers ...string) *Table {
	tw := tabwriter.NewWriter(out, 0, 4, 2, ' ', 0)
	t := &Table{w: tw, headers: headers}
	if colorEnabled {
		colored := make([]string, len(headers))
		for i, h := range headers {
			colored[i] = Gray(h)
		}
		fmt.Fprintln(tw, strings.Join(colored, "\t"))
	} else {
		fmt.Fprintln(tw, strings.Join(headers, "\t"))
	}
	return t
}

// Row writes a single row of values.
func (t *Table) Row(values ...string) {
	fmt.Fprintln(t.w, strings.Join(values, "\t"))
}

// Flush flushes the underlying tabwriter.
func (t *Table) Flush() error {
	return t.w.Flush()
}
