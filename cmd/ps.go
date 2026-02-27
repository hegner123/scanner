package cmd

import (
	"fmt"
	"os"
	"time"

	"scanner/internal/output"
	"scanner/internal/process"

	"github.com/spf13/cobra"
)

var psCmd = &cobra.Command{
	Use:   "ps",
	Short: "List all processes with origin information",
	RunE: func(cmd *cobra.Command, args []string) error {
		ctx := cmd.Context()

		start := time.Now()
		logVerbose("running: ps -eo pid=,ppid=,uid=,user=,comm=")

		procs, err := process.Collect(ctx)
		if err != nil {
			return err
		}

		logVerbose("found %d processes in %s", len(procs), time.Since(start))

		if jsonOutput {
			return output.WriteJSON(os.Stdout, procs)
		}

		tbl := output.NewTable(os.Stdout, "PID", "PPID", "USER", "NAME", "PATH")
		for _, p := range procs {
			tbl.Row(
				fmt.Sprintf("%d", p.PID),
				fmt.Sprintf("%d", p.PPID),
				p.User,
				p.Name,
				p.Path,
			)
		}
		return tbl.Flush()
	},
}

func init() {
	rootCmd.AddCommand(psCmd)
}
