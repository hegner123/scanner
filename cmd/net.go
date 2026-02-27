package cmd

import (
	"fmt"
	"os"
	"time"

	"scanner/internal/network"
	"scanner/internal/output"

	"github.com/spf13/cobra"
)

var netCmd = &cobra.Command{
	Use:   "net",
	Short: "List processes with network connections",
	RunE: func(cmd *cobra.Command, args []string) error {
		ctx := cmd.Context()

		start := time.Now()
		logVerbose("running: lsof -i -n -P -F pcLPntT")

		conns, err := network.Collect(ctx)
		if err != nil {
			return err
		}

		logVerbose("found %d connections in %s", len(conns), time.Since(start))

		if jsonOutput {
			return output.WriteJSON(os.Stdout, conns)
		}

		tbl := output.NewTable(os.Stdout, "PID", "CMD", "PROTO", "LOCAL", "REMOTE", "STATE")
		for _, c := range conns {
			tbl.Row(
				fmt.Sprintf("%d", c.PID),
				c.Command,
				c.Protocol,
				c.Local,
				c.Remote,
				c.State,
			)
		}
		return tbl.Flush()
	},
}

func init() {
	rootCmd.AddCommand(netCmd)
}
