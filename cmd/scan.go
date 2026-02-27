package cmd

import (
	"fmt"
	"os"
	"strings"
	"time"

	"scanner/internal/allowlist"
	"scanner/internal/output"
	"scanner/internal/signing"
	"scanner/internal/suspect"

	"github.com/spf13/cobra"
)

var suspiciousOnly bool

var scanCmd = &cobra.Command{
	Use:   "scan",
	Short: "Full scan: process + network + signing + suspicion flags",
	RunE: func(cmd *cobra.Command, args []string) error {
		ctx := cmd.Context()

		start := time.Now()

		var logf func(string, ...any)
		if verbose {
			logf = func(format string, args ...any) {
				logVerbose(format, args...)
			}
		}

		// Load allowlist
		var allowedPaths map[string]bool
		store, err := allowlist.Open(allowlistDBPath())
		if err == nil {
			allowedPaths = store.AllowedPaths()
			store.Close()
		}

		s := suspect.NewScanner(logf, allowedPaths)
		results, err := s.Scan(ctx)
		if err != nil {
			return err
		}

		logVerbose("full scan completed in %s", time.Since(start))

		if suspiciousOnly {
			filtered := make([]suspect.ScanResult, 0)
			for _, r := range results {
				if len(r.Flags) > 0 {
					filtered = append(filtered, r)
				}
			}
			results = filtered
		}

		if jsonOutput {
			if err := output.WriteJSON(os.Stdout, results); err != nil {
				return err
			}
			// Exit 1 if --suspicious and findings exist
			if suspiciousOnly && len(results) > 0 {
				os.Exit(1)
			}
			return nil
		}

		tbl := output.NewTable(os.Stdout, "PID", "USER", "NAME", "SIGNING", "FLAGS", "PATH")
		for _, r := range results {
			sigStr := formatSigning(r.Signing)
			flagStr := formatFlags(r.Flags)
			tbl.Row(
				fmt.Sprintf("%d", r.PID),
				r.User,
				r.Name,
				sigStr,
				flagStr,
				r.Path,
			)
		}
		if err := tbl.Flush(); err != nil {
			return err
		}

		// Exit 1 if --suspicious and findings exist
		if suspiciousOnly && len(results) > 0 {
			os.Exit(1)
		}
		return nil
	},
}

func formatSigning(s signing.Status) string {
	str := signing.StatusString(s)
	switch s {
	case signing.StatusSigned:
		return output.Green(str)
	case signing.StatusUnsigned, signing.StatusInvalid:
		return output.Red(str)
	case signing.StatusTimeout:
		return output.Yellow(str)
	default:
		return output.Gray(str)
	}
}

func formatFlags(flags []suspect.Flag) string {
	if len(flags) == 0 {
		return output.Gray("-")
	}
	strs := make([]string, len(flags))
	for i, f := range flags {
		strs[i] = string(f)
	}
	return output.Red(strings.Join(strs, ", "))
}

func init() {
	scanCmd.Flags().BoolVar(&suspiciousOnly, "suspicious", false, "show only flagged processes")
	rootCmd.AddCommand(scanCmd)
}
