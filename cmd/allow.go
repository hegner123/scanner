package cmd

import (
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"strings"

	"scanner/internal/allowlist"

	"github.com/spf13/cobra"
)

var allowCmd = &cobra.Command{
	Use:   "allow",
	Short: "Manage allowlisted binaries",
	Long:  "Add, list, or remove binaries from the local allowlist. Allowed binaries skip the unsigned flag during scans.",
}

var allowAddCmd = &cobra.Command{
	Use:   "add <path>",
	Short: "Add a binary to the allowlist",
	Args:  cobra.ExactArgs(1),
	RunE: func(cmd *cobra.Command, args []string) error {
		absPath, err := filepath.Abs(args[0])
		if err != nil {
			return fmt.Errorf("resolve path: %w", err)
		}

		if _, err := os.Stat(absPath); os.IsNotExist(err) {
			fmt.Fprintf(os.Stderr, "warning: %s does not exist\n", absPath)
		}

		store, err := allowlist.Open(allowlistDBPath())
		if err != nil {
			return err
		}
		defer store.Close()

		name := filepath.Base(absPath)
		note, _ := cmd.Flags().GetString("note")

		if err := store.Add(absPath, name, note); err != nil {
			return err
		}

		fmt.Fprintf(os.Stdout, "allowed: %s\n", absPath)
		return nil
	},
}

var allowListCmd = &cobra.Command{
	Use:   "list",
	Short: "List allowlisted binaries",
	RunE: func(cmd *cobra.Command, args []string) error {
		store, err := allowlist.Open(allowlistDBPath())
		if err != nil {
			return err
		}
		defer store.Close()

		entries, err := store.List()
		if err != nil {
			return err
		}

		if jsonOutput {
			data, err := json.Marshal(entries)
			if err != nil {
				return fmt.Errorf("marshal entries: %w", err)
			}
			fmt.Fprintln(os.Stdout, string(data))
			return nil
		}

		if len(entries) == 0 {
			fmt.Fprintln(os.Stdout, "No allowlisted binaries.")
			return nil
		}

		fmt.Fprintf(os.Stdout, "ALLOWLIST (%d entries)\n\n", len(entries))
		for _, e := range entries {
			line := fmt.Sprintf("  %-20s %s", e.Name, e.Path)
			if e.Note != "" {
				line += "  (" + e.Note + ")"
			}
			fmt.Fprintln(os.Stdout, line)
		}
		return nil
	},
}

var allowRemoveCmd = &cobra.Command{
	Use:   "remove <path>",
	Short: "Remove a binary from the allowlist",
	Args:  cobra.ExactArgs(1),
	RunE: func(cmd *cobra.Command, args []string) error {
		absPath, err := filepath.Abs(args[0])
		if err != nil {
			return fmt.Errorf("resolve path: %w", err)
		}

		store, err := allowlist.Open(allowlistDBPath())
		if err != nil {
			return err
		}
		defer store.Close()

		// Check if it exists before removing
		entries, err := store.List()
		if err != nil {
			return err
		}
		found := false
		for _, e := range entries {
			if e.Path == absPath {
				found = true
				break
			}
		}
		if !found {
			// Try the raw argument in case it was already absolute
			raw := args[0]
			for _, e := range entries {
				if e.Path == raw {
					absPath = raw
					found = true
					break
				}
			}
		}

		if !found {
			return fmt.Errorf("not in allowlist: %s", absPath)
		}

		if err := store.Remove(absPath); err != nil {
			return err
		}

		fmt.Fprintf(os.Stdout, "removed: %s\n", absPath)
		return nil
	},
}

func init() {
	allowAddCmd.Flags().String("note", "", "optional note about this binary")

	allowCmd.AddCommand(allowAddCmd)
	allowCmd.AddCommand(allowListCmd)
	allowCmd.AddCommand(allowRemoveCmd)
	rootCmd.AddCommand(allowCmd)
}

// allowlistDBPath returns the path to the allowlist database, creating the
// parent directory if needed. Uses ~/.config/scanner/allow.db.
func allowlistDBPath() string {
	home, err := os.UserHomeDir()
	if err != nil {
		home = os.Getenv("HOME")
	}
	return filepath.Join(home, ".config", "scanner", "allow.db")
}

// openAllowlist is a convenience for handlers that need the store.
// Returns (store, cleanup, error). Call cleanup when done.
func openAllowlist() (*allowlist.Store, func(), error) {
	store, err := allowlist.Open(allowlistDBPath())
	if err != nil {
		return nil, nil, err
	}
	return store, func() { store.Close() }, nil
}

// formatAllowlistTable returns a human-readable table of allowlist entries.
func formatAllowlistTable(entries []allowlist.Entry) string {
	if len(entries) == 0 {
		return "No allowlisted binaries."
	}

	var b strings.Builder
	b.WriteString(fmt.Sprintf("ALLOWLIST (%d entries)\n\n", len(entries)))
	for _, e := range entries {
		line := fmt.Sprintf("  %-20s %s", e.Name, e.Path)
		if e.Note != "" {
			line += "  (" + e.Note + ")"
		}
		b.WriteString(line + "\n")
	}
	return b.String()
}
