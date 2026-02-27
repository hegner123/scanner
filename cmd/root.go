package cmd

import (
	"context"
	"fmt"
	"os"
	"os/signal"
	"syscall"

	"github.com/spf13/cobra"
	"golang.org/x/term"
)

var (
	jsonOutput bool
	verbose    bool
	isTTY      bool
)

var rootCmd = &cobra.Command{
	Use:   "scanner",
	Short: "macOS process investigation tool",
	Long:  "Post-malware incident investigation tool. Inspects running processes showing their origin (executable path, code signing status) and network connections, flagging suspicious indicators.",
	PersistentPreRun: func(cmd *cobra.Command, args []string) {
		isTTY = term.IsTerminal(int(os.Stdout.Fd()))
	},
	SilenceUsage:  true,
	SilenceErrors: true,
}

func init() {
	rootCmd.PersistentFlags().BoolVar(&jsonOutput, "json", false, "output in JSON format")
	rootCmd.PersistentFlags().BoolVar(&verbose, "verbose", false, "show additional detail on stderr")
}

func Execute() error {
	ctx, cancel := signal.NotifyContext(context.Background(), syscall.SIGINT, syscall.SIGTERM)
	defer cancel()

	// Second signal forces immediate exit
	go func() {
		sigCh := make(chan os.Signal, 1)
		signal.Notify(sigCh, syscall.SIGINT, syscall.SIGTERM)
		<-sigCh // first signal handled by NotifyContext
		<-sigCh // second signal: force exit
		os.Exit(1)
	}()

	if err := rootCmd.ExecuteContext(ctx); err != nil {
		fmt.Fprintf(os.Stderr, "error: %v\n", err)
		return err
	}
	return nil
}

func logVerbose(format string, args ...any) {
	if verbose {
		fmt.Fprintf(os.Stderr, "[verbose] "+format+"\n", args...)
	}
}
