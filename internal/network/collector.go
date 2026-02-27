package network

import (
	"bytes"
	"context"
	"fmt"
	"os/exec"
)

// Collect runs lsof and returns all network connections.
func Collect(ctx context.Context) ([]Connection, error) {
	lsofPath, err := exec.LookPath("lsof")
	if err != nil {
		return nil, fmt.Errorf("required tool 'lsof' not found; install macOS command-line tools")
	}

	cmd := exec.CommandContext(ctx, lsofPath, "-i", "-n", "-P", "-F", "pcLPntT")
	var stdout, stderr bytes.Buffer
	cmd.Stdout = &stdout
	cmd.Stderr = &stderr

	if err := cmd.Run(); err != nil {
		return nil, fmt.Errorf("lsof failed: %w: %s", err, stderr.String())
	}

	return parseLSOF(stdout.Bytes())
}
