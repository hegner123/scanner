package process

import (
	"bufio"
	"bytes"
	"context"
	"fmt"
	"os/exec"
	"path/filepath"
	"strconv"
	"strings"
)

// Collect runs ps and returns all running processes.
// Kernel processes (PID 0) are skipped silently.
func Collect(ctx context.Context) ([]ProcessInfo, error) {
	psPath, err := exec.LookPath("ps")
	if err != nil {
		return nil, fmt.Errorf("required tool 'ps' not found; install macOS command-line tools")
	}

	cmd := exec.CommandContext(ctx, psPath, "-eo", "pid=,ppid=,uid=,user=,comm=")
	var stdout, stderr bytes.Buffer
	cmd.Stdout = &stdout
	cmd.Stderr = &stderr

	if err := cmd.Run(); err != nil {
		return nil, fmt.Errorf("ps failed: %w: %s", err, stderr.String())
	}

	return parsePS(stdout.Bytes())
}

// parsePS parses ps output. The first 4 fields are whitespace-delimited;
// the remainder of the line is the path (which may contain spaces).
func parsePS(data []byte) ([]ProcessInfo, error) {
	var procs []ProcessInfo
	scanner := bufio.NewScanner(bytes.NewReader(data))

	for scanner.Scan() {
		line := scanner.Text()
		trimmed := strings.TrimSpace(line)
		if trimmed == "" {
			continue
		}

		p, err := parsePSLine(trimmed)
		if err != nil {
			continue // skip unparseable lines
		}

		// Skip kernel processes (PID 0)
		if p.PID == 0 {
			continue
		}

		procs = append(procs, p)
	}

	return procs, scanner.Err()
}

// parsePSLine parses a single line of ps output.
// Format: "  PID  PPID  UID USER PATH_WITH_SPACES"
// First 4 fields split by whitespace, remainder is path.
func parsePSLine(line string) (ProcessInfo, error) {
	fields := strings.Fields(line)
	if len(fields) < 4 {
		return ProcessInfo{}, fmt.Errorf("too few fields: %q", line)
	}

	pid, err := strconv.Atoi(fields[0])
	if err != nil {
		return ProcessInfo{}, fmt.Errorf("invalid pid %q: %w", fields[0], err)
	}

	ppid, err := strconv.Atoi(fields[1])
	if err != nil {
		return ProcessInfo{}, fmt.Errorf("invalid ppid %q: %w", fields[1], err)
	}

	uid, err := strconv.Atoi(fields[2])
	if err != nil {
		return ProcessInfo{}, fmt.Errorf("invalid uid %q: %w", fields[2], err)
	}

	user := fields[3]

	// Reconstruct path from remaining fields (handles spaces in paths).
	// Walk the original line consuming 4 whitespace-delimited fields,
	// then take everything remaining as the path.
	path := ""
	if len(fields) > 4 {
		idx := 0
		for fieldNum := range 4 {
			// Skip whitespace before field
			for idx < len(line) && (line[idx] == ' ' || line[idx] == '\t') {
				idx++
			}
			// Skip field content
			idx += len(fields[fieldNum])
		}
		// Skip whitespace after 4th field
		for idx < len(line) && (line[idx] == ' ' || line[idx] == '\t') {
			idx++
		}
		if idx < len(line) {
			path = line[idx:]
		}
	}

	// Login shells have a dash prefix (e.g. "-/bin/zsh") — strip it to get the real path.
	if strings.HasPrefix(path, "-") {
		path = path[1:]
	}

	name := ""
	if path != "" {
		name = filepath.Base(path)
	}

	return ProcessInfo{
		PID:  pid,
		PPID: ppid,
		UID:  uid,
		User: user,
		Name: name,
		Path: path,
	}, nil
}
