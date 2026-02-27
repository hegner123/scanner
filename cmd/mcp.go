package cmd

import (
	"context"
	"encoding/json"
	"fmt"
	"net"
	"path/filepath"
	"sort"
	"strings"
	"syscall"

	"scanner/internal/allowlist"
	"scanner/internal/network"
	"scanner/internal/process"
	"scanner/internal/suspect"

	"github.com/mark3labs/mcp-go/mcp"
	"github.com/mark3labs/mcp-go/server"
	"github.com/spf13/cobra"
)

var mcpCmd = &cobra.Command{
	Use:   "mcp",
	Short: "Start MCP stdio server",
	Long:  "Start a Model Context Protocol server over stdio. Exposes scanner capabilities as MCP tools for use by Claude Code and other MCP clients.",
	RunE: func(cmd *cobra.Command, args []string) error {
		srv := server.NewMCPServer("scanner", version)

		srv.AddTool(scanProcessesTool(), handleScanProcesses)
		srv.AddTool(scanNetworkTool(), handleScanNetwork)
		srv.AddTool(scanFullTool(), handleScanFull)
		srv.AddTool(scanKillTool(), handleScanKill)
		srv.AddTool(scanAllowAddTool(), handleScanAllowAdd)
		srv.AddTool(scanAllowListTool(), handleScanAllowList)
		srv.AddTool(scanAllowRemoveTool(), handleScanAllowRemove)

		return server.ServeStdio(srv)
	},
}

func init() {
	rootCmd.AddCommand(mcpCmd)
}

// Tool definitions

func scanProcessesTool() mcp.Tool {
	return mcp.NewTool("scan_processes",
		mcp.WithDescription("List running processes. Returns a summary by default; pass detailed=true for full list."),
		mcp.WithBoolean("detailed", mcp.Description("Return full process list as JSON instead of summary")),
	)
}

func scanNetworkTool() mcp.Tool {
	return mcp.NewTool("scan_network",
		mcp.WithDescription("List network connections. Returns a summary with external connections highlighted by default; pass detailed=true for full list."),
		mcp.WithBoolean("detailed", mcp.Description("Return full connection list as JSON instead of summary")),
	)
}

func scanKillTool() mcp.Tool {
	return mcp.NewTool("scan_kill",
		mcp.WithDescription("Kill a process by PID. Sends SIGTERM by default, SIGKILL with force option."),
		mcp.WithNumber("pid", mcp.Required(), mcp.Description("Process ID to kill")),
		mcp.WithBoolean("force", mcp.Description("Send SIGKILL instead of SIGTERM")),
	)
}

func scanFullTool() mcp.Tool {
	return mcp.NewTool("scan_full",
		mcp.WithDescription("Run this first. Full security analysis with risk assessment and plain-language explanations. Returns only suspicious findings by default."),
		mcp.WithBoolean("all", mcp.Description("Include all processes, not just flagged ones")),
	)
}

func scanAllowAddTool() mcp.Tool {
	return mcp.NewTool("scan_allow_add",
		mcp.WithDescription("Add a binary path to the local allowlist. Allowed binaries skip the unsigned flag during scans."),
		mcp.WithString("path", mcp.Required(), mcp.Description("Absolute path to the binary")),
		mcp.WithString("name", mcp.Description("Display name (defaults to basename of path)")),
		mcp.WithString("note", mcp.Description("Optional note about why this binary is allowed")),
	)
}

func scanAllowListTool() mcp.Tool {
	return mcp.NewTool("scan_allow_list",
		mcp.WithDescription("List all allowlisted binary paths."),
	)
}

func scanAllowRemoveTool() mcp.Tool {
	return mcp.NewTool("scan_allow_remove",
		mcp.WithDescription("Remove a binary path from the local allowlist."),
		mcp.WithString("path", mcp.Required(), mcp.Description("Absolute path to remove")),
	)
}

// Flag explanations

var flagExplanations = map[suspect.Flag]string{
	suspect.FlagUnsigned:         "Binary has no Apple code signature. Legitimate apps are almost always signed.",
	suspect.FlagInvalidSignature: "Code signature is present but fails verification. May indicate tampering.",
	suspect.FlagHiddenExecutable: "Binary path contains a dotfile directory (hidden from Finder/ls).",
	suspect.FlagTempLocation:     "Running from /tmp or /var/tmp. Malware often stages here to avoid persistence.",
	suspect.FlagNonStandardPort:  "ESTABLISHED connection to a port not in the standard set (22,53,80,123,443,993,5353,8443).",
	suspect.FlagDeletedBinary:    "Executable file no longer exists on disk. The process is running from memory.",
	suspect.FlagNoExecutablePath: "No executable path available. Typical of kernel threads.",
}

// Severity levels

type severity int

const (
	severityLow severity = iota
	severityMedium
	severityHigh
)

func (s severity) String() string {
	switch s {
	case severityHigh:
		return "HIGH"
	case severityMedium:
		return "MEDIUM"
	default:
		return "LOW"
	}
}

func classifySeverity(flags []suspect.Flag) severity {
	flagSet := make(map[suspect.Flag]bool, len(flags))
	for _, f := range flags {
		flagSet[f] = true
	}

	// HIGH: invalid signature always
	if flagSet[suspect.FlagInvalidSignature] {
		return severityHigh
	}

	// HIGH: unsigned AND (temp-location OR hidden-executable OR non-standard-port)
	if flagSet[suspect.FlagUnsigned] {
		if flagSet[suspect.FlagTempLocation] || flagSet[suspect.FlagHiddenExecutable] || flagSet[suspect.FlagNonStandardPort] {
			return severityHigh
		}
	}

	// MEDIUM: unsigned alone, or non-standard-port alone
	if flagSet[suspect.FlagUnsigned] || flagSet[suspect.FlagNonStandardPort] {
		return severityMedium
	}

	// LOW: deleted-binary, no-executable-path, or anything else
	return severityLow
}

func generateWhyExplanation(sev severity, flags []suspect.Flag, conns []network.Connection) string {
	flagSet := make(map[suspect.Flag]bool, len(flags))
	for _, f := range flags {
		flagSet[f] = true
	}

	switch sev {
	case severityHigh:
		if flagSet[suspect.FlagInvalidSignature] {
			return "Code signature fails verification. This binary may have been tampered with after signing."
		}
		parts := []string{"Unsigned binary"}
		if flagSet[suspect.FlagTempLocation] {
			parts = append(parts, "running from a temp directory")
		}
		if flagSet[suspect.FlagHiddenExecutable] {
			parts = append(parts, "in a hidden directory")
		}
		if flagSet[suspect.FlagNonStandardPort] {
			parts = append(parts, "with a connection to a non-standard port")
		}
		return strings.Join(parts, " ") + ". Classic malware pattern."

	case severityMedium:
		if flagSet[suspect.FlagUnsigned] {
			hasConns := false
			for _, c := range conns {
				if strings.EqualFold(c.State, "ESTABLISHED") {
					hasConns = true
					break
				}
			}
			if hasConns {
				return "Unsigned binary with active network connections. Verify this is expected."
			}
			return "Unsigned binary. May be a legitimate developer tool or custom build."
		}
		if flagSet[suspect.FlagNonStandardPort] {
			return "Connection on non-standard port. Likely a dev server or custom service — verify if expected."
		}
		return "Minor anomaly detected. Likely benign but worth noting."

	default:
		if flagSet[suspect.FlagDeletedBinary] {
			return "Binary deleted from disk while still running. Often happens after updates."
		}
		if flagSet[suspect.FlagNoExecutablePath] {
			return "No executable path — typical of kernel threads. Almost certainly benign."
		}
		return "Minor anomaly. Likely benign."
	}
}

// Handlers

func handleScanProcesses(ctx context.Context, req mcp.CallToolRequest) (*mcp.CallToolResult, error) {
	procs, err := process.Collect(ctx)
	if err != nil {
		return mcp.NewToolResultError(fmt.Sprintf("process collection failed: %v", err)), nil
	}

	args := req.GetArguments()
	if detailed, ok := args["detailed"].(bool); ok && detailed {
		data, err := json.Marshal(procs)
		if err != nil {
			return nil, fmt.Errorf("marshal processes: %w", err)
		}
		return mcp.NewToolResultText(string(data)), nil
	}

	// Summary mode
	var b strings.Builder

	// Group by user
	byUser := make(map[string]int)
	for _, p := range procs {
		byUser[p.User]++
	}

	b.WriteString(fmt.Sprintf("PROCESS SUMMARY (%d total)\n\n", len(procs)))

	// Sort users by count descending
	type userCount struct {
		user  string
		count int
	}
	users := make([]userCount, 0, len(byUser))
	for u, c := range byUser {
		users = append(users, userCount{u, c})
	}
	sort.Slice(users, func(i, j int) bool { return users[i].count > users[j].count })

	b.WriteString("By user:\n")
	for _, u := range users {
		b.WriteString(fmt.Sprintf("  %-16s %d\n", u.user, u.count))
	}

	// Find processes with unusual paths
	var unusual []process.ProcessInfo
	for _, p := range procs {
		if p.Path == "" {
			continue
		}
		if isStandardPath(p.Path) {
			continue
		}
		unusual = append(unusual, p)
	}

	if len(unusual) > 0 {
		b.WriteString(fmt.Sprintf("\nNON-STANDARD PATHS (%d)\n", len(unusual)))
		b.WriteString("(Processes not in /usr, /System, /Applications, /sbin, /Library)\n\n")
		for _, p := range unusual {
			b.WriteString(fmt.Sprintf("  PID %-8d %-20s %s\n", p.PID, p.Name, p.Path))
		}
	} else {
		b.WriteString("\nAll processes running from standard locations.\n")
	}

	return mcp.NewToolResultText(b.String()), nil
}

func handleScanNetwork(ctx context.Context, req mcp.CallToolRequest) (*mcp.CallToolResult, error) {
	conns, err := network.Collect(ctx)
	if err != nil {
		return mcp.NewToolResultError(fmt.Sprintf("network collection failed: %v", err)), nil
	}

	args := req.GetArguments()
	if detailed, ok := args["detailed"].(bool); ok && detailed {
		data, err := json.Marshal(conns)
		if err != nil {
			return nil, fmt.Errorf("marshal connections: %w", err)
		}
		return mcp.NewToolResultText(string(data)), nil
	}

	// Summary mode
	var b strings.Builder

	// Count by state
	byState := make(map[string]int)
	for _, c := range conns {
		state := c.State
		if state == "" {
			state = "(none)"
		}
		byState[state]++
	}

	b.WriteString(fmt.Sprintf("NETWORK SUMMARY (%d connections)\n\n", len(conns)))
	b.WriteString("By state:\n")
	for _, state := range sortedKeys(byState) {
		b.WriteString(fmt.Sprintf("  %-16s %d\n", state, byState[state]))
	}

	// Group by process
	type procConns struct {
		name  string
		count int
	}
	byProc := make(map[string]*procConns)
	for _, c := range conns {
		key := fmt.Sprintf("%d", c.PID)
		if pc, ok := byProc[key]; ok {
			pc.count++
		} else {
			byProc[key] = &procConns{name: c.Command, count: 1}
		}
	}

	type procEntry struct {
		pid   string
		name  string
		count int
	}
	procList := make([]procEntry, 0, len(byProc))
	for pid, pc := range byProc {
		procList = append(procList, procEntry{pid, pc.name, pc.count})
	}
	sort.Slice(procList, func(i, j int) bool { return procList[i].count > procList[j].count })

	b.WriteString(fmt.Sprintf("\nBy process (top 15):\n"))
	limit := 15
	if len(procList) < limit {
		limit = len(procList)
	}
	for _, pe := range procList[:limit] {
		b.WriteString(fmt.Sprintf("  PID %-8s %-20s %d connections\n", pe.pid, pe.name, pe.count))
	}
	if len(procList) > 15 {
		b.WriteString(fmt.Sprintf("  ... and %d more processes\n", len(procList)-15))
	}

	// Highlight external ESTABLISHED connections
	var external []network.Connection
	for _, c := range conns {
		if !strings.EqualFold(c.State, "ESTABLISHED") {
			continue
		}
		if isExternalAddr(c.Remote) {
			external = append(external, c)
		}
	}

	if len(external) > 0 {
		b.WriteString(fmt.Sprintf("\nEXTERNAL CONNECTIONS (%d ESTABLISHED to non-local IPs)\n\n", len(external)))
		for _, c := range external {
			b.WriteString(fmt.Sprintf("  PID %-8d %-16s %s -> %s\n", c.PID, c.Command, c.Local, c.Remote))
		}
	} else {
		b.WriteString("\nNo ESTABLISHED connections to external IPs.\n")
	}

	return mcp.NewToolResultText(b.String()), nil
}

func handleScanFull(ctx context.Context, req mcp.CallToolRequest) (*mcp.CallToolResult, error) {
	var logf func(string, ...any)
	if verbose {
		logf = func(format string, args ...any) {
			logVerbose(format, args...)
		}
	}

	// Load allowlist
	var allowedPaths map[string]bool
	var allowedCount int
	store, err := allowlist.Open(allowlistDBPath())
	if err == nil {
		allowedPaths = store.AllowedPaths()
		allowedCount = len(allowedPaths)
		store.Close()
	}

	s := suspect.NewScanner(logf, allowedPaths)
	results, err := s.Scan(ctx)
	if err != nil {
		return mcp.NewToolResultError(fmt.Sprintf("scan failed: %v", err)), nil
	}

	args := req.GetArguments()
	showAll := false
	if all, ok := args["all"].(bool); ok && all {
		showAll = true
	}

	// Separate flagged from clean
	var flagged []suspect.ScanResult
	for _, r := range results {
		if len(r.Flags) > 0 {
			flagged = append(flagged, r)
		}
	}

	// Sort flagged by severity (HIGH first)
	sort.Slice(flagged, func(i, j int) bool {
		return classifySeverity(flagged[i].Flags) > classifySeverity(flagged[j].Flags)
	})

	var b strings.Builder

	b.WriteString("SCAN SUMMARY\n")
	b.WriteString(fmt.Sprintf("Processes scanned: %d\n", len(results)))
	b.WriteString(fmt.Sprintf("Flagged: %d\n", len(flagged)))
	b.WriteString(fmt.Sprintf("Clean: %d\n", len(results)-len(flagged)))
	if allowedCount > 0 {
		b.WriteString(fmt.Sprintf("Allowed: %d\n", allowedCount))
	}

	if len(flagged) > 0 {
		b.WriteString(fmt.Sprintf("\nFLAGGED PROCESSES (%d)\n", len(flagged)))

		for _, r := range flagged {
			sev := classifySeverity(r.Flags)
			b.WriteString(fmt.Sprintf("\n[%s] PID %d — %q (user: %s)\n", sev, r.PID, r.Name, r.User))
			b.WriteString(fmt.Sprintf("  Path: %s\n", displayPath(r.Path)))
			b.WriteString(fmt.Sprintf("  Signing: %s\n", r.Signing))

			flagStrs := make([]string, len(r.Flags))
			for i, f := range r.Flags {
				flagStrs[i] = string(f)
			}
			b.WriteString(fmt.Sprintf("  Flags: %s\n", strings.Join(flagStrs, ", ")))

			// Show connections
			var established []network.Connection
			for _, c := range r.Connections {
				if strings.EqualFold(c.State, "ESTABLISHED") {
					established = append(established, c)
				}
			}
			if len(established) > 0 {
				b.WriteString(fmt.Sprintf("  Connections: %d ESTABLISHED\n", len(established)))
				for _, c := range established {
					b.WriteString(fmt.Sprintf("    %s -> %s\n", c.Local, c.Remote))
				}
			} else if len(r.Connections) > 0 {
				b.WriteString(fmt.Sprintf("  Connections: %d (no ESTABLISHED)\n", len(r.Connections)))
			}

			b.WriteString(fmt.Sprintf("  Why: %s\n", generateWhyExplanation(sev, r.Flags, r.Connections)))

			// Flag detail
			for _, f := range r.Flags {
				if explanation, ok := flagExplanations[f]; ok {
					b.WriteString(fmt.Sprintf("    %s: %s\n", f, explanation))
				}
			}
		}
	} else {
		b.WriteString("\nNo suspicious processes found. System looks clean.\n")
	}

	if showAll && len(results)-len(flagged) > 0 {
		b.WriteString(fmt.Sprintf("\nCLEAN PROCESSES (%d)\n\n", len(results)-len(flagged)))
		for _, r := range results {
			if len(r.Flags) > 0 {
				continue
			}
			tag := ""
			if allowedPaths[r.Path] {
				tag = " [ALLOWED]"
			}
			b.WriteString(fmt.Sprintf("  PID %-8d %-20s %s%s\n", r.PID, r.Name, displayPath(r.Path), tag))
		}
	}

	return mcp.NewToolResultText(b.String()), nil
}

func handleScanKill(ctx context.Context, req mcp.CallToolRequest) (*mcp.CallToolResult, error) {
	args := req.GetArguments()

	pidFloat, ok := args["pid"].(float64)
	if !ok {
		return mcp.NewToolResultError("pid is required"), nil
	}
	pid := int(pidFloat)

	if pid <= 1 {
		return mcp.NewToolResultError(fmt.Sprintf("refusing to kill PID %d", pid)), nil
	}

	sig := syscall.SIGTERM
	if force, ok := args["force"].(bool); ok && force {
		sig = syscall.SIGKILL
	}

	if err := syscall.Kill(pid, sig); err != nil {
		return mcp.NewToolResultError(fmt.Sprintf("kill PID %d: %v", pid, err)), nil
	}

	return mcp.NewToolResultText(fmt.Sprintf("sent %s to PID %d", sig, pid)), nil
}

func handleScanAllowAdd(ctx context.Context, req mcp.CallToolRequest) (*mcp.CallToolResult, error) {
	args := req.GetArguments()

	path, ok := args["path"].(string)
	if !ok || path == "" {
		return mcp.NewToolResultError("path is required"), nil
	}

	name, _ := args["name"].(string)
	if name == "" {
		name = filepath.Base(path)
	}
	note, _ := args["note"].(string)

	store, cleanup, err := openAllowlist()
	if err != nil {
		return mcp.NewToolResultError(fmt.Sprintf("open allowlist: %v", err)), nil
	}
	defer cleanup()

	if err := store.Add(path, name, note); err != nil {
		return mcp.NewToolResultError(fmt.Sprintf("add to allowlist: %v", err)), nil
	}

	return mcp.NewToolResultText(fmt.Sprintf("allowed: %s (%s)", path, name)), nil
}

func handleScanAllowList(ctx context.Context, req mcp.CallToolRequest) (*mcp.CallToolResult, error) {
	store, cleanup, err := openAllowlist()
	if err != nil {
		return mcp.NewToolResultError(fmt.Sprintf("open allowlist: %v", err)), nil
	}
	defer cleanup()

	entries, err := store.List()
	if err != nil {
		return mcp.NewToolResultError(fmt.Sprintf("list allowlist: %v", err)), nil
	}

	return mcp.NewToolResultText(formatAllowlistTable(entries)), nil
}

func handleScanAllowRemove(ctx context.Context, req mcp.CallToolRequest) (*mcp.CallToolResult, error) {
	args := req.GetArguments()

	path, ok := args["path"].(string)
	if !ok || path == "" {
		return mcp.NewToolResultError("path is required"), nil
	}

	store, cleanup, err := openAllowlist()
	if err != nil {
		return mcp.NewToolResultError(fmt.Sprintf("open allowlist: %v", err)), nil
	}
	defer cleanup()

	if !store.Contains(path) {
		return mcp.NewToolResultError(fmt.Sprintf("not in allowlist: %s", path)), nil
	}

	if err := store.Remove(path); err != nil {
		return mcp.NewToolResultError(fmt.Sprintf("remove from allowlist: %v", err)), nil
	}

	return mcp.NewToolResultText(fmt.Sprintf("removed: %s", path)), nil
}

// Helpers

func isStandardPath(path string) bool {
	prefixes := []string{
		"/usr/",
		"/System/",
		"/Applications/",
		"/sbin/",
		"/Library/",
	}
	for _, p := range prefixes {
		if strings.HasPrefix(path, p) {
			return true
		}
	}
	return false
}

func isExternalAddr(addr string) bool {
	if addr == "" || addr == "*:*" {
		return false
	}

	host, _, err := net.SplitHostPort(addr)
	if err != nil {
		return false
	}

	ip := net.ParseIP(host)
	if ip == nil {
		return false
	}

	if ip.IsLoopback() || ip.IsLinkLocalUnicast() || ip.IsLinkLocalMulticast() {
		return false
	}

	// Check RFC 1918 private ranges
	privateRanges := []string{
		"10.0.0.0/8",
		"172.16.0.0/12",
		"192.168.0.0/16",
		"fc00::/7",
	}
	for _, cidr := range privateRanges {
		_, subnet, err := net.ParseCIDR(cidr)
		if err != nil {
			continue
		}
		if subnet.Contains(ip) {
			return false
		}
	}

	return true
}

func displayPath(path string) string {
	if path == "" {
		return "(none)"
	}
	return path
}

func sortedKeys(m map[string]int) []string {
	keys := make([]string, 0, len(m))
	for k := range m {
		keys = append(keys, k)
	}
	sort.Strings(keys)
	return keys
}
