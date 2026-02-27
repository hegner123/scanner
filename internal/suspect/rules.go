package suspect

import (
	"os"
	"strconv"
	"strings"

	"scanner/internal/network"
	"scanner/internal/signing"
)

// standardPorts is the set of ports that are not flagged as suspicious.
// Intentionally conservative: DNS-over-TLS (853), HTTP-alt (8080) omitted.
var standardPorts = map[int]struct{}{
	22:   {}, // SSH
	53:   {}, // DNS
	80:   {}, // HTTP
	123:  {}, // NTP
	443:  {}, // HTTPS
	993:  {}, // IMAPS
	5353: {}, // mDNS
	8443: {}, // HTTPS-alt
}

// Evaluate applies all suspicion rules to a process and returns matching flags.
// If allowed[path] is true, the unsigned flag is suppressed (invalid signature is never suppressed).
func Evaluate(path string, sigStatus signing.Status, conns []network.Connection, allowed map[string]bool) []Flag {
	var flags []Flag

	flags = append(flags, checkSigning(sigStatus, allowed[path])...)
	flags = append(flags, checkPath(path)...)
	flags = append(flags, checkConnections(conns)...)

	return flags
}

func checkSigning(s signing.Status, isAllowed bool) []Flag {
	switch s {
	case signing.StatusUnsigned:
		if isAllowed {
			return nil
		}
		return []Flag{FlagUnsigned}
	case signing.StatusInvalid:
		return []Flag{FlagInvalidSignature}
	default:
		return nil
	}
}

func checkPath(path string) []Flag {
	var flags []Flag

	if path == "" {
		flags = append(flags, FlagNoExecutablePath)
		return flags
	}

	// Check if binary still exists on disk
	if _, err := os.Stat(path); os.IsNotExist(err) {
		flags = append(flags, FlagDeletedBinary)
	}

	// Hidden executable: path contains a dotfile component
	parts := strings.Split(path, "/")
	for _, part := range parts {
		if strings.HasPrefix(part, ".") && part != "." && part != ".." {
			flags = append(flags, FlagHiddenExecutable)
			break
		}
	}

	// Temp location
	lowerPath := strings.ToLower(path)
	if strings.HasPrefix(lowerPath, "/tmp/") ||
		strings.HasPrefix(lowerPath, "/var/tmp/") ||
		strings.HasPrefix(lowerPath, "/private/tmp/") {
		flags = append(flags, FlagTempLocation)
	}

	return flags
}

func checkConnections(conns []network.Connection) []Flag {
	for _, c := range conns {
		// Only check ESTABLISHED connections, not LISTEN sockets
		if !strings.EqualFold(c.State, "ESTABLISHED") {
			continue
		}

		// Check remote endpoint port
		port := extractPort(c.Remote)
		if port > 0 {
			if _, ok := standardPorts[port]; !ok {
				return []Flag{FlagNonStandardPort}
			}
		}
	}
	return nil
}

// extractPort returns the port from an address like "1.2.3.4:443" or "[::1]:443".
func extractPort(addr string) int {
	if addr == "" {
		return 0
	}
	idx := strings.LastIndex(addr, ":")
	if idx == -1 {
		return 0
	}
	p, err := strconv.Atoi(addr[idx+1:])
	if err != nil {
		return 0
	}
	return p
}
