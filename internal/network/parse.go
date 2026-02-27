package network

import (
	"bufio"
	"bytes"
	"strconv"
	"strings"
)

// parseLSOF parses lsof -F pcLPntT output using a state machine.
//
// Field hierarchy:
//
//	'p' starts a process record (process-level fields: c, L)
//	'f' starts a file-descriptor record (fd-level fields: t, P, n, T)
//	'f' records are emitted implicitly even when not in the flag set
//	'T' appears multiple times per fd (TST=, TQR=, TQS=)
//	'n' format varies: LISTEN = "*:port", ESTABLISHED = "local->remote"
//	UDP connections have no state field
func parseLSOF(data []byte) ([]Connection, error) {
	var connections []Connection

	// Process-level state
	var pid int
	var command string
	var user string

	// FD-level state
	var proto string
	var name string
	var state string
	var fdType string
	inFD := false

	flushFD := func() {
		if !inFD || name == "" {
			return
		}
		// Only include IPv4/IPv6 network connections
		if fdType != "IPv4" && fdType != "IPv6" {
			return
		}

		local, remote := parseNameField(name)
		conn := Connection{
			PID:      pid,
			Command:  command,
			User:     user,
			Protocol: proto,
			Local:    local,
			Remote:   remote,
			State:    state,
		}
		connections = append(connections, conn)
	}

	resetFD := func() {
		proto = ""
		name = ""
		state = ""
		fdType = ""
		inFD = false
	}

	scanner := bufio.NewScanner(bytes.NewReader(data))
	for scanner.Scan() {
		line := scanner.Text()
		if len(line) == 0 {
			continue
		}

		key := line[0]
		val := line[1:]

		switch key {
		case 'p':
			// New process: flush any pending FD, reset process state
			flushFD()
			resetFD()
			pid, _ = strconv.Atoi(val)
			command = ""
			user = ""

		case 'c':
			command = val

		case 'L':
			user = val

		case 'f':
			// New file descriptor: flush previous FD
			flushFD()
			resetFD()
			inFD = true

		case 't':
			fdType = val

		case 'P':
			proto = val

		case 'n':
			name = val

		case 'T':
			// T appears multiple times (TST=LISTEN, TQR=0, TQS=0)
			if strings.HasPrefix(val, "ST=") {
				state = val[3:]
			}
		}
	}

	// Flush last pending FD
	flushFD()

	return connections, scanner.Err()
}

// parseNameField splits the lsof 'n' field into local and remote addresses.
// LISTEN format: "*:port" or "127.0.0.1:port"
// ESTABLISHED format: "local->remote"
func parseNameField(name string) (local, remote string) {
	if idx := strings.Index(name, "->"); idx != -1 {
		return name[:idx], name[idx+2:]
	}
	return name, ""
}
