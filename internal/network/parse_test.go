package network

import (
	"testing"
)

func TestParseLSOF(t *testing.T) {
	// Simulated lsof -F pcLPntT output
	input := `p123
cchrome
Ladmin
f4
tIPv4
PTCP
n192.168.1.10:54321->93.184.216.34:443
TST=ESTABLISHED
TQR=0
TQS=0
f5
tIPv4
PTCP
n*:8080
TST=LISTEN
p456
ccurl
Lroot
f3
tIPv6
PTCP
n[::1]:54322->142.250.80.46:80
TST=ESTABLISHED
TQR=0
TQS=0
`

	conns, err := parseLSOF([]byte(input))
	if err != nil {
		t.Fatalf("parseLSOF: %v", err)
	}

	if len(conns) != 3 {
		t.Fatalf("expected 3 connections, got %d", len(conns))
	}

	// First connection: ESTABLISHED TCP
	c := conns[0]
	if c.PID != 123 {
		t.Errorf("conn[0].PID = %d, want 123", c.PID)
	}
	if c.Command != "chrome" {
		t.Errorf("conn[0].Command = %q, want chrome", c.Command)
	}
	if c.User != "admin" {
		t.Errorf("conn[0].User = %q, want admin", c.User)
	}
	if c.Protocol != "TCP" {
		t.Errorf("conn[0].Protocol = %q, want TCP", c.Protocol)
	}
	if c.Local != "192.168.1.10:54321" {
		t.Errorf("conn[0].Local = %q", c.Local)
	}
	if c.Remote != "93.184.216.34:443" {
		t.Errorf("conn[0].Remote = %q", c.Remote)
	}
	if c.State != "ESTABLISHED" {
		t.Errorf("conn[0].State = %q, want ESTABLISHED", c.State)
	}

	// Second connection: LISTEN socket
	c = conns[1]
	if c.Local != "*:8080" {
		t.Errorf("conn[1].Local = %q, want *:8080", c.Local)
	}
	if c.Remote != "" {
		t.Errorf("conn[1].Remote = %q, want empty", c.Remote)
	}
	if c.State != "LISTEN" {
		t.Errorf("conn[1].State = %q, want LISTEN", c.State)
	}

	// Third connection: IPv6 ESTABLISHED
	c = conns[2]
	if c.PID != 456 {
		t.Errorf("conn[2].PID = %d, want 456", c.PID)
	}
	if c.Command != "curl" {
		t.Errorf("conn[2].Command = %q, want curl", c.Command)
	}
	if c.Local != "[::1]:54322" {
		t.Errorf("conn[2].Local = %q", c.Local)
	}
	if c.Remote != "142.250.80.46:80" {
		t.Errorf("conn[2].Remote = %q", c.Remote)
	}
}

func TestParseLSOF_UDP(t *testing.T) {
	// UDP connections have no state field
	input := `p789
cmDNSResponder
Lroot
f6
tIPv4
PUDP
n*:5353
`
	conns, err := parseLSOF([]byte(input))
	if err != nil {
		t.Fatalf("parseLSOF: %v", err)
	}

	if len(conns) != 1 {
		t.Fatalf("expected 1 connection, got %d", len(conns))
	}

	c := conns[0]
	if c.Protocol != "UDP" {
		t.Errorf("Protocol = %q, want UDP", c.Protocol)
	}
	if c.State != "" {
		t.Errorf("State = %q, want empty (UDP has no state)", c.State)
	}
}

func TestParseLSOF_NonNetwork(t *testing.T) {
	// Non-network file descriptors should be filtered out
	input := `p100
ctest
Lroot
f0
tREG
n/dev/null
`
	conns, err := parseLSOF([]byte(input))
	if err != nil {
		t.Fatalf("parseLSOF: %v", err)
	}

	if len(conns) != 0 {
		t.Fatalf("expected 0 connections (non-network filtered), got %d", len(conns))
	}
}

func TestParseNameField(t *testing.T) {
	tests := []struct {
		name       string
		input      string
		wantLocal  string
		wantRemote string
	}{
		{
			name:       "established",
			input:      "192.168.1.1:12345->93.184.216.34:443",
			wantLocal:  "192.168.1.1:12345",
			wantRemote: "93.184.216.34:443",
		},
		{
			name:       "listen wildcard",
			input:      "*:8080",
			wantLocal:  "*:8080",
			wantRemote: "",
		},
		{
			name:       "listen localhost",
			input:      "127.0.0.1:3000",
			wantLocal:  "127.0.0.1:3000",
			wantRemote: "",
		},
		{
			name:       "ipv6 established",
			input:      "[::1]:54321->142.250.80.46:443",
			wantLocal:  "[::1]:54321",
			wantRemote: "142.250.80.46:443",
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			local, remote := parseNameField(tt.input)
			if local != tt.wantLocal {
				t.Errorf("local = %q, want %q", local, tt.wantLocal)
			}
			if remote != tt.wantRemote {
				t.Errorf("remote = %q, want %q", remote, tt.wantRemote)
			}
		})
	}
}
