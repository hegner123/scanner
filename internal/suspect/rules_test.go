package suspect

import (
	"testing"

	"scanner/internal/network"
	"scanner/internal/signing"
)

func TestCheckSigning(t *testing.T) {
	tests := []struct {
		name   string
		status signing.Status
		want   []Flag
	}{
		{"signed", signing.StatusSigned, nil},
		{"unsigned", signing.StatusUnsigned, []Flag{FlagUnsigned}},
		{"invalid", signing.StatusInvalid, []Flag{FlagInvalidSignature}},
		{"not-found", signing.StatusNotFound, nil},
		{"timeout", signing.StatusTimeout, nil},
		{"skipped", signing.StatusSkipped, nil},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			got := checkSigning(tt.status, false)
			if !flagsEqual(got, tt.want) {
				t.Errorf("got %v, want %v", got, tt.want)
			}
		})
	}
}

func TestCheckPath(t *testing.T) {
	tests := []struct {
		name string
		path string
		want []Flag
	}{
		{"empty path", "", []Flag{FlagNoExecutablePath}},
		{"normal path", "/bin/ls", nil},
		{"hidden component", "/Users/admin/.malware/agent", []Flag{FlagDeletedBinary, FlagHiddenExecutable}},
		{"tmp location", "/tmp/evil", []Flag{FlagDeletedBinary, FlagTempLocation}},
		{"var tmp", "/var/tmp/payload", []Flag{FlagDeletedBinary, FlagTempLocation}},
		{"private tmp", "/private/tmp/backdoor", []Flag{FlagDeletedBinary, FlagTempLocation}},
		{"nonexistent binary", "/nonexistent/path/to/binary", []Flag{FlagDeletedBinary}},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			got := checkPath(tt.path)
			if !flagsEqual(got, tt.want) {
				t.Errorf("got %v, want %v", got, tt.want)
			}
		})
	}
}

func TestCheckConnections(t *testing.T) {
	tests := []struct {
		name  string
		conns []network.Connection
		want  []Flag
	}{
		{
			name:  "no connections",
			conns: nil,
			want:  nil,
		},
		{
			name: "standard port 443",
			conns: []network.Connection{
				{Remote: "93.184.216.34:443", State: "ESTABLISHED"},
			},
			want: nil,
		},
		{
			name: "non-standard port 4444",
			conns: []network.Connection{
				{Remote: "10.0.0.1:4444", State: "ESTABLISHED"},
			},
			want: []Flag{FlagNonStandardPort},
		},
		{
			name: "listen socket on non-standard port is not flagged",
			conns: []network.Connection{
				{Local: "*:9999", State: "LISTEN"},
			},
			want: nil,
		},
		{
			name: "UDP has no state, not flagged",
			conns: []network.Connection{
				{Local: "*:5353", Protocol: "UDP", State: ""},
			},
			want: nil,
		},
		{
			name: "standard port 22",
			conns: []network.Connection{
				{Remote: "192.168.1.1:22", State: "ESTABLISHED"},
			},
			want: nil,
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			got := checkConnections(tt.conns)
			if !flagsEqual(got, tt.want) {
				t.Errorf("got %v, want %v", got, tt.want)
			}
		})
	}
}

func TestExtractPort(t *testing.T) {
	tests := []struct {
		addr string
		want int
	}{
		{"93.184.216.34:443", 443},
		{"[::1]:8080", 8080},
		{"*:22", 22},
		{"", 0},
		{"no-colon", 0},
	}

	for _, tt := range tests {
		t.Run(tt.addr, func(t *testing.T) {
			got := extractPort(tt.addr)
			if got != tt.want {
				t.Errorf("extractPort(%q) = %d, want %d", tt.addr, got, tt.want)
			}
		})
	}
}

func TestEvaluate(t *testing.T) {
	// Combine multiple flags
	flags := Evaluate(
		"/tmp/.hidden/payload",
		signing.StatusUnsigned,
		[]network.Connection{
			{Remote: "10.0.0.1:4444", State: "ESTABLISHED"},
		},
		nil,
	)

	expected := map[Flag]bool{
		FlagUnsigned:         true,
		FlagHiddenExecutable: true,
		FlagTempLocation:     true,
		FlagDeletedBinary:    true, // /tmp/.hidden/payload does not exist
		FlagNonStandardPort:  true,
	}

	for _, f := range flags {
		if !expected[f] {
			t.Errorf("unexpected flag: %s", f)
		}
		delete(expected, f)
	}

	for f := range expected {
		t.Errorf("missing expected flag: %s", f)
	}
}

func TestCheckSigningAllowed(t *testing.T) {
	// Allowed suppresses unsigned
	got := checkSigning(signing.StatusUnsigned, true)
	if len(got) != 0 {
		t.Errorf("expected no flags for allowed unsigned, got %v", got)
	}

	// Allowed does NOT suppress invalid signature
	got = checkSigning(signing.StatusInvalid, true)
	if !flagsEqual(got, []Flag{FlagInvalidSignature}) {
		t.Errorf("expected FlagInvalidSignature for allowed invalid, got %v", got)
	}
}

func TestEvaluateAllowed(t *testing.T) {
	allowed := map[string]bool{"/usr/local/bin/repfor": true}

	// Allowed path: unsigned flag suppressed
	flags := Evaluate("/usr/local/bin/repfor", signing.StatusUnsigned, nil, allowed)
	for _, f := range flags {
		if f == FlagUnsigned {
			t.Error("FlagUnsigned should be suppressed for allowed path")
		}
	}

	// Non-allowed path: unsigned flag present
	flags = Evaluate("/usr/local/bin/unknown", signing.StatusUnsigned, nil, allowed)
	found := false
	for _, f := range flags {
		if f == FlagUnsigned {
			found = true
		}
	}
	if !found {
		t.Error("FlagUnsigned should be present for non-allowed path")
	}
}

func flagsEqual(a, b []Flag) bool {
	if len(a) == 0 && len(b) == 0 {
		return true
	}
	if len(a) != len(b) {
		return false
	}
	for i := range a {
		if a[i] != b[i] {
			return false
		}
	}
	return true
}
