package process

import (
	"testing"
)

func TestParsePSLine(t *testing.T) {
	tests := []struct {
		name    string
		line    string
		want    ProcessInfo
		wantErr bool
	}{
		{
			name: "simple path",
			line: "1234 5678 501 admin /usr/bin/curl",
			want: ProcessInfo{PID: 1234, PPID: 5678, UID: 501, User: "admin", Name: "curl", Path: "/usr/bin/curl"},
		},
		{
			name: "path with spaces",
			line: "456 1 0 root /Library/Application Support/com.example/daemon",
			want: ProcessInfo{PID: 456, PPID: 1, UID: 0, User: "root", Name: "daemon", Path: "/Library/Application Support/com.example/daemon"},
		},
		{
			name: "path with multiple spaces",
			line: "789 1 501 user /Users/user/My Apps/Some App/binary",
			want: ProcessInfo{PID: 789, PPID: 1, UID: 501, User: "user", Name: "binary", Path: "/Users/user/My Apps/Some App/binary"},
		},
		{
			name: "no path (only 4 fields)",
			line: "100 1 0 root",
			want: ProcessInfo{PID: 100, PPID: 1, UID: 0, User: "root", Name: "", Path: ""},
		},
		{
			name:    "too few fields",
			line:    "100 1 0",
			wantErr: true,
		},
		{
			name:    "non-numeric pid",
			line:    "abc 1 0 root /usr/bin/test",
			wantErr: true,
		},
		{
			name: "login shell dash prefix",
			line: "999 1 501 home -/bin/zsh",
			want: ProcessInfo{PID: 999, PPID: 1, UID: 501, User: "home", Name: "zsh", Path: "/bin/zsh"},
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			got, err := parsePSLine(tt.line)
			if tt.wantErr {
				if err == nil {
					t.Fatal("expected error, got nil")
				}
				return
			}
			if err != nil {
				t.Fatalf("unexpected error: %v", err)
			}
			if got != tt.want {
				t.Errorf("got %+v, want %+v", got, tt.want)
			}
		})
	}
}

func TestParsePS(t *testing.T) {
	input := `    1     0     0 root         /sbin/launchd
  456     1     0 root         /Library/Application Support/test/daemon
    0     0     0 root         kernel_task
  789     1   501 admin        /usr/bin/curl
`
	procs, err := parsePS([]byte(input))
	if err != nil {
		t.Fatalf("parsePS: %v", err)
	}

	// PID 0 should be skipped
	if len(procs) != 3 {
		t.Fatalf("expected 3 processes (PID 0 skipped), got %d", len(procs))
	}

	// Verify the Application Support path was parsed correctly
	if procs[1].Path != "/Library/Application Support/test/daemon" {
		t.Errorf("path with spaces: got %q", procs[1].Path)
	}
	if procs[1].Name != "daemon" {
		t.Errorf("name from path with spaces: got %q", procs[1].Name)
	}
}
