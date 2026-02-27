package suspect

import (
	"scanner/internal/network"
	"scanner/internal/signing"
)

// Flag represents a suspicion indicator.
type Flag string

const (
	FlagUnsigned         Flag = "unsigned"
	FlagInvalidSignature Flag = "invalid-signature"
	FlagHiddenExecutable Flag = "hidden-executable"
	FlagTempLocation     Flag = "temp-location"
	FlagNonStandardPort  Flag = "non-standard-port"
	FlagDeletedBinary    Flag = "deleted-binary"
	FlagNoExecutablePath Flag = "no-executable-path"
)

// ScanResult holds the full scan output for a single process.
type ScanResult struct {
	PID         int                  `json:"pid"`
	PPID        int                  `json:"ppid"`
	Name        string               `json:"name"`
	Path        string               `json:"path"`
	User        string               `json:"user"`
	Signing     signing.Status       `json:"signing"`
	Connections []network.Connection `json:"connections"`
	Flags       []Flag               `json:"flags"`
}
