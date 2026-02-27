package output

import (
	"fmt"
	"os"

	"golang.org/x/term"
)

var colorEnabled bool

func init() {
	colorEnabled = term.IsTerminal(int(os.Stdout.Fd()))
}

// SetColor overrides automatic terminal detection.
func SetColor(enabled bool) {
	colorEnabled = enabled
}

const (
	reset  = "\033[0m"
	red    = "\033[31m"
	green  = "\033[32m"
	yellow = "\033[33m"
	gray   = "\033[90m"
)

func Red(s string) string {
	if !colorEnabled {
		return s
	}
	return fmt.Sprintf("%s%s%s", red, s, reset)
}

func Green(s string) string {
	if !colorEnabled {
		return s
	}
	return fmt.Sprintf("%s%s%s", green, s, reset)
}

func Yellow(s string) string {
	if !colorEnabled {
		return s
	}
	return fmt.Sprintf("%s%s%s", yellow, s, reset)
}

func Gray(s string) string {
	if !colorEnabled {
		return s
	}
	return fmt.Sprintf("%s%s%s", gray, s, reset)
}
