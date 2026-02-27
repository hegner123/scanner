package network

// Connection holds a single network connection parsed from lsof output.
type Connection struct {
	PID      int    `json:"pid"`
	Command  string `json:"command"`
	User     string `json:"user"`
	Protocol string `json:"protocol"`
	Local    string `json:"local"`
	Remote   string `json:"remote"`
	State    string `json:"state"`
}
