package process

// ProcessInfo holds information about a running process parsed from ps output.
type ProcessInfo struct {
	PID  int    `json:"pid"`
	PPID int    `json:"ppid"`
	UID  int    `json:"uid"`
	User string `json:"user"`
	Name string `json:"name"`
	Path string `json:"path"`
}
