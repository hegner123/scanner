package allowlist

// Entry represents a single allowlisted binary.
type Entry struct {
	Path    string `json:"path"`
	Name    string `json:"name"`
	Note    string `json:"note"`
	AddedAt string `json:"added_at"`
}
