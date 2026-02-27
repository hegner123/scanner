package signing

// Status represents the code signing status of a binary.
type Status string

const (
	StatusSigned   Status = "signed"
	StatusUnsigned Status = "unsigned"
	StatusInvalid  Status = "invalid"
	StatusNotFound Status = "not-found"
	StatusTimeout  Status = "timeout"
	StatusSkipped  Status = "skipped"
)
