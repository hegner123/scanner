package signing

import (
	"context"
	"os/exec"
	"testing"
)

func requireCodesign(t *testing.T) {
	t.Helper()
	if _, err := exec.LookPath("codesign"); err != nil {
		t.Skip("codesign not available (non-macOS)")
	}
}

func TestChecker_EmptyPath(t *testing.T) {
	c := NewChecker()
	s := c.Check(context.Background(), "")
	if s != StatusSkipped {
		t.Errorf("empty path: got %q, want %q", s, StatusSkipped)
	}
}

func TestChecker_SignedBinary(t *testing.T) {
	requireCodesign(t)
	c := NewChecker()
	// /bin/ls is always signed on macOS
	s := c.Check(context.Background(), "/bin/ls")
	if s != StatusSigned {
		t.Errorf("/bin/ls: got %q, want %q", s, StatusSigned)
	}
}

func TestChecker_NotFound(t *testing.T) {
	requireCodesign(t)
	c := NewChecker()
	s := c.Check(context.Background(), "/nonexistent/binary/path")
	if s != StatusNotFound {
		t.Errorf("nonexistent: got %q, want %q", s, StatusNotFound)
	}
}

func TestChecker_CacheHit(t *testing.T) {
	requireCodesign(t)
	c := NewChecker()

	// First call: cache miss
	c.Check(context.Background(), "/bin/ls")

	// Second call: cache hit
	c.Check(context.Background(), "/bin/ls")

	hits, misses := c.Stats()
	if hits != 1 {
		t.Errorf("hits = %d, want 1", hits)
	}
	if misses != 1 {
		t.Errorf("misses = %d, want 1", misses)
	}
}

func TestChecker_CheckAll(t *testing.T) {
	requireCodesign(t)
	c := NewChecker()
	paths := []string{"/bin/ls", "/bin/ls", "/bin/cat", "", "/nonexistent/path"}

	results := c.CheckAll(context.Background(), paths, nil)

	// Should have 3 entries (ls, cat, nonexistent) — empty string excluded
	if len(results) != 3 {
		t.Errorf("results count = %d, want 3", len(results))
	}

	if results["/bin/ls"] != StatusSigned {
		t.Errorf("/bin/ls = %q, want signed", results["/bin/ls"])
	}
	if results["/bin/cat"] != StatusSigned {
		t.Errorf("/bin/cat = %q, want signed", results["/bin/cat"])
	}
}

func TestChecker_CancelledContext(t *testing.T) {
	requireCodesign(t)
	c := NewChecker()
	ctx, cancel := context.WithCancel(context.Background())
	cancel() // cancel immediately

	s := c.Check(ctx, "/bin/ls")
	// Should get timeout since context is already cancelled
	if s != StatusTimeout {
		t.Errorf("cancelled context: got %q, want %q", s, StatusTimeout)
	}
}
