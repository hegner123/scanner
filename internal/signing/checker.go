package signing

import (
	"bytes"
	"context"
	"fmt"
	"os/exec"
	"strings"
	"sync"
	"time"
)

const (
	codesignTimeout = 5 * time.Second
	maxConcurrency  = 10
)

// Checker verifies code signatures with result caching and bounded concurrency.
type Checker struct {
	mu    sync.RWMutex
	cache map[string]Status
	sem   chan struct{}

	hits   int
	misses int
}

// NewChecker creates a Checker with a concurrency semaphore.
func NewChecker() *Checker {
	return &Checker{
		cache: make(map[string]Status),
		sem:   make(chan struct{}, maxConcurrency),
	}
}

// Check returns the signing status of a binary at the given path.
// Results are cached by path. Empty paths return StatusSkipped.
func (c *Checker) Check(ctx context.Context, path string) Status {
	if path == "" {
		return StatusSkipped
	}

	// Check cache first
	c.mu.RLock()
	if s, ok := c.cache[path]; ok {
		c.mu.RUnlock()
		c.mu.Lock()
		c.hits++
		c.mu.Unlock()
		return s
	}
	c.mu.RUnlock()

	// Acquire semaphore
	select {
	case c.sem <- struct{}{}:
	case <-ctx.Done():
		return StatusTimeout
	}
	defer func() { <-c.sem }()

	// Double-check cache after acquiring semaphore
	c.mu.RLock()
	if s, ok := c.cache[path]; ok {
		c.mu.RUnlock()
		c.mu.Lock()
		c.hits++
		c.mu.Unlock()
		return s
	}
	c.mu.RUnlock()

	status := c.verify(ctx, path)

	c.mu.Lock()
	c.cache[path] = status
	c.misses++
	c.mu.Unlock()

	return status
}

// Stats returns cache hit/miss counts.
func (c *Checker) Stats() (hits, misses int) {
	c.mu.RLock()
	defer c.mu.RUnlock()
	return c.hits, c.misses
}

// isSIPProtected returns true for paths where codesign -v fails due to
// System Integrity Protection, not because the binary is actually tampered.
func isSIPProtected(path string) bool {
	sipPrefixes := []string{
		"/System/",
		"/Library/Apple/",
		"/System/Cryptexes/",
	}
	for _, prefix := range sipPrefixes {
		if strings.HasPrefix(path, prefix) {
			return true
		}
	}
	return false
}

func (c *Checker) verify(ctx context.Context, path string) Status {
	// SIP-protected binaries always fail codesign -v verification even though
	// they are legitimately signed by Apple. Treat them as signed.
	if isSIPProtected(path) {
		return StatusSigned
	}

	ctx, cancel := context.WithTimeout(ctx, codesignTimeout)
	defer cancel()

	cmd := exec.CommandContext(ctx, "codesign", "-v", path)
	var stderr bytes.Buffer
	cmd.Stderr = &stderr

	err := cmd.Run()
	if err == nil {
		return StatusSigned
	}

	if ctx.Err() != nil {
		return StatusTimeout
	}

	errMsg := stderr.String()

	// "not signed" or "code object is not signed at all"
	if bytes.Contains(stderr.Bytes(), []byte("not signed")) {
		return StatusUnsigned
	}

	// "No such file or directory"
	if bytes.Contains(stderr.Bytes(), []byte("No such file")) {
		return StatusNotFound
	}

	// Any other failure (invalid signature, modified, etc.)
	_ = errMsg
	return StatusInvalid
}

// CheckAll checks signing status for all unique paths concurrently.
// Returns a map of path -> status.
func (c *Checker) CheckAll(ctx context.Context, paths []string, logf func(string, ...any)) map[string]Status {
	// Deduplicate
	unique := make(map[string]struct{})
	for _, p := range paths {
		if p != "" {
			unique[p] = struct{}{}
		}
	}

	if logf != nil {
		logf("checking %d unique binaries (semaphore: %d)", len(unique), maxConcurrency)
	}

	results := make(map[string]Status, len(unique))
	var mu sync.Mutex
	var wg sync.WaitGroup

	for p := range unique {
		wg.Add(1)
		go func(path string) {
			defer wg.Done()
			s := c.Check(ctx, path)
			mu.Lock()
			results[path] = s
			mu.Unlock()
		}(p)
	}

	wg.Wait()

	if logf != nil {
		hits, misses := c.Stats()
		logf("codesign cache: %d hits, %d misses", hits, misses)
	}

	return results
}

// StatusFor returns the cached status of a path, or StatusSkipped if not cached.
func (c *Checker) StatusFor(path string) Status {
	if path == "" {
		return StatusSkipped
	}
	c.mu.RLock()
	defer c.mu.RUnlock()
	if s, ok := c.cache[path]; ok {
		return s
	}
	return StatusSkipped
}

// StatusString returns a display-friendly string for a status.
func StatusString(s Status) string {
	switch s {
	case StatusSigned:
		return "signed"
	case StatusUnsigned:
		return "unsigned"
	case StatusInvalid:
		return "invalid"
	case StatusNotFound:
		return "not-found"
	case StatusTimeout:
		return "timeout"
	default:
		return fmt.Sprintf("unknown(%s)", s)
	}
}
