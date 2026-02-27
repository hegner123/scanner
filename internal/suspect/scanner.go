package suspect

import (
	"context"
	"fmt"
	"time"

	"scanner/internal/network"
	"scanner/internal/process"
	"scanner/internal/signing"

	"golang.org/x/sync/errgroup"
)

// Scanner orchestrates the full scan pipeline.
type Scanner struct {
	logf    func(string, ...any)
	allowed map[string]bool
}

// NewScanner creates a Scanner. logf is called for verbose output (may be nil).
// allowed is an optional set of binary paths that skip the unsigned flag.
func NewScanner(logf func(string, ...any), allowed map[string]bool) *Scanner {
	if logf == nil {
		logf = func(string, ...any) {}
	}
	return &Scanner{logf: logf, allowed: allowed}
}

// Scan runs the three-phase scan pipeline:
//
//	Phase 1 (parallel): collect processes + collect network connections
//	Phase 2 (sequential): deduplicate binary paths, run codesign checks
//	Phase 3 (sequential): correlate connections to processes, apply suspicion rules
func (s *Scanner) Scan(ctx context.Context) ([]ScanResult, error) {
	// Phase 1: parallel collection
	var procs []process.ProcessInfo
	var conns []network.Connection

	phase1Start := time.Now()
	g, gctx := errgroup.WithContext(ctx)

	g.Go(func() error {
		s.logf("running: ps -eo pid=,ppid=,uid=,user=,comm=")
		var err error
		procs, err = process.Collect(gctx)
		if err != nil {
			return fmt.Errorf("process collection: %w", err)
		}
		s.logf("found %d processes", len(procs))
		return nil
	})

	g.Go(func() error {
		s.logf("running: lsof -i -n -P -F pcLPntT")
		var err error
		conns, err = network.Collect(gctx)
		if err != nil {
			return fmt.Errorf("network collection: %w", err)
		}
		s.logf("found %d connections", len(conns))
		return nil
	})

	if err := g.Wait(); err != nil {
		return nil, err
	}
	s.logf("phase 1 (collection) completed in %s", time.Since(phase1Start))

	// Phase 2: codesign checks
	phase2Start := time.Now()
	checker := signing.NewChecker()

	paths := make([]string, len(procs))
	for i, p := range procs {
		paths[i] = p.Path
	}

	sigResults := checker.CheckAll(ctx, paths, s.logf)
	s.logf("phase 2 (signing) completed in %s", time.Since(phase2Start))

	// Phase 3: correlate and evaluate
	phase3Start := time.Now()

	// Build PID -> connections index
	connsByPID := make(map[int][]network.Connection)
	for _, c := range conns {
		connsByPID[c.PID] = append(connsByPID[c.PID], c)
	}

	results := make([]ScanResult, 0, len(procs))
	for _, p := range procs {
		sigStatus := signing.StatusSkipped
		if s, ok := sigResults[p.Path]; ok {
			sigStatus = s
		}
		if p.Path == "" {
			sigStatus = signing.StatusSkipped
		}

		pidConns := connsByPID[p.PID]
		flags := Evaluate(p.Path, sigStatus, pidConns, s.allowed)

		results = append(results, ScanResult{
			PID:         p.PID,
			PPID:        p.PPID,
			Name:        p.Name,
			Path:        p.Path,
			User:        p.User,
			Signing:     sigStatus,
			Connections: pidConns,
			Flags:       flags,
		})
	}

	s.logf("phase 3 (evaluation) completed in %s", time.Since(phase3Start))
	return results, nil
}
