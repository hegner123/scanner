 Scanner - macOS Process Investigation Tool

 Context

 Post-malware incident investigation tool. Inspects running processes showing their origin (executable path, code signing status) and network connections, flagging suspicious indicators.

 Architecture

 Go CLI using cobra, macOS-only. Shells out to ps, lsof, and codesign (no cgo needed).

 scanner/
   main.go
   go.mod
   cmd/
     root.go         -- cobra root, signal handling, --json/--verbose flags
     ps.go           -- `scanner ps` — list processes with origin
     net.go          -- `scanner net` — list network connections by process
     scan.go         -- `scanner scan` — full scan with suspicion flags
     version.go
   internal/
     process/
       types.go      -- PID, ProcessInfo (pid, ppid, user, name, path)
       collector.go  -- `ps -eo pid=,ppid=,uid=,user=,comm=` parser
                       NOTE: comm= field may contain spaces (e.g., /Library/Application Support/...).
                       Parse first 4 fixed fields by whitespace, treat remainder of line as path.
                       Derive name via filepath.Base(path).
                       When path is empty (no-executable-path), use raw comm= value as name.
     network/
       types.go      -- Protocol, ConnState, Connection
       collector.go  -- runs `lsof -i -n -P -F pcLPntT`
       parse.go      -- state-machine parser for lsof -F output
                       Field hierarchy: 'p' starts a process record (process-level fields: c, L).
                       'f' starts a file-descriptor record (fd-level fields: t, P, n, T).
                       'f' records are emitted implicitly even when not in the flag set.
                       'T' appears multiple times per fd (TST=, TQR=, TQS=).
                       'n' format varies: LISTEN = "*:port", ESTABLISHED = "local->remote".
                       UDP connections have no state field.
     signing/
       types.go      -- Status (Signed/Unsigned/Invalid/NotFound/Skipped)
       checker.go    -- `codesign -v <path>` with result caching
                       Concurrency: semaphore of 10 concurrent codesign processes (not unbounded).
                       Expect ~600-700 unique binaries; serial would take 15-60s, pooled ~5-10s.
     suspect/
       types.go      -- Flag constants, ScanResult
       rules.go      -- suspicion rules (unsigned, hidden path, temp dir, non-std port, deleted binary)
       scanner.go    -- orchestrator:
                       Phase 1 (parallel): collect processes + collect network connections
                       Phase 2 (sequential, needs phase 1): deduplicate binary paths, run codesign checks (pooled, 10 concurrent)
                       Phase 3 (sequential, needs 1+2): correlate connections to processes, apply suspicion rules
     output/
       table.go      -- tabwriter-based table rendering
       color.go      -- terminal detection + ANSI colors
       formatter.go  -- table vs JSON output for each subcommand

 Subcommands

 ┌───────────────────────────┬────────────────────────────────────────────────────────────────────────────────┐
 │          Command          │                                  What it does                                  │
 ├───────────────────────────┼────────────────────────────────────────────────────────────────────────────────┤
 │ scanner ps                │ List all processes: PID, PPID, USER, NAME, PATH                                │
 ├───────────────────────────┼────────────────────────────────────────────────────────────────────────────────┤
 │ scanner net               │ List processes with network connections: PID, CMD, PROTO, LOCAL, REMOTE, STATE │
 ├───────────────────────────┼────────────────────────────────────────────────────────────────────────────────┤
 │ scanner scan              │ Full scan: process + network + signing + suspicion flags                       │
 ├───────────────────────────┼────────────────────────────────────────────────────────────────────────────────┤
 │ scanner scan --suspicious │ Show only flagged processes                                                    │
 └───────────────────────────┴────────────────────────────────────────────────────────────────────────────────┘

 Global flags: --json, --verbose

 --json: machine-readable output. Schemas per subcommand:

   scanner ps --json:
     [{"pid": 1, "ppid": 0, "user": "root", "name": "launchd", "path": "/sbin/launchd"}, ...]

   scanner net --json:
     [{"pid": 123, "command": "curl", "protocol": "TCP", "local": "127.0.0.1:54321",
       "remote": "93.184.216.34:443", "state": "ESTABLISHED"}, ...]

   scanner scan --json:
     [{"pid": 123, "name": "curl", "path": "/usr/bin/curl", "user": "admin",
       "signing": "signed", "connections": [...], "flags": ["non-standard-port"]}, ...]

 --verbose: additional detail on stderr:
   - External commands being executed
   - Number of processes/connections found
   - Codesign cache hit/miss statistics
   - Wall-clock timing for each phase

 --suspicious (scan only): filter to flagged processes. Exit 0 if no findings, exit 1 if any found.

 Suspicion Flags

 - unsigned / invalid-signature — binary not code-signed or signature invalid
 - hidden-executable — path contains a dotfile component (e.g., /.malware/)
 - temp-location — binary in /tmp, /var/tmp, /private/tmp
 - non-standard-port — remote endpoint port not in standard set on ESTABLISHED connections only
  (22, 53, 80, 123, 443, 993, 5353, 8443). Does not apply to LISTEN sockets.
  Intentionally conservative: DNS-over-TLS (853), HTTP-alt (8080) omitted to catch unusual traffic.
 - deleted-binary — executable path no longer exists on disk
 - no-executable-path — could not determine binary path (distinguishes "permission denied" from "genuinely missing";
  permission-denied paths are informational, not flagged as suspicious)

Permissions: tool runs without root by default. Processes where inspection fails due to
permissions are marked "permission-denied" rather than flagged suspicious. Running with
sudo is recommended for thorough investigation but not required.

 Key Design Decisions

 - Shell out to ps/lsof/codesign instead of syscalls/cgo — reliable, stable across macOS versions, zero cgo complexity
 - lsof -F format — machine-parseable field output, avoids fragile column parsing
 - Codesign result caching — ~960 processes but ~600-700 unique binaries; avoids redundant signature checks
 - errgroup for parallel process + network collection with context cancellation
 - No gopsutil — too heavy for a focused macOS tool; ps + lsof covers everything needed

 Error Handling

 - ps/lsof not found in PATH: exit 1 with "required tool 'X' not found; install macOS command-line tools"
 - ps/lsof non-zero exit: propagate stderr, exit 1
 - codesign timeout: 5s per invocation; on timeout mark status as "timeout" (do not flag as suspicious)
 - Partial failure (e.g., lsof fails but ps succeeds): report error to stderr, show available data, exit non-zero
 - Kernel processes (PID 0, kernel_task): skip silently — no binary path, cannot codesign

 Dependencies

 - github.com/spf13/cobra — CLI framework
 - golang.org/x/sync — errgroup
 - golang.org/x/term — terminal detection

 Implementation Order

 1. Module init + main.go + cmd/root.go + cmd/version.go — skeleton builds
 2. internal/process/ + cmd/ps.go + internal/output/ + parser tests — first working subcommand
 3. internal/network/ + cmd/net.go + lsof parser tests — second subcommand
 4. internal/signing/ + checker tests — codesign checker
 5. internal/suspect/ + cmd/scan.go + rules tests — full scan with flags (main feature)
 6. Color support + polish
 7. Integration tests and remaining coverage

 Verification

 1. go build -o scanner . && ./scanner ps — processes listed with paths
 2. ./scanner net — network connections shown
 3. ./scanner scan — full scan with signing status and flags
 4. ./scanner scan --suspicious — only flagged processes
 5. ./scanner scan --json | jq . — valid JSON output
 6. go test ./... — all tests pass
╌╌╌╌╌╌╌╌╌╌╌╌╌╌╌╌╌╌╌╌╌╌╌╌╌╌╌╌╌╌╌╌╌╌╌╌╌╌╌
