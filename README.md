# scanner

A process and network scanner for macOS that identifies running processes, their network connections, code signing status, and flags suspicious activity. Also available as an MCP server for Claude Code integration.

## Installation

```bash
just install
```

## Usage

```bash
# Scan for suspicious processes
scanner scan

# List running processes
scanner ps

# Show network connections
scanner net

# Manage allowlist
scanner allow add <process>
scanner allow list
scanner allow remove <process>

# Run as MCP server
scanner mcp
```

## Development

```bash
just test      # run tests
just lint      # vet and staticcheck
just fmt       # format code
just check     # full check: fmt, lint, test, build
```

## License

MIT
