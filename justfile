bin := "scanner"
install_dir := "/usr/local/bin"

# list recipes
default:
    @just --list

# build binary
build:
    go build -o {{bin}} .

# build and run with args
run *args:
    go run . {{args}}

# run tests
test:
    go test ./...

# run tests with verbose output
test-v:
    go test -v ./...

# vet and staticcheck
lint:
    go vet ./...

# format all go files
fmt:
    gofmt -w .

# tidy module dependencies
tidy:
    go mod tidy

# install binary to /usr/local/bin
install: build
    codesign -s - {{bin}}
    cp {{bin}} {{install_dir}}/{{bin}}

# uninstall binary
uninstall:
    rm -f {{install_dir}}/{{bin}}

# remove build artifacts
clean:
    rm -f {{bin}}

# register as MCP server in Claude Code (user scope)
mcp-add: install
    -claude mcp remove {{bin}} -s user
    claude mcp add --transport stdio -s user {{bin}} -- {{install_dir}}/{{bin}} mcp

# remove MCP server from Claude Code
mcp-remove:
    claude mcp remove {{bin}} -s user

# full check: fmt, lint, test, build
check: fmt lint test build
