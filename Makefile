# Optional convenience wrapper. GNU Make is NOT required: every target below
# is a plain Go command that you can run directly (see README.md).

BINARY := bin/sentinelapi
CTL_BINARY := bin/sentinelctl

.PHONY: all fmt fmt-check vet test race fuzz build run check

# Fuzz each target for 30 seconds (go test accepts one -fuzz target per run).
fuzz:
	go test -run '^$$' -fuzz FuzzParseStrict -fuzztime 30s ./internal/canonical
	go test -run '^$$' -fuzz FuzzParseRegistry -fuzztime 30s ./internal/registry
	go test -run '^$$' -fuzz FuzzValidateArguments -fuzztime 30s ./internal/registry
	go test -run '^$$' -fuzz FuzzParseAgents -fuzztime 30s ./internal/agents
	go test -run '^$$' -fuzz FuzzBearerAndAuthenticate -fuzztime 30s ./internal/authn

all: check

fmt:
	gofmt -w .

fmt-check:
	@test -z "$$(gofmt -l .)" || (echo "files need gofmt:"; gofmt -l .; exit 1)

vet:
	go vet ./...

test:
	go test ./...

# Needs cgo and a C compiler (on Windows, for example, MinGW-w64 gcc).
race:
	go test -race ./...

build:
	go build -o $(BINARY) ./cmd/sentinelapi
	go build -o $(CTL_BINARY) ./cmd/sentinelctl

run:
	go run ./cmd/sentinelapi

check: fmt-check vet test build