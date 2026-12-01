GOLANGCI_LINT_VERSION := v2.15.0
GOLANGCI_LINT := go run github.com/golangci/golangci-lint/v2/cmd/golangci-lint@$(GOLANGCI_LINT_VERSION)

VERSION ?= dev
LDFLAGS := -s -w -X github.com/sashapp/sash-gateway/internal/version.Version=$(VERSION)

.PHONY: check build test lint fmt clean

## check: lint, test and build — the one command a clean checkout should pass
check: lint test build

## build: compile the gateway into bin/sash-gateway
build:
	CGO_ENABLED=0 go build -trimpath -ldflags "$(LDFLAGS)" -o bin/sash-gateway ./cmd/sash-gateway

## test: run the test suite with the race detector
test:
	go test -race ./...

## lint: run go vet and golangci-lint, including the formatting check
lint:
	go vet ./...
	$(GOLANGCI_LINT) run ./...

## fmt: rewrite sources into the enforced formatting
fmt:
	$(GOLANGCI_LINT) fmt ./...

clean:
	rm -rf bin
