GOLANGCI_LINT_VERSION := v2.6.2

.PHONY: test lint fmt check

# The race detector distorts timings and slows the comparison with the reference, so the plain run
# checks costs and covers the full comparison.
test:
	go test -race ./...
	go test ./...

lint:
	go run github.com/golangci/golangci-lint/v2/cmd/golangci-lint@$(GOLANGCI_LINT_VERSION) run

fmt:
	gofmt -w .

check: fmt test lint
