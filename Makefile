.PHONY: test test-race fuzz-smoke install-golangci-lint lint check

GO ?= go
GOBIN ?= $(CURDIR)/bin
GOCACHE ?= $(CURDIR)/.cache/go-build
GOLANGCI_LINT_CACHE ?= $(CURDIR)/.cache/golangci-lint
GOLANGCI_LINT_VERSION ?= v2.11.4
GOLANGCI_LINT ?= $(GOBIN)/golangci-lint

test:
	GOCACHE=$(GOCACHE) $(GO) test ./...

test-race:
	GOCACHE=$(GOCACHE) $(GO) test -race ./...

fuzz-smoke:
	GOCACHE=$(GOCACHE) $(GO) test -run='^$$' -fuzz=FuzzVerifierDoesNotPanic -fuzztime=30s .
	GOCACHE=$(GOCACHE) $(GO) test -run='^$$' -fuzz=FuzzStreamingReaderDoesNotPanic -fuzztime=30s .

install-golangci-lint:
	GOBIN=$(GOBIN) GOCACHE=$(GOCACHE) $(GO) install \
		github.com/golangci/golangci-lint/v2/cmd/golangci-lint@$(GOLANGCI_LINT_VERSION)

lint:
	PATH=$(dir $(GO)):$$PATH GOCACHE=$(GOCACHE) GOLANGCI_LINT_CACHE=$(GOLANGCI_LINT_CACHE) \
		$(GOLANGCI_LINT) run --config .golangci.yml ./...

check:
	test -z "$$($(GO)fmt -l .)"
	$(GO) vet ./...
	$(MAKE) test
	$(MAKE) test-race
	$(MAKE) lint
