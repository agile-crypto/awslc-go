# awslc-go Makefile
#
#   ci          CI entry point (scripts/ci.sh runs it after its preflight)
#   build       compile every package
#   test-race   all tests with the race detector
#   cgocheck2   all tests under the deep cgo pointer checker
#   vet         go vet
#   fmt-check   fail if any Go source is not gofmt'd
#
# The AWS-LC archive comes from scripts/build-awslc.sh. Its awslc-go.pc goes first on PKG_CONFIG_PATH; the
# system path stays after it, so ossl-go (internal/colink) still finds OpenSSL's libcrypto.

.PHONY: help build test-race cgocheck2 vet fmt fmt-check ci

.DEFAULT_GOAL := help

AWSLC_TAG := $(shell sed -n 's/^AWSLC_TAG=//p' AWSLC_VERSION)
AWSLC_PREFIX ?= $(or $(XDG_CACHE_HOME),$(HOME)/.cache)/awslc-go/$(AWSLC_TAG)-default

export PKG_CONFIG_PATH := $(AWSLC_PREFIX)/lib/pkgconfig$(if $(PKG_CONFIG_PATH),:$(PKG_CONFIG_PATH))

help: ## Show the targets
	@awk 'BEGIN {FS = ":.*##"} /^[a-zA-Z0-9_-]+:.*##/ { printf "  %-12s %s\n", $$1, $$2 }' $(MAKEFILE_LIST)
	@echo "  AWSLC_PREFIX = $(AWSLC_PREFIX)"

build: ## Compile every package
	go build ./...

test-race: ## Run all tests with the race detector
	go test -race -count=1 ./...

cgocheck2: ## Run all tests under the deep cgo pointer checker
	GOEXPERIMENT=cgocheck2 go test -count=1 ./...

vet: ## go vet
	go vet ./...

fmt: ## Format Go source
	gofmt -w .

fmt-check: ## Fail if any Go source is not gofmt'd
	@unformatted="$$(gofmt -l .)"; \
	if [ -n "$$unformatted" ]; then echo "not gofmt'd:"; echo "$$unformatted"; exit 1; fi

ci: fmt-check vet build test-race cgocheck2 ## CI gate: fmt-check vet build test-race cgocheck2
