SHELL := /usr/bin/env bash
VERSION ?= 0.1.0
BIN := bin/skillguard
GO ?= go
URL ?= http://127.0.0.1:8080
LDFLAGS := -X main.version=$(VERSION)

.PHONY: build test race fuzz bench vet fmt check load demo quickstart docker-build clean tidy

build:
	@mkdir -p bin
	CGO_ENABLED=0 $(GO) build -trimpath -ldflags "$(LDFLAGS)" -o $(BIN) ./cmd/skillguard

test:
	$(GO) test ./... -count=1

race:
	$(GO) test -race ./... -count=1

# Short fuzz smoke runs. Increase FUZZTIME for longer campaigns.
FUZZTIME ?= 10s
fuzz:
	$(GO) test -run=^$$ -fuzz=FuzzManifestParse -fuzztime=$(FUZZTIME) ./internal/manifest
	$(GO) test -run=^$$ -fuzz=FuzzBundleRead -fuzztime=$(FUZZTIME) ./internal/bundle
	$(GO) test -run=^$$ -fuzz=FuzzGlobMatch -fuzztime=$(FUZZTIME) ./internal/glob

bench:
	$(GO) test -run=^$$ -bench=. -benchmem ./...

vet:
	$(GO) vet ./...

fmt:
	gofmt -l -w .

check: vet test

# Load test against a running registry. Pass load flags with LOAD_FLAGS.
load:
	@if [ ! -d cmd/sgload ]; then echo "cmd/sgload not found" >&2; exit 1; fi
	$(GO) run ./cmd/sgload -url $(URL) $(LOAD_FLAGS)

demo:
	VERSION=$(VERSION) bash scripts/demo.sh

quickstart:
	VERSION=$(VERSION) bash scripts/quickstart.sh

docker-build:
	docker build -t skillguard:$(VERSION) .

clean:
	rm -rf bin dist coverage.out scan.json scan.sarif

tidy:
	$(GO) mod tidy
