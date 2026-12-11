BINARY   := uci-inform
CMD      := ./cmd/uci-inform
GO       ?= go
VERSION  ?= $(shell git describe --tags --always --dirty 2>/dev/null || echo dev)

GOFLAGS  := -trimpath
LDFLAGS  := -s -w -X main.version=$(VERSION)

# UDM / UDM-SE / UDM-Pro: aarch64 (Cortex-A57, ARMv8.0).
UDM      ?= udm
UDM_DIR  ?= /data/uci-inform

# CI runs these same targets (.github/workflows), so a green `make check` here means a green CI.
.PHONY: all build dist test vet fmt-check tidy-check lint vulncheck check test-udm deploy uninstall clean

all: check build

# The only target: the UniFi console the UCI reports to (linux/arm64, ARMv8.0). Pure Go (AF_PACKET +
# classic BPF, no libpcap), so the binary is static.
build:
	CGO_ENABLED=0 GOOS=linux GOARCH=arm64 GOARM64=v8.0 $(GO) build $(GOFLAGS) -ldflags '$(LDFLAGS)' -o bin/$(BINARY) $(CMD)

# Release assets: bin/uci-inform and bin/SHA256SUMS.
dist: build
	cd bin && sha256sum $(BINARY) > SHA256SUMS && cat SHA256SUMS

# CI adds -race (needs cgo and a C compiler, which the CI runner has).
TESTFLAGS ?= -count=1

test:
	$(GO) test $(TESTFLAGS) ./...

vet:
	$(GO) vet ./...

fmt-check:
	@out=$$(gofmt -l .); if [ -n "$$out" ]; then echo "gofmt needed:"; echo "$$out"; exit 1; fi

# Fails if go.mod or go.sum are not tidy (prints the diff).
tidy-check:
	$(GO) mod tidy -diff

# golangci-lint is run at the version CI uses, without installing it. It is compiled with the Go
# version from go.mod: a golangci-lint built with an older Go refuses to lint newer code.
GOLANGCI_LINT ?= GOTOOLCHAIN=$$($(GO) env GOVERSION) $(GO) run github.com/golangci/golangci-lint/v2/cmd/golangci-lint@v2.16.0

lint:
	$(GOLANGCI_LINT) run ./...

# Known vulnerabilities in the dependencies and the Go standard library that the code reaches.
vulncheck:
	GOTOOLCHAIN=$$($(GO) env GOVERSION) $(GO) run golang.org/x/vuln/cmd/govulncheck@v1.11.0 ./...

check: tidy-check fmt-check vet lint test

# Runs the whole test suite as root on the UDM, including the live AF_PACKET tests that are
# skipped elsewhere. The test binary is removed afterwards.
test-udm:
	GOOS=linux GOARCH=arm64 $(GO) test -c -o bin/capture.test ./internal/capture
	scp -q bin/capture.test $(UDM):/tmp/capture.test
	ssh $(UDM) '/tmp/capture.test -test.count=1 -test.v -test.timeout=5m 2>&1 | grep -E "^(--- |PASS|FAIL|ok)"; rc=$${PIPESTATUS[0]}; rm -f /tmp/capture.test; exit $$rc'

# Copies the binary to the UDM and runs `uci-inform install`, which moves it to $(UDM_DIR), installs the
# systemd units and enables the timer. The first time it writes $(UDM_DIR)/env: edit it, then deploy again.
deploy: build
	scp -q bin/$(BINARY) $(UDM):/tmp/$(BINARY)
	ssh $(UDM) 'chmod 755 /tmp/$(BINARY) && /tmp/$(BINARY) install -dir $(UDM_DIR); rc=$$?; rm -f /tmp/$(BINARY); exit $$rc'

# Removes the timer and units from the UDM (keeps $(UDM_DIR) and its env file).
uninstall:
	ssh $(UDM) '$(UDM_DIR)/$(BINARY) uninstall'

clean:
	rm -rf bin
