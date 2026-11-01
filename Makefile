VERSION ?= $(shell cat VERSION 2>/dev/null || echo 0.2.0-dev)
COMMIT  ?= $(shell git rev-parse --short HEAD 2>/dev/null || echo unknown)
BUILD_DATE ?= $(shell date -u +%Y-%m-%dT%H:%M:%SZ)
PLATFORM ?= linux_amd64

# Version provenance is compiled in so a distributed binary can be traced back to
# an exact revision. -trimpath keeps host paths out of the artifact.
LDFLAGS = -s -w \
	-X anubis/internal/cli.Version=$(VERSION) \
	-X anubis/internal/cli.Commit=$(COMMIT) \
	-X anubis/internal/cli.BuildDate=$(BUILD_DATE)

.PHONY: build test check verify release clean-dist
build:
	CGO_ENABLED=1 go build -buildvcs=false -trimpath -ldflags "$(LDFLAGS)" -o bin/anubis ./cmd/anubis

test:
	go test ./...

check:
	go vet ./...
	go test -race ./...

verify:
	./scripts/verify-readiness.sh

# Release tarball for the host architecture. CGO is required for the bundled
# SQLite driver, so cross-architecture builds need that platform's C toolchain.
release: build
	rm -rf dist/stage
	mkdir -p dist/stage
	cp bin/anubis dist/stage/anubis
	cp LICENSE README.md VERSION dist/stage/
	chmod 0755 dist/stage/anubis
	tar -C dist/stage -czf "dist/anubis_$(VERSION)_$(PLATFORM).tar.gz" .
	cd dist && sha256sum "anubis_$(VERSION)_$(PLATFORM).tar.gz" > SHA256SUMS
	./bin/anubis version

clean-dist:
	rm -rf dist
