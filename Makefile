.PHONY: build test check verify
build:
	CGO_ENABLED=1 go build -buildvcs=false -trimpath -o bin/anubis ./cmd/anubis
test:
	go test ./...
check:
	go vet ./...
	go test -race ./...
verify:
	./scripts/verify-readiness.sh
