VERSION ?= $(shell git describe --tags --always --dirty)

.PHONY: lint test vuln build image check fuzz-short browser

lint:
	go tool golangci-lint run ./...

test:
	go test -race -count=1 ./...

vuln:
	go tool govulncheck ./...

build:
	CGO_ENABLED=0 go build -trimpath -ldflags "-s -w -X main.version=$(VERSION)" -o rumbufs ./cmd/rumbufs

image:
	docker buildx build --build-arg VERSION=$(VERSION) --platform linux/amd64,linux/arm64 -t rumbufs:dev .

# Fetches a pinned headless Chrome once (about 100 MB).
browser:
	bash test/browser/run.sh

fuzz-short:
	bash scripts/fuzz.sh 30s

check: lint test vuln
