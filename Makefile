VERSION ?= $(shell git describe --tags --always --dirty)

.PHONY: lint test vuln build image check fuzz-short browser

lint:
	go tool golangci-lint run ./...

test:
	go test -race -count=1 ./...

vuln:
	go tool govulncheck ./...

build:
	CGO_ENABLED=0 go build -trimpath -ldflags "-s -w -X main.version=$(VERSION)" -o rumbu ./cmd/rumbu

image:
	docker buildx build --build-arg VERSION=$(VERSION) --platform linux/amd64,linux/arm64 -t rumbu:dev .

# Fetches a pinned headless Chrome once (about 100 MB).
browser:
	bash test/browser/run.sh

fuzz-short:
	go test ./internal/key -run '^$$' -fuzz FuzzParse -fuzztime 30s
	go test ./internal/transfer -run '^$$' -fuzz FuzzParseRange -fuzztime 30s
	go test ./internal/token -run '^$$' -fuzz FuzzVerify -fuzztime 30s

check: lint test vuln
