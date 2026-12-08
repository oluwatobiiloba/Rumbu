VERSION ?= $(shell git describe --tags --always --dirty)

.PHONY: lint test vuln build image check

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

check: lint test vuln
