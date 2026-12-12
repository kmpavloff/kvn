VERSION ?= 0.1.0-dev
LDFLAGS := -s -w -X kvn/internal/version.Version=$(VERSION)

.PHONY: build agents test check integration clean

# CLI for this machine plus agents for both node architectures, side by side
# in bin/ (kvn finds kvn-agent-linux-* next to itself).
build: agents
	go build -trimpath -ldflags "$(LDFLAGS)" -o bin/kvn ./cmd/kvn

agents:
	GOOS=linux GOARCH=amd64 CGO_ENABLED=0 go build -trimpath -ldflags "$(LDFLAGS)" -o bin/kvn-agent-linux-amd64 ./cmd/kvn-agent
	GOOS=linux GOARCH=arm64 CGO_ENABLED=0 go build -trimpath -ldflags "$(LDFLAGS)" -o bin/kvn-agent-linux-arm64 ./cmd/kvn-agent

test:
	go test ./...

check:
	go vet ./...
	go vet -tags integration ./...
	@test -z "$$(gofmt -l .)" || (gofmt -l .; exit 1)

# Needs Docker and Internet; takes several minutes.
integration:
	go test -tags integration -run TestIntegration -v -timeout 40m ./cmd/kvn

clean:
	rm -rf bin
