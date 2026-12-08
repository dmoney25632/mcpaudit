BINARY  := mcpaudit
VERSION ?= 0.1.1
LDFLAGS := -ldflags "-X main.version=$(VERSION)"

.PHONY: build install test vet check run-demo run-web clean

build: ## build the mcpaudit binary
	go build $(LDFLAGS) -o $(BINARY) ./cmd/mcpaudit

install: ## go install the binary
	go install $(LDFLAGS) ./cmd/mcpaudit

test: ## run the test suite
	go test ./... -count=1

vet: ## run go vet
	go vet ./...

check: vet test ## vet + test (what CI runs)

run-demo: ## run the deliberately-vulnerable demo server
	go run ./cmd/mcpaudit demo

run-web: ## run the web UI (allows scanning localhost)
	go run ./cmd/mcpaudit serve --allow-private

clean:
	rm -f $(BINARY)
