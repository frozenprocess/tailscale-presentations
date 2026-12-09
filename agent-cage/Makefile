IMAGE ?= agentcage:dev

.PHONY: test vet image bin clean

test: vet ## Run the unit tests with the race detector
	go test -race ./...

vet: ## Check formatting and run go vet
	@test -z "$$(gofmt -l .)" || (gofmt -l . && echo "run gofmt -w ." && exit 1)
	go vet ./...

bin: ## Build every command into ./bin
	CGO_ENABLED=0 go build -trimpath -o bin/ ./cmd/...

image: ## Build the container image
	docker build -t $(IMAGE) .

clean:
	rm -rf bin
