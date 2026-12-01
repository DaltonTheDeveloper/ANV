GO ?= go
.PHONY: verify verify-isolation
verify:
	$(GO) test -race ./...
	$(GO) vet ./...
	$(GO) build -trimpath -o dist/anv ./cmd/anv
verify-isolation:
	GO=$(GO) bash harness/isolation.sh
