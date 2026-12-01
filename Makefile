GO ?= go
.PHONY: verify verify-isolation
verify:
	$(GO) test -race ./...
	$(GO) vet ./...
	$(GO) build -trimpath -o dist/anv ./cmd/anv
verify-isolation:
	@echo 'BLOCKED: real isolation acceptance harness not implemented' >&2
	@exit 1
