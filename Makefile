GO ?= go
.PHONY: verify verify-isolation
verify:
	$(GO) test -race ./...
	$(GO) vet ./...
	$(GO) build -trimpath -o dist/anv ./cmd/anv
verify-isolation:
	GO=$(GO) bash harness/isolation.sh
	GO=$(GO) bash harness/workspace.sh

.PHONY: demo artifacts
demo:
	GO=$(GO) bash scripts/demo.sh
artifacts:
	GO=$(GO) bash scripts/build-release.sh
