GO ?= go

.PHONY: build test vet fmt e2e

build:
	CGO_ENABLED=0 $(GO) build -trimpath -ldflags "-s -w" -o strixhalo-doctor ./cmd/strixhalo-doctor

test:
	$(GO) test ./...
	$(GO) run ./cmd/strixhalo-doctor self-test

vet:
	$(GO) vet ./...

fmt:
	gofmt -w cmd internal e2e

e2e:
	CGO_ENABLED=0 $(GO) test -tags e2e ./e2e -v -count=1
