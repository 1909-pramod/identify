.PHONY: install-hooks test vet fmt vuln tools

## install-hooks: point Git at .githooks/ so the pre-commit script runs on every commit.
install-hooks:
	git config core.hooksPath .githooks
	@echo "Git hooks installed. Pre-commit checks will run on every commit."

## tools: (re)install dev tools compiled against the current Go toolchain.
## Run this after every Go version upgrade.
tools:
	go install golang.org/x/vuln/cmd/govulncheck@latest
	@echo "Tools installed with $$(go version)"

## test: run the full test suite with the race detector.
test:
	go test -race -count=1 ./...

## vet: run static analysis.
vet:
	go vet ./...

## fmt: format all Go source files in place.
fmt:
	gofmt -w .

## vuln: run vulnerability scan.
vuln:
	govulncheck ./...
