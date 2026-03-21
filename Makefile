.PHONY: install-hooks test vet fmt

## install-hooks: point Git at .githooks/ so the pre-commit script runs on every commit.
install-hooks:
	git config core.hooksPath .githooks
	@echo "Git hooks installed. Pre-commit checks will run on every commit."

## test: run the full test suite with the race detector.
test:
	go test -race -count=1 ./...

## vet: run static analysis.
vet:
	go vet ./...

## fmt: format all Go source files in place.
fmt:
	gofmt -w .
