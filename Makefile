.PHONY: build web test lint run

WEB_SRC := $(shell find web/src web/public -type f) web/index.html web/package.json web/vite.config.ts

build: web
	go build -o bin/ ./cmd/...

web: web/dist/index.html

web/dist/index.html: $(WEB_SRC) web/node_modules
	pnpm -C web build

web/node_modules: web/package.json
	pnpm -C web install
	@touch $@

test: web
	go test -race ./...

lint: web
	go vet ./...
	staticcheck ./...
	pnpm -C web lint
	pnpm -C web exec tsc -b

run: build
	./bin/repass-server
