.PHONY: build-web build-server build-agent test-web test-go up-sqlite up-mysql up-postgres

build-web:
	npm --prefix web run build

test-web:
	node --experimental-strip-types --test web/tests/dns_modules.test.mjs

build-server:
	cd server && go mod tidy && CGO_ENABLED=0 GOOS=linux GOARCH=amd64 go build -ldflags="-s -w" -o ../dist/ops-server-linux-amd64 ./cmd/server

build-agent:
	cd agent && go mod tidy && CGO_ENABLED=0 GOOS=linux GOARCH=amd64 go build -ldflags="-s -w" -o ../dist/ops-agent-linux-amd64 ./cmd/agent

test-go:
	cd server && go test -race ./...

up-sqlite:
	cd deploy && docker compose up -d --build

up-mysql:
	cd deploy && docker compose --profile mysql up -d --build

up-postgres:
	cd deploy && docker compose --profile postgres up -d --build
