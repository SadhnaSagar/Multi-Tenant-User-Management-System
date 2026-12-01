SHELL := /bin/bash
.DEFAULT_GOAL := help

ENV := set -a; [ -f .env ] && . ./.env; set +a;

SWAG_FLAGS := -g cmd/api/main.go -o docs/swagger --parseInternal --parseDependency --parseDepth 3 --useStructName --outputTypes go,json,yaml

## help: list targets
help:
	@grep -E '^## ' $(MAKEFILE_LIST) | sed -e 's/## //' | column -t -s ':'

## up: start the full stack (API, web UI, Postgres, Redis, Mailpit, Prometheus, Grafana)
up:
	docker compose up -d --build

## down: stop the stack (keeps data)
down:
	docker compose down

## reset: stop the stack and delete all data
reset:
	docker compose down -v

## logs: follow API logs
logs:
	docker compose logs -f api

## deps: start only Postgres, Redis and Mailpit (for running the API locally)
deps:
	docker compose up -d postgres redis mailpit

## run: run the API locally (needs `make deps` and a .env file)
run:
	@$(ENV) go run ./cmd/api serve

## migrate-up: apply database migrations
migrate-up:
	@$(ENV) go run ./cmd/api migrate up

## migrate-down: roll back the last migration
migrate-down:
	@$(ENV) go run ./cmd/api migrate down

## seed: load demo organizations and users
seed:
	@$(ENV) go run ./cmd/api seed

## build: compile the API binary into bin/
build:
	CGO_ENABLED=0 go build -trimpath -ldflags="-s -w" -o bin/api ./cmd/api

## test: unit tests
test:
	go test -race -count=1 ./internal/...

## test-integration: integration tests against real Postgres/Redis (Docker required)
test-integration:
	go test -race -count=1 -tags=integration ./tests/integration/...

## cover: combined coverage report (coverage.html)
cover:
	go test -count=1 -tags=integration -coverpkg=./internal/... -coverprofile=coverage.out ./internal/... ./tests/integration/...
	go tool cover -func=coverage.out | tail -1
	go tool cover -html=coverage.out -o coverage.html

## lint: run golangci-lint
lint:
	golangci-lint run ./...

## sqlc: regenerate type-safe query code from db/queries
sqlc:
	sqlc generate   # install: https://docs.sqlc.dev/en/latest/overview/install.html

## swagger: regenerate OpenAPI docs from handler annotations
swagger:
	go run github.com/swaggo/swag/cmd/swag@v1.16.6 init $(SWAG_FLAGS)

## loadtest: run the k6 load test against a running stack
loadtest:
	docker run --rm -i --network host -v $(PWD)/tests/load:/scripts grafana/k6 run /scripts/load.js

.PHONY: help up down reset logs deps run migrate-up migrate-down seed build test test-integration cover lint sqlc swagger loadtest
