.PHONY: test run db-up db-down build

test:
	go test ./... -race -cover

build:
	go build -o bin/server ./cmd/server

db-up:
	docker compose up -d postgres
	docker compose run --rm migrate

db-down:
	docker compose down -v

run: db-up
	DATABASE_URL=postgres://goauth:goauth@localhost:5432/goauth?sslmode=disable \
	JWT_SECRET=00000000000000000000000000000000 \
	go run ./cmd/server
