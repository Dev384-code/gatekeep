.PHONY: build test lint fuzz smoke load evaluate up down
build:
	go build -o bin/ ./cmd/...
test:
	go vet ./...
	go test ./...
	python3 -m unittest discover -s vulnshop -p 'test_*.py'
lint:
	golangci-lint run
	go run golang.org/x/vuln/cmd/govulncheck@latest ./...
fuzz:
	go test ./internal/waf -run '^$$' -fuzz '^FuzzPrefilter$$' -fuzztime 60s
	go test ./internal/waf -run '^$$' -fuzz '^FuzzParseRules$$' -fuzztime 60s
smoke: build
	python3 scripts/smoke.py
load:
	go run ./cmd/loadtest
	go run ./cmd/loadtest -rates 250,500,1000,2000
evaluate:
	go run ./cmd/evaluate -set fresh data/corpus/fresh.jsonl
	go run ./cmd/evaluate eval/handmade.jsonl
up:
	docker compose up --build
down:
	docker compose down
