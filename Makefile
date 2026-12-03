BIN      := bin/strumentiweb
# In sviluppo non c'è unbound locale.
RESOLVER ?= 1.1.1.1:53
# Destinazione ssh per il deploy, es. root@strumenti.lan
HOST     ?=

.PHONY: build run test vet fmt check deploy

build:
	CGO_ENABLED=0 GOOS=linux GOARCH=amd64 go build -trimpath -ldflags="-s -w" -o $(BIN) ./cmd/strumentiweb

run:
	go run ./cmd/strumentiweb -resolver $(RESOLVER)

test:
	go test ./...

vet:
	go vet ./...

fmt:
	gofmt -w .

check: vet test
	@test -z "$$(gofmt -l .)" || (echo "file non formattati:"; gofmt -l .; exit 1)

deploy: check build
	@test -n "$(HOST)" || (echo "uso: make deploy HOST=utente@host"; exit 1)
	scp $(BIN) $(HOST):/usr/local/bin/strumentiweb.new
	ssh $(HOST) 'mv /usr/local/bin/strumentiweb.new /usr/local/bin/strumentiweb && systemctl restart strumentiweb && systemctl --no-pager status strumentiweb | head -5'
