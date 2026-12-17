# Build-Ausgabe liegt außerhalb des Repos.
OUT     ?= /vol/release/intel-amt
VERSION ?= $(shell git describe --always --dirty 2>/dev/null || echo dev)
HOST    ?=

# Go-Caches ebenfalls unter $(OUT) halten, nicht im Home-Verzeichnis.
export GOCACHE     := $(OUT)/.cache/go-build
export GOMODCACHE  := $(OUT)/.cache/gomod
export GOPATH      := $(OUT)/.cache/gopath
export XDG_CONFIG_HOME := $(OUT)/.cache/config
export CGO_ENABLED := 0
export GOTOOLCHAIN := local

.PHONY: all build test vet install clean

all: vet test build

build:
	go build -trimpath -ldflags "-s -w -X main.version=$(VERSION)" -o $(OUT)/amtctl ./cmd/amtctl

test:
	go test ./...

vet:
	go vet ./...

# make install HOST=root@amt-host
install: build
	@test -n "$(HOST)" || (echo "HOST=user@host angeben" >&2; exit 1)
	scp -q $(OUT)/amtctl $(HOST):/usr/local/sbin/amtctl.new
	ssh $(HOST) 'chmod 0755 /usr/local/sbin/amtctl.new && mv /usr/local/sbin/amtctl.new /usr/local/sbin/amtctl'

clean:
	rm -f $(OUT)/amtctl
