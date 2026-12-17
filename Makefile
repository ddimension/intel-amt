# Build-Ausgabe liegt außerhalb des Repos.
OUT     ?= /vol/release/intel-amt
VERSION ?= $(shell git describe --always --dirty 2>/dev/null || echo dev)
HOST    ?=
HOSTS   ?=
BINDIR  ?= $(HOME)/bin

# Go-Caches ebenfalls unter $(OUT) halten, nicht im Home-Verzeichnis.
export GOCACHE     := $(OUT)/.cache/go-build
export GOMODCACHE  := $(OUT)/.cache/gomod
export GOPATH      := $(OUT)/.cache/gopath
export XDG_CONFIG_HOME := $(OUT)/.cache/config
export CGO_ENABLED := 0
export GOTOOLCHAIN := local

.PHONY: all build test vet install install-all clean

all: vet test build

build:
	go build -trimpath -ldflags "-s -w -X main.version=$(VERSION)" -o $(OUT)/amtctl ./cmd/amtctl
	@# lokal immer nach ~/bin (atomar ersetzen)
	install -D -m 0755 $(OUT)/amtctl $(BINDIR)/.amtctl.new && mv $(BINDIR)/.amtctl.new $(BINDIR)/amtctl

test:
	go test ./...

vet:
	go vet ./...

# make install HOST=root@amt-host
install: build
	@test -n "$(HOST)" || (echo "HOST=user@host angeben" >&2; exit 1)
	scp -q $(OUT)/amtctl $(HOST):/usr/local/sbin/amtctl.new
	ssh $(HOST) 'chmod 0755 /usr/local/sbin/amtctl.new && mv /usr/local/sbin/amtctl.new /usr/local/sbin/amtctl'

# make install-all: alle Hosts aus HOSTS
install-all: build
	@for h in $(HOSTS); do $(MAKE) --no-print-directory install HOST=$$h || exit 1; done

clean:
	rm -f $(OUT)/amtctl
