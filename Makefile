GO ?= go
CLANG ?= clang
BIN_DIR := bin
GOBGP_VERSION ?= v3.33.0
BPF2GO_STRIP ?= $(shell command -v llvm-strip 2>/dev/null || command -v llvm-strip-18 2>/dev/null || true)

.PHONY: all build generate test vet fmt check e2e clean

all: build

build:
	mkdir -p $(BIN_DIR)
	CGO_ENABLED=0 $(GO) build -trimpath -o $(BIN_DIR)/bgpxdp ./cmd/bgpxdp

# Regenerate internal/xdp/bpf/xdpflowspec_bpfel.{go,o} from bpf/xdp_flowspec.c.
# The generated files are committed so that `go build` does not need clang.
generate:
	@command -v $(CLANG) >/dev/null || { echo "error: $(CLANG) not found (needed to build bpf/xdp_flowspec.c)"; exit 1; }
	@test -n "$(BPF2GO_STRIP)" || echo "warning: llvm-strip not found; bpf2go may fail (set BPF2GO_STRIP=...)"
	BPF2GO_STRIP="$(BPF2GO_STRIP)" GOPACKAGE=bpf $(GO) generate ./internal/xdp/bpf/...

test:
	$(GO) test ./...

vet:
	$(GO) vet ./...

fmt:
	gofmt -w cmd internal test

check: vet test

# Privileged end-to-end test: veth pair + real XDP attach + gobgp CLI.
# Requires docker and network access inside the container (to install iproute2).
e2e: build
	mkdir -p $(BIN_DIR)
	CGO_ENABLED=0 $(GO) build -trimpath -o $(BIN_DIR)/netprobe ./test/netprobe
	GOBIN=$(CURDIR)/$(BIN_DIR) CGO_ENABLED=0 $(GO) install github.com/osrg/gobgp/v3/cmd/gobgp@$(GOBGP_VERSION)
	docker run --rm --privileged \
		-v $(CURDIR)/$(BIN_DIR):/binaries:ro \
		-v $(CURDIR)/scripts/e2e.sh:/e2e.sh:ro \
		ubuntu:24.04 bash -c 'apt-get update -qq && DEBIAN_FRONTEND=noninteractive apt-get install -y -qq iproute2 && PATH=/binaries:/usr/sbin:/usr/bin:/sbin:/bin bash /e2e.sh'

clean:
	rm -rf $(BIN_DIR) coverage.out
