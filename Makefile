GO ?= go
LDFLAGS ?= -s -w
BIN_DIR := bin
EXE :=
ifeq ($(OS),Windows_NT)
EXE := .exe
endif
BINARY := $(BIN_DIR)/kfuse$(EXE)
SERVER_BINARY := $(BIN_DIR)/kfuse-server$(EXE)

.PHONY: all build build-server test test-race vet fmt install clean install-script demo

all: build build-server

build:
	@mkdir -p $(BIN_DIR)
	$(GO) build -trimpath -ldflags="$(LDFLAGS)" -o $(BINARY) ./cmd/kfuse

build-server:
	@mkdir -p $(BIN_DIR)
	$(GO) build -trimpath -ldflags="$(LDFLAGS)" -o $(SERVER_BINARY) ./cmd/kfuse-server

test:
	$(GO) test -count=1 ./...

test-race:
	$(GO) test -race -count=1 ./...

vet:
	$(GO) vet ./...

fmt:
	gofmt -w .

install:
	$(GO) install -trimpath -ldflags="$(LDFLAGS)" ./cmd/kfuse

# Validate the release installer without touching the network. The test builds
# a local fake release tree and checks the SHA-256 failure path as well.
install-script:
	sh -n scripts/install.sh
	sh -n scripts/install_test.sh
	sh scripts/install_test.sh

# Record assets/demo.gif with Charmbracelet VHS (requires vhs on PATH).
demo:
	sh scripts/record-demo.sh

clean:
	rm -rf $(BIN_DIR) coverage.out
