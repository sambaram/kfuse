GO ?= go
LDFLAGS ?= -s -w
BIN_DIR := bin
EXE :=
ifeq ($(OS),Windows_NT)
EXE := .exe
endif
BINARY := $(BIN_DIR)/kfuse$(EXE)

.PHONY: all build test test-race vet fmt install clean

all: build

build:
	@mkdir -p $(BIN_DIR)
	$(GO) build -trimpath -ldflags="$(LDFLAGS)" -o $(BINARY) ./cmd/kfuse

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

clean:
	rm -rf $(BIN_DIR) coverage.out
