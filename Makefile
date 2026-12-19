GO ?= go
GOFLAGS_BUILD ?= -trimpath -buildvcs=false
LDFLAGS ?= -s -w -buildid= -X main.version=0.3.7
BIN_DIR := bin
EXE :=
ifeq ($(OS),Windows_NT)
EXE := .exe
MKDIR = if not exist "$(BIN_DIR)" mkdir "$(BIN_DIR)"
RMDIR = if exist "$(BIN_DIR)" rmdir /s /q "$(BIN_DIR)"
RM = if exist coverage.out del /q coverage.out
else
MKDIR = mkdir -p "$(BIN_DIR)"
RMDIR = rm -rf "$(BIN_DIR)"
RM = rm -f coverage.out
endif
BINARY := $(BIN_DIR)/kfuse$(EXE)

.PHONY: all build test test-race vet fmt install clean install-script demo

all: build

build:
	@$(MKDIR)
	$(GO) build $(GOFLAGS_BUILD) -ldflags="$(LDFLAGS)" -o $(BINARY) ./cmd/kfuse

test:
	$(GO) test -count=1 ./...

test-race:
	$(GO) test -race -count=1 ./...

vet:
	$(GO) vet ./...

fmt:
	gofmt -w .

install:
	$(GO) install $(GOFLAGS_BUILD) -ldflags="$(LDFLAGS)" ./cmd/kfuse

# Validate the release installer without touching the network. The test builds
# a local fake release tree and checks the SHA-256 failure path as well.
install-script:
	sh -n scripts/install.sh
	sh -n scripts/install_test.sh
	sh scripts/install_test.sh

# Render assets/demo.gif from the real v0.4.0 flow (Go + Python/Pillow).
demo:
	sh scripts/record-demo.sh

clean:
	@$(RMDIR)
	@$(RM)
