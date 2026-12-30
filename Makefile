SHELL := /bin/sh

BINARY := bin/xtun
BPF_DIR := internal/network/control/internal/kern

GO ?= go
.PHONY: all generate-bpf tidy fmt vet build clean run check

all: build

generate-bpf:
	$(GO) generate ./$(BPF_DIR)

tidy:
	$(GO) mod tidy

fmt:
	$(GO) fmt ./...

vet: generate-bpf
	$(GO) vet ./...

build: generate-bpf
	CGO_ENABLED=0 $(GO) build -trimpath -ldflags "-w -s" -o $(BINARY) ./cmd/xtun

check: vet build

run: build
	sudo ./$(BINARY)

clean:
	$(GO) clean
	$(RM) $(BINARY)
	$(RM) $(BPF_DIR)/redirect_bpfel.go $(BPF_DIR)/redirect_bpfeb.go
	$(RM) $(BPF_DIR)/redirect_bpfel.o $(BPF_DIR)/redirect_bpfeb.o
