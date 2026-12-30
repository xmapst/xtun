SHELL := /bin/sh

BINARY := bin/xtun
BPF_DIR := internal/kern

GO ?= go
PYTHON ?= python3

.PHONY: all generate-bpf tidy fmt vet build clean run check bench-dataplane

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

bench-dataplane: build
	$(PYTHON) scripts/dataplane.py ./$(BINARY) $(BENCH_FLAGS)

run: build
	sudo ./$(BINARY)

clean:
	$(GO) clean
	$(RM) $(BINARY)
	$(RM) $(BPF_DIR)/redirect_bpfel.go $(BPF_DIR)/redirect_bpfeb.go
	$(RM) $(BPF_DIR)/redirect_bpfel.o $(BPF_DIR)/redirect_bpfeb.o
