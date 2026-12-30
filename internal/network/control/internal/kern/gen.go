// Package kern 嵌入 TC eBPF 程序，并提供 bpf2go 生成的 Go 绑定。
package kern

//go:generate go run github.com/cilium/ebpf/cmd/bpf2go -cc clang -cflags "-O2 -g -Wall" Redirect redirect.c
