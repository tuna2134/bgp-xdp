// Package bpf contains the compiled XDP program and the Go types generated
// from its BTF metadata.
//
// The generated files (xdp_flowspec_bpfel.go and xdp_flowspec_bpfel.o) are
// checked in so that a plain `go build` works without clang.  Regenerate them
// with `make generate` (or `go generate ./internal/xdp/bpf/...`) after editing
// bpf/xdp_flowspec.c.
package bpf

//go:generate go run github.com/cilium/ebpf/cmd/bpf2go -cc clang -target bpfel -cflags "-O2 -g -Wall -Werror -mcpu=v3" xdpFlowspec ../../../bpf/xdp_flowspec.c
