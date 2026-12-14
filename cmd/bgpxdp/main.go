// Command bgpxdp enforces BGP FlowSpec (RFC 8955/8956) with eBPF/XDP.
//
// It embeds a GoBGP server, watches the FlowSpec best-path table and installs
// matching rules into an XDP program loaded with cilium/ebpf.
package main

import (
	"context"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"log/slog"
	"net"
	"net/http"
	"os"
	"os/signal"
	"strconv"
	"strings"
	"syscall"
	"time"

	"github.com/bgp-xdp/bgp-xdp/internal/control"
	"github.com/bgp-xdp/bgp-xdp/internal/flowspec"
	"github.com/bgp-xdp/bgp-xdp/internal/xdp/bpf"
)

var version = "dev"

type peerFlags []control.Peer

func (p *peerFlags) String() string {
	parts := make([]string, 0, len(*p))
	for _, peer := range *p {
		parts = append(parts, fmt.Sprintf("%s:%d", peer.Address, peer.ASN))
	}
	return strings.Join(parts, ",")
}

func (p *peerFlags) Set(v string) error {
	peer, err := parsePeer(v)
	if err != nil {
		return err
	}
	*p = append(*p, peer)
	return nil
}

func parsePeer(s string) (control.Peer, error) {
	host, port, err := net.SplitHostPort(strings.TrimSpace(s))
	if err != nil {
		return control.Peer{}, fmt.Errorf("invalid peer %q: want ADDRESS:ASN (IPv6 as [addr]:asn)", s)
	}
	if net.ParseIP(host) == nil {
		return control.Peer{}, fmt.Errorf("invalid peer address %q", host)
	}
	asn, err := strconv.ParseUint(port, 10, 32)
	if err != nil || asn == 0 {
		return control.Peer{}, fmt.Errorf("invalid peer ASN %q", port)
	}
	return control.Peer{Address: host, ASN: uint32(asn)}, nil
}

type config struct {
	iface       string
	xdpMode     string
	dryRun      bool
	asn         uint64
	routerID    string
	listenPort  int
	listenAddr  string
	grpcAddr    string
	httpAddr    string
	logLevel    string
	peers       peerFlags
	showVersion bool
}

func parseFlags(args []string) (*config, error) {
	cfg := &config{}
	fs := flag.NewFlagSet("bgpxdp", flag.ContinueOnError)
	fs.StringVar(&cfg.iface, "iface", "", "interface to attach the XDP program to (required unless --dry-run)")
	fs.StringVar(&cfg.xdpMode, "xdp-mode", "auto", "XDP attach mode: auto, native or generic")
	fs.BoolVar(&cfg.dryRun, "dry-run", false, "parse and log FlowSpec routes without loading XDP")
	fs.Uint64Var(&cfg.asn, "asn", 65000, "local BGP autonomous system number")
	fs.StringVar(&cfg.routerID, "router-id", "", "BGP router id (dotted-quad, required)")
	fs.IntVar(&cfg.listenPort, "bgp-listen-port", 179, "BGP listen port (-1 disables the listener)")
	fs.StringVar(&cfg.listenAddr, "bgp-listen-addr", "0.0.0.0", "BGP listen address")
	fs.StringVar(&cfg.grpcAddr, "grpc-addr", "127.0.0.1:50051", "gobgp gRPC API listen address (used by the gobgp CLI)")
	fs.StringVar(&cfg.httpAddr, "http-addr", "127.0.0.1:9900", "HTTP stats listen address (empty disables)")
	fs.StringVar(&cfg.logLevel, "log-level", "info", "log level: debug, info, warn or error")
	fs.Var(&cfg.peers, "peer", "BGP peer as ADDRESS:ASN (repeatable, IPv6 as [addr]:asn)")
	fs.BoolVar(&cfg.showVersion, "version", false, "print version and exit")
	if err := fs.Parse(args); err != nil {
		return nil, err
	}
	if cfg.showVersion {
		return cfg, nil
	}
	if cfg.asn == 0 || cfg.asn > 0xffffffff {
		return nil, errors.New("--asn must be between 1 and 4294967295")
	}
	if cfg.routerID == "" {
		return nil, errors.New("--router-id is required")
	}
	if cfg.listenPort < -1 || cfg.listenPort > 65535 {
		return nil, errors.New("--bgp-listen-port must be -1 or between 0 and 65535")
	}
	if cfg.dryRun && cfg.iface == "" {
		// Fine: dry-run only needs the BGP side.
	} else if cfg.iface == "" {
		return nil, errors.New("--iface is required (or use --dry-run)")
	}
	return cfg, nil
}

func main() {
	if err := run(os.Args[1:]); err != nil {
		fmt.Fprintf(os.Stderr, "bgpxdp: %v\n", err)
		os.Exit(1)
	}
}

func run(args []string) error {
	cfg, err := parseFlags(args)
	if err != nil {
		return err
	}
	if cfg.showVersion {
		fmt.Println(version)
		return nil
	}

	log := newLogger(cfg.logLevel)
	slog.SetDefault(log)

	mode, err := bpf.ParseMode(cfg.xdpMode)
	if err != nil {
		return err
	}
	log.Info("starting bgpxdp", "version", version, "iface", cfg.iface, "mode", mode, "dry_run", cfg.dryRun)

	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer stop()

	var node *bpf.Node
	if !cfg.dryRun {
		node, err = bpf.Open(bpf.Config{Interface: cfg.iface, Mode: mode, Logger: log})
		if err != nil {
			return fmt.Errorf("open xdp node: %w (need root/CAP_BPF+CAP_NET_ADMIN; use --dry-run to test the BGP side)", err)
		}
		defer func() {
			if err := node.Close(); err != nil {
				log.Warn("closing xdp node", "err", err)
			}
		}()
	}

	apply := func(rules []flowspec.Rule) error {
		if node == nil {
			for _, r := range rules {
				log.Info("dry-run rule", "nlri", r.Key(), "action", r.Action.String())
			}
			return nil
		}
		cs, err := node.Apply(rules)
		if err != nil {
			return err
		}
		log.Info("xdp rules applied",
			"added", cs.Added, "updated", cs.Updated, "removed", cs.Removed, "total", cs.Total)
		return nil
	}

	ctrl, err := control.Start(ctx, control.Config{
		ASN:           uint32(cfg.asn),
		RouterID:      cfg.routerID,
		ListenPort:    int32(cfg.listenPort),
		ListenAddress: cfg.listenAddr,
		GRPCAddr:      cfg.grpcAddr,
		Peers:         cfg.peers,
		Logger:        log,
		Apply:         apply,
	})
	if err != nil {
		return fmt.Errorf("start bgp controller: %w", err)
	}
	defer ctrl.Stop()

	var httpSrv *http.Server
	if cfg.httpAddr != "" {
		httpSrv, err = startHTTP(cfg.httpAddr, node, cfg.dryRun, log)
		if err != nil {
			return err
		}
	}

	<-ctx.Done()
	log.Info("shutting down")

	if httpSrv != nil {
		shutdownCtx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
		defer cancel()
		_ = httpSrv.Shutdown(shutdownCtx)
	}
	return nil
}

func newLogger(level string) *slog.Logger {
	var l slog.Level
	switch strings.ToLower(level) {
	case "debug":
		l = slog.LevelDebug
	case "warn":
		l = slog.LevelWarn
	case "error":
		l = slog.LevelError
	default:
		l = slog.LevelInfo
	}
	return slog.New(slog.NewTextHandler(os.Stderr, &slog.HandlerOptions{Level: l}))
}

func startHTTP(addr string, node *bpf.Node, dryRun bool, log *slog.Logger) (*http.Server, error) {
	mux := http.NewServeMux()
	mux.HandleFunc("GET /healthz", func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(http.StatusOK)
		_, _ = w.Write([]byte("ok\n"))
	})
	mux.HandleFunc("GET /stats", func(w http.ResponseWriter, r *http.Request) {
		if dryRun || node == nil {
			writeJSON(w, map[string]any{"dry_run": true})
			return
		}
		snap, err := node.Stats()
		if err != nil {
			http.Error(w, err.Error(), http.StatusInternalServerError)
			return
		}
		writeJSON(w, snap)
	})

	srv := &http.Server{Addr: addr, Handler: mux, ReadHeaderTimeout: 5 * time.Second}
	ln, err := net.Listen("tcp", addr)
	if err != nil {
		return nil, fmt.Errorf("listen stats HTTP on %s: %w", addr, err)
	}
	go func() {
		if err := srv.Serve(ln); err != nil && !errors.Is(err, http.ErrServerClosed) {
			log.Error("stats HTTP server stopped", "err", err)
		}
	}()
	log.Info("stats HTTP server listening", "addr", addr)
	return srv, nil
}

func writeJSON(w http.ResponseWriter, v any) {
	w.Header().Set("Content-Type", "application/json")
	enc := json.NewEncoder(w)
	enc.SetIndent("", "  ")
	if err := enc.Encode(v); err != nil {
		http.Error(w, err.Error(), http.StatusInternalServerError)
	}
}
