// Command netprobe is a tiny UDP sender/receiver and HTTP client used by the
// end-to-end test.  It has no dependencies outside the standard library so it
// can run inside a minimal container.
package main

import (
	"flag"
	"fmt"
	"io"
	"net"
	"net/http"
	"os"
	"time"
)

func main() {
	if len(os.Args) < 2 {
		fatalf("usage: netprobe {serve|send|geturl} [flags]")
	}
	switch os.Args[1] {
	case "serve":
		serve(os.Args[2:])
	case "send":
		send(os.Args[2:])
	case "geturl":
		geturl(os.Args[2:])
	default:
		fatalf("unknown subcommand %q", os.Args[1])
	}
}

func serve(args []string) {
	fs := flag.NewFlagSet("serve", flag.ExitOnError)
	addr := fs.String("addr", ":9999", "listen address")
	timeout := fs.Duration("timeout", 3*time.Second, "how long to keep receiving")
	_ = fs.Parse(args)

	pc, err := net.ListenPacket("udp", *addr)
	if err != nil {
		fatalf("listen: %v", err)
	}
	defer pc.Close()

	deadline := time.Now().Add(*timeout)
	buf := make([]byte, 2048)
	received := 0
	for {
		if err := pc.SetReadDeadline(deadline); err != nil {
			fatalf("set deadline: %v", err)
		}
		n, _, err := pc.ReadFrom(buf)
		if err != nil {
			break
		}
		if n > 0 {
			received++
		}
	}
	fmt.Printf("received=%d\n", received)
}

func send(args []string) {
	fs := flag.NewFlagSet("send", flag.ExitOnError)
	addr := fs.String("addr", "127.0.0.1:9999", "destination address")
	count := fs.Int("count", 10, "number of datagrams")
	interval := fs.Duration("interval", 20*time.Millisecond, "interval between datagrams")
	_ = fs.Parse(args)

	conn, err := net.Dial("udp", *addr)
	if err != nil {
		fatalf("dial: %v", err)
	}
	defer conn.Close()

	for i := 0; i < *count; i++ {
		if _, err := conn.Write([]byte("bgpxdp-e2e")); err != nil {
			fatalf("send: %v", err)
		}
		time.Sleep(*interval)
	}
	fmt.Printf("sent=%d\n", *count)
}

func geturl(args []string) {
	fs := flag.NewFlagSet("geturl", flag.ExitOnError)
	url := fs.String("url", "http://127.0.0.1:9900/healthz", "URL to fetch")
	_ = fs.Parse(args)

	client := &http.Client{Timeout: 3 * time.Second}
	resp, err := client.Get(*url)
	if err != nil {
		fatalf("get %s: %v", *url, err)
	}
	defer resp.Body.Close()
	body, err := io.ReadAll(resp.Body)
	if err != nil {
		fatalf("read body: %v", err)
	}
	if resp.StatusCode != http.StatusOK {
		fatalf("unexpected status %d: %s", resp.StatusCode, body)
	}
	_, _ = os.Stdout.Write(body)
}

func fatalf(format string, args ...any) {
	fmt.Fprintf(os.Stderr, "netprobe: "+format+"\n", args...)
	os.Exit(1)
}
