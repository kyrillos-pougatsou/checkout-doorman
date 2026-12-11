// Command doorman-edge is the public entry point of Checkout Doorman: it
// terminates TLS, fingerprints client connections, isolates and rate-limits
// the server API and the browser collector, and proxies to the Core API.
//
// Configuration comes from the environment, see edge.ConfigFromEnv.
package main

import (
	"context"
	"flag"
	"log"
	"os"
	"os/signal"
	"syscall"

	"checkoutdoorman.com/edge/internal/edge"
)

func main() {
	httpListen := flag.String("http-listen", "",
		"serve plain HTTP on this address only (e.g. 127.0.0.1:0); no TLS, for local testing")
	flag.Parse()

	// The service manager adds timestamps.
	log.SetFlags(0)
	log.SetPrefix("doorman-edge: ")

	cfg, err := edge.ConfigFromEnv(os.Getenv)
	if err != nil {
		log.Fatalf("configuration: %v", err)
	}
	if *httpListen != "" {
		cfg.DevHTTPListen = *httpListen
	}
	if cfg.EdgeSecret == "" {
		log.Print("DOORMAN_EDGE_SECRET is not set: the Core API trusts this edge only over its Unix socket")
	}

	e, err := edge.New(cfg, log.Printf)
	if err != nil {
		log.Fatalf("configuration: %v", err)
	}

	ctx, stop := signal.NotifyContext(context.Background(), syscall.SIGINT, syscall.SIGTERM)
	defer stop()
	if err := e.Run(ctx); err != nil {
		log.Fatal(err)
	}
	log.Print("stopped")
}
