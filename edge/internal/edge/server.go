package edge

import (
	"bytes"
	"context"
	"crypto/tls"
	"errors"
	"fmt"
	"io"
	"log"
	"net"
	"net/http"
	"sync"
	"time"

	"golang.org/x/crypto/acme"
	"golang.org/x/crypto/acme/autocert"
	"golang.org/x/net/http2"

	"checkoutdoorman.com/edge/internal/fingerprint"
	"checkoutdoorman.com/edge/internal/tcpsyn"
	"checkoutdoorman.com/edge/ipintel"
)

const shutdownGrace = 10 * time.Second

// newHTTPServer returns a server for the proxy handler with the timeouts
// every public listener shares. WriteTimeout is left unset on purpose: MCP
// responses stream for as long as the session lasts.
func (e *Edge) newHTTPServer() *http.Server {
	return &http.Server{
		Handler:           e,
		ConnContext:       ConnContext,
		ReadHeaderTimeout: 5 * time.Second,
		IdleTimeout:       120 * time.Second,
		MaxHeaderBytes:    32 << 10,
		ErrorLog:          log.New(serverLogFilter{e.logf}, "", 0),
	}
}

// serverLogFilter passes the HTTP server's own log lines on, except the ones
// every scanner on the internet produces: failed TLS handshakes and refused
// server names.
type serverLogFilter struct {
	logf func(format string, args ...any)
}

func (f serverLogFilter) Write(line []byte) (int, error) {
	if !bytes.Contains(line, []byte("TLS handshake error")) {
		f.logf("%s", bytes.TrimRight(line, "\n"))
	}
	return len(line), nil
}

// ServePlain serves the proxy over plain HTTP on ln until ctx is done. It is
// the development mode: without TLS there is no JA4, HTTP/2 or SYN
// fingerprint, everything else behaves as in production.
func (e *Edge) ServePlain(ctx context.Context, ln net.Listener) error {
	srv := e.newHTTPServer()
	return serveUntil(ctx, srv, plainListener{ln})
}

// ServeTLS serves the proxy on ln, a plain TCP listener, until ctx is done.
// Every connection has its ClientHello inspected before the TLS handshake and
// its HTTP/2 opening observed after it. syn may be nil.
func (e *Edge) ServeTLS(ctx context.Context, ln net.Listener, tlsConfig *tls.Config, syn *tcpsyn.Store) error {
	srv := e.newHTTPServer()
	srv.TLSConfig = tlsConfig.Clone()
	// A TLS 1.3 client that resumes a session adds a pre-shared-key extension
	// to its ClientHello, which changes its JA4. Without tickets every
	// ClientHello is a full one and a client keeps one fingerprint. A full
	// TLS 1.3 handshake costs no extra round trip.
	srv.TLSConfig.SessionTicketsDisabled = true
	h2 := &http2.Server{MaxConcurrentStreams: 250, IdleTimeout: 120 * time.Second}
	if err := http2.ConfigureServer(srv, h2); err != nil {
		return err
	}
	// Same as the handler ConfigureServer installs, except that the
	// connection is wrapped so the client's first frames can be observed.
	srv.TLSNextProto[http2.NextProtoTLS] = func(hs *http.Server, c *tls.Conn, h http.Handler) {
		var connCtx context.Context
		if bc, ok := h.(interface{ BaseContext() context.Context }); ok {
			connCtx = bc.BaseContext()
		}
		var conn net.Conn = c
		if meta := metaOfConn(c); meta != nil {
			conn = &h2Conn{Conn: c, meta: meta, parser: new(fingerprint.H2Parser)}
		}
		h2.ServeConn(conn, &http2.ServeConnOpts{Context: connCtx, Handler: h, BaseConfig: hs})
	}
	peek := NewPeekListener(ln, syn)
	return serveUntil(ctx, srv, tls.NewListener(peek, srv.TLSConfig))
}

func serveUntil(ctx context.Context, srv *http.Server, ln net.Listener) error {
	errc := make(chan error, 1)
	go func() { errc <- srv.Serve(ln) }()
	select {
	case err := <-errc:
		return err
	case <-ctx.Done():
	}
	shutdownCtx, cancel := context.WithTimeout(context.Background(), shutdownGrace)
	defer cancel()
	if err := srv.Shutdown(shutdownCtx); err != nil {
		srv.Close()
	}
	<-errc
	return nil
}

// TLSConfig returns the TLS configuration of the public listener and, when
// certificates come from ACME, the manager whose HTTP-01 handler belongs on
// port 80.
func (e *Edge) TLSConfig() (*tls.Config, *autocert.Manager, error) {
	base := &tls.Config{
		MinVersion: tls.VersionTLS12,
		NextProtos: []string{http2.NextProtoTLS, "http/1.1"},
	}
	if e.cfg.TLSCertFile != "" {
		cert, err := tls.LoadX509KeyPair(e.cfg.TLSCertFile, e.cfg.TLSKeyFile)
		if err != nil {
			return nil, nil, fmt.Errorf("edge: load TLS certificate: %w", err)
		}
		base.Certificates = []tls.Certificate{cert}
		return base, nil, nil
	}

	manager := &autocert.Manager{
		Prompt:     autocert.AcceptTOS,
		Cache:      autocert.DirCache(e.cfg.ACMECacheDir),
		HostPolicy: e.policy.Allow,
		Email:      e.cfg.ACMEEmail,
	}
	if e.cfg.ACMEDirectoryURL != "" {
		manager.Client = &acme.Client{DirectoryURL: e.cfg.ACMEDirectoryURL}
	}
	base.NextProtos = append(base.NextProtos, acme.ALPNProto)
	base.GetCertificate = func(hello *tls.ClientHelloInfo) (*tls.Certificate, error) {
		// Checked before the manager is involved at all: a name that is not
		// served costs one map lookup, not a certificate cache read.
		name := normalizeHost(hello.ServerName)
		ctx := hello.Context()
		if ctx == nil {
			ctx = context.Background()
		}
		if err := e.policy.Allow(ctx, name); err != nil {
			return nil, err
		}
		return manager.GetCertificate(hello)
	}
	return base, manager, nil
}

// RedirectHandler answers plain-HTTP requests with a permanent redirect to
// HTTPS, sending "www." hosts straight to their apex domain.
func (e *Edge) RedirectHandler() http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		host := normalizeHost(r.Host)
		if !validDomainName(host) {
			http.Error(w, "bad request", http.StatusBadRequest)
			return
		}
		if target, ok := e.redirects[host]; ok {
			host = target
		}
		w.Header().Set("Connection", "close")
		http.Redirect(w, r, "https://"+host+r.URL.RequestURI(), http.StatusMovedPermanently)
	})
}

// StartBackground runs the periodic work of the handler until ctx is done:
// bucket eviction, SDK reload on change, IP index reload.
func (e *Edge) StartBackground(ctx context.Context) {
	if _, err := e.sdk.Reload(); err != nil {
		e.logf("sdk: %v (retrying in the background)", err)
	} else {
		e.logf("sdk: loaded %s (%s)", e.cfg.SDKPath, e.sdk.Integrity())
	}
	go e.sdk.Watch(ctx, 2*time.Second, e.logf)
	go RunJanitor(ctx, 30*time.Second,
		e.decideKeys, e.decideAnon, e.decideGuard, e.collectSites, e.collectIPs, e.mcpIPs)
	go e.watchIPIndex(ctx)
	go e.logStats(ctx, time.Minute)
}

func (e *Edge) watchIPIndex(ctx context.Context) {
	if e.cfg.IPIndexPath == "" {
		return
	}
	ticker := time.NewTicker(time.Minute)
	defer ticker.Stop()
	warned := false
	for {
		if reader := e.ipIntel.Load(); reader == nil {
			opened, err := ipintel.OpenHot(e.cfg.IPIndexPath)
			switch {
			case err == nil:
				e.ipIntel.Store(opened)
				e.logf("ip index: loaded %s", e.cfg.IPIndexPath)
			case !warned:
				warned = true
				e.logf("ip index: %v (carrier NAT widening is off until it loads)", err)
			}
		} else if changed, err := reader.ReloadIfChanged(); err != nil {
			e.logf("ip index: reload failed: %v", err)
		} else if changed {
			e.logf("ip index: reloaded %s", e.cfg.IPIndexPath)
		}
		select {
		case <-ctx.Done():
			return
		case <-ticker.C:
		}
	}
}

func (e *Edge) logStats(ctx context.Context, every time.Duration) {
	ticker := time.NewTicker(every)
	defer ticker.Stop()
	var last [5]uint64
	for {
		select {
		case <-ctx.Done():
			return
		case <-ticker.C:
		}
		var cur [5]uint64
		cur[0], cur[1] = e.decideKeys.Counts()
		cur[2], _ = e.collectSites.Counts()
		_, ipLimited := e.collectIPs.Counts()
		_, siteLimited := e.collectSites.Counts()
		cur[3] = ipLimited + siteLimited
		cur[4] = e.decide.inflight.shed.Load() + e.collect.inflight.shed.Load() + e.mcp.inflight.shed.Load()
		if cur != last {
			e.logf("stats: decide allowed=%d limited=%d | collect allowed=%d limited=%d | shed=%d",
				cur[0]-last[0], cur[1]-last[1], cur[2]-last[2], cur[3]-last[3], cur[4]-last[4])
			last = cur
		}
	}
}

// Run opens the listeners described by the configuration and serves until
// ctx is done or a listener fails.
func (e *Edge) Run(ctx context.Context) error {
	ctx, cancel := context.WithCancel(ctx)
	defer cancel()
	defer e.CloseIdle()
	e.StartBackground(ctx)

	if e.cfg.DevHTTPListen != "" {
		ln, err := net.Listen("tcp", e.cfg.DevHTTPListen)
		if err != nil {
			return err
		}
		e.logf("listening on http://%s (development mode, no TLS)", ln.Addr())
		return e.ServePlain(ctx, ln)
	}

	tlsConfig, manager, err := e.TLSConfig()
	if err != nil {
		return err
	}
	httpsLn, err := net.Listen("tcp", e.cfg.HTTPSListen)
	if err != nil {
		return err
	}

	var syn *tcpsyn.Store
	if e.cfg.TCPSyn {
		store := tcpsyn.NewStore()
		port := httpsLn.Addr().(*net.TCPAddr).Port
		capture, err := tcpsyn.Start(uint16(port), store)
		if err != nil {
			e.logf("tcp syn capture is off: %v", err)
		} else {
			defer capture.Close()
			syn = store
			e.logf("tcp syn capture on port %d", port)
		}
	}

	var wg sync.WaitGroup
	errc := make(chan error, 2)
	serve := func(name string, fn func() error) {
		wg.Add(1)
		go func() {
			defer wg.Done()
			if err := fn(); err != nil && !errors.Is(err, http.ErrServerClosed) {
				errc <- fmt.Errorf("%s listener: %w", name, err)
				cancel()
			}
		}()
	}

	e.logf("listening on https://%s", httpsLn.Addr())
	serve("https", func() error { return e.ServeTLS(ctx, httpsLn, tlsConfig, syn) })

	if e.cfg.HTTPListen != "" {
		httpLn, err := net.Listen("tcp", e.cfg.HTTPListen)
		if err != nil {
			cancel()
			wg.Wait()
			return err
		}
		handler := e.RedirectHandler()
		if manager != nil {
			handler = manager.HTTPHandler(handler)
		}
		srv := &http.Server{
			Handler:           handler,
			ReadHeaderTimeout: 5 * time.Second,
			ReadTimeout:       10 * time.Second,
			WriteTimeout:      10 * time.Second,
			IdleTimeout:       30 * time.Second,
			MaxHeaderBytes:    16 << 10,
			ErrorLog:          log.New(io.Discard, "", 0),
		}
		e.logf("listening on http://%s (ACME challenges and redirects)", httpLn.Addr())
		serve("http", func() error { return serveUntil(ctx, srv, httpLn) })
	}

	wg.Wait()
	select {
	case err := <-errc:
		return err
	default:
		return nil
	}
}
