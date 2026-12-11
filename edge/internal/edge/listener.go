package edge

import (
	"context"
	"crypto/tls"
	"errors"
	"net"
	"net/netip"
	"sync"
	"sync/atomic"
	"time"

	"checkoutdoorman.com/edge/internal/fingerprint"
	"checkoutdoorman.com/edge/internal/tcpsyn"
)

const (
	// peekTimeout bounds how long a new connection may take to deliver its
	// ClientHello.
	peekTimeout = 2 * time.Second
	// peekMaxBytes bounds how much of a connection is buffered for it.
	peekMaxBytes = 16 << 10
	// peekInitialBuffer holds a typical ClientHello, including one with a
	// post-quantum key share, in a single read.
	peekInitialBuffer = 2048
	// maxPendingPeeks bounds connections that are still sending their
	// ClientHello; beyond it the accept loop waits.
	maxPendingPeeks = 8192
)

// ConnMeta is what the edge learned about a client connection before the
// first request. It is attached to the context of every request on the
// connection.
type ConnMeta struct {
	// Remote is the peer of the TCP connection, IPv4-mapped addresses
	// unmapped.
	Remote netip.AddrPort
	// RemoteIP is Remote's address in text form.
	RemoteIP string
	// SNI and JA4 come from the TLS ClientHello; empty without TLS.
	SNI string
	JA4 string
	// TCPOS is "<os family>|dm_tcpsyn_..." when the SYN was captured.
	TCPOS string

	h2 atomic.Pointer[string]
}

// H2 returns the HTTP/2 fingerprint of the connection, or "" over HTTP/1.x
// and before the first request.
func (m *ConnMeta) H2() string {
	if m == nil {
		return ""
	}
	if s := m.h2.Load(); s != nil {
		return *s
	}
	return ""
}

type connMetaKey struct{}

// MetaFromContext returns the connection details attached by ConnContext.
func MetaFromContext(ctx context.Context) *ConnMeta {
	meta, _ := ctx.Value(connMetaKey{}).(*ConnMeta)
	return meta
}

// WithMeta attaches meta to ctx.
func WithMeta(ctx context.Context, meta *ConnMeta) context.Context {
	return context.WithValue(ctx, connMetaKey{}, meta)
}

// ConnContext is the http.Server hook that exposes a connection's ConnMeta
// to its requests.
func ConnContext(ctx context.Context, c net.Conn) context.Context {
	if meta := metaOfConn(c); meta != nil {
		return WithMeta(ctx, meta)
	}
	return ctx
}

func metaOfConn(c net.Conn) *ConnMeta {
	for i := 0; i < 4 && c != nil; i++ {
		switch v := c.(type) {
		case *metaConn:
			return v.meta
		case *tls.Conn:
			c = v.NetConn()
		default:
			return nil
		}
	}
	return nil
}

// metaConn is a client connection that first replays the bytes consumed
// while peeking and carries the ConnMeta derived from them.
type metaConn struct {
	net.Conn
	meta    *ConnMeta
	pending []byte  // peeked bytes not yet handed to the reader
	pooled  *[]byte // pooled backing array of pending, nil when it is not pooled
}

func (c *metaConn) Read(p []byte) (int, error) {
	if len(c.pending) > 0 {
		n := copy(p, c.pending)
		c.pending = c.pending[n:]
		if len(c.pending) == 0 {
			c.releaseBuffer()
		}
		return n, nil
	}
	return c.Conn.Read(p)
}

func (c *metaConn) releaseBuffer() {
	c.pending = nil
	if c.pooled != nil {
		peekBuffers.Put(c.pooled)
		c.pooled = nil
	}
}

var peekBuffers = sync.Pool{New: func() any {
	b := make([]byte, peekInitialBuffer)
	return &b
}}

func newConnMeta(c net.Conn) *ConnMeta {
	meta := &ConnMeta{Remote: remoteAddrPort(c)}
	if meta.Remote.IsValid() {
		meta.RemoteIP = meta.Remote.Addr().String()
	}
	return meta
}

func remoteAddrPort(c net.Conn) netip.AddrPort {
	if tcp, ok := c.RemoteAddr().(*net.TCPAddr); ok {
		ap := tcp.AddrPort()
		return netip.AddrPortFrom(ap.Addr().Unmap().WithZone(""), ap.Port())
	}
	if ap, err := netip.ParseAddrPort(c.RemoteAddr().String()); err == nil {
		return netip.AddrPortFrom(ap.Addr().Unmap().WithZone(""), ap.Port())
	}
	return netip.AddrPort{}
}

// PeekListener wraps the TCP listener of the TLS port. For every accepted
// connection it reads the ClientHello under a deadline, derives SNI and JA4,
// looks up the SYN fingerprint of the peer and hands the connection on with
// those bytes queued for replay, so crypto/tls sees the untouched stream.
type PeekListener struct {
	net.Listener
	syn *tcpsyn.Store // nil without SYN capture

	ready   chan net.Conn
	pending chan struct{}
	done    chan struct{}
	once    sync.Once

	// Rejected counts connections dropped before the TLS handshake: no
	// ClientHello in time, or not TLS at all.
	Rejected atomic.Uint64
}

// NewPeekListener starts peeking connections accepted from inner.
func NewPeekListener(inner net.Listener, syn *tcpsyn.Store) *PeekListener {
	l := &PeekListener{
		Listener: inner,
		syn:      syn,
		ready:    make(chan net.Conn, 256),
		pending:  make(chan struct{}, maxPendingPeeks),
		done:     make(chan struct{}),
	}
	go l.acceptLoop()
	return l
}

func (l *PeekListener) acceptLoop() {
	var backoff time.Duration
	for {
		c, err := l.Listener.Accept()
		if err != nil {
			select {
			case <-l.done:
				return
			default:
			}
			var ne net.Error
			if errors.As(err, &ne) && ne.Timeout() || isTemporary(err) {
				// Out of file descriptors and similar: retry with a delay.
				if backoff == 0 {
					backoff = 5 * time.Millisecond
				} else if backoff < time.Second {
					backoff *= 2
				}
				select {
				case <-time.After(backoff):
					continue
				case <-l.done:
					return
				}
			}
			l.Close()
			return
		}
		backoff = 0
		select {
		case l.pending <- struct{}{}:
		case <-l.done:
			c.Close()
			return
		}
		go l.peek(c)
	}
}

func isTemporary(err error) bool {
	var t interface{ Temporary() bool }
	return errors.As(err, &t) && t.Temporary()
}

func (l *PeekListener) peek(c net.Conn) {
	defer func() { <-l.pending }()
	mc, err := peekClientHello(c, l.syn)
	if err != nil {
		l.Rejected.Add(1)
		c.Close()
		return
	}
	select {
	case l.ready <- mc:
	case <-l.done:
		c.Close()
	}
}

// Accept returns the next connection whose ClientHello has been read.
func (l *PeekListener) Accept() (net.Conn, error) {
	select {
	case c := <-l.ready:
		return c, nil
	case <-l.done:
		return nil, net.ErrClosed
	}
}

// Close stops accepting connections.
func (l *PeekListener) Close() error {
	var err error
	l.once.Do(func() {
		close(l.done)
		err = l.Listener.Close()
	})
	return err
}

var errNotTLS = errors.New("edge: connection did not start with a TLS ClientHello")

// peekClientHello reads the first TLS record(s) of c, at most peekMaxBytes
// within peekTimeout, and returns the connection with those bytes queued for
// replay. A ClientHello that this package cannot parse but that is framed as
// one is passed through without a fingerprint; crypto/tls has the last word.
func peekClientHello(c net.Conn, syn *tcpsyn.Store) (*metaConn, error) {
	if err := c.SetReadDeadline(time.Now().Add(peekTimeout)); err != nil {
		return nil, err
	}
	pooled := peekBuffers.Get().(*[]byte)
	buf := *pooled
	release := func() {
		if pooled != nil {
			peekBuffers.Put(pooled)
			pooled = nil
		}
	}

	var (
		filled int
		msg    []byte
	)
	for {
		var need int
		var err error
		msg, need, err = fingerprint.HandshakeFromRecords(buf[:filled], nil, peekMaxBytes)
		if err != nil || need > peekMaxBytes {
			release()
			return nil, errNotTLS
		}
		if need == 0 {
			break
		}
		if need > len(buf) {
			grown := make([]byte, need)
			copy(grown, buf[:filled])
			release()
			buf = grown
		}
		n, err := c.Read(buf[filled:])
		filled += n
		if err != nil && filled < need {
			release()
			return nil, err
		}
	}

	meta := newConnMeta(c)
	if hello, err := fingerprint.ParseClientHello(msg); err == nil {
		meta.SNI = hello.SNI
		meta.JA4 = hello.JA4
	}
	if syn != nil && meta.Remote.IsValid() {
		if info, ok := syn.Lookup(meta.Remote); ok {
			meta.TCPOS = info.HeaderValue()
		}
	}
	if err := c.SetReadDeadline(time.Time{}); err != nil {
		release()
		return nil, err
	}
	return &metaConn{Conn: c, meta: meta, pending: buf[:filled], pooled: pooled}, nil
}

// plainListener attaches a ConnMeta to connections of the development HTTP
// listener, which has no TLS and therefore no ClientHello to inspect.
type plainListener struct {
	net.Listener
}

func (l plainListener) Accept() (net.Conn, error) {
	c, err := l.Listener.Accept()
	if err != nil {
		return nil, err
	}
	return &metaConn{Conn: c, meta: newConnMeta(c)}, nil
}

// h2Conn observes the first bytes a client sends on an HTTP/2 connection
// (after TLS) and publishes their fingerprint in the connection's ConnMeta.
// Embedding *tls.Conn keeps ConnectionState available to the HTTP/2 server.
type h2Conn struct {
	*tls.Conn
	meta   *ConnMeta
	parser *fingerprint.H2Parser // nil once the fingerprint is published
}

func (c *h2Conn) Read(p []byte) (int, error) {
	n, err := c.Conn.Read(p)
	// Only the connection's single reader goroutine gets here, and the
	// request handlers start after the frames they depend on were read, so
	// the fingerprint is published before the first handler looks for it.
	if c.parser != nil && n > 0 && c.parser.Feed(p[:n]) {
		if fp, ok := c.parser.Result(); ok {
			c.meta.h2.Store(&fp.Fingerprint)
		}
		c.parser = nil
	}
	return n, err
}
