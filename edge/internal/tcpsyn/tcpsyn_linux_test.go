//go:build linux

package tcpsyn

import (
	"net"
	"net/netip"
	"testing"
	"time"
)

// TestCaptureLoopback observes a real handshake on the loopback interface.
// It needs CAP_NET_RAW and is skipped without it, which is also the path the
// edge takes in production when the capability is missing.
func TestCaptureLoopback(t *testing.T) {
	ln, err := net.Listen("tcp4", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer ln.Close()
	port := uint16(ln.Addr().(*net.TCPAddr).Port)

	store := NewStore()
	capture, err := Start(port, store)
	if err != nil {
		t.Skipf("no packet capture here: %v", err)
	}
	defer capture.Close()

	conn, err := net.Dial("tcp4", ln.Addr().String())
	if err != nil {
		t.Fatal(err)
	}
	defer conn.Close()
	local := conn.LocalAddr().(*net.TCPAddr).AddrPort()
	key := netip.AddrPortFrom(local.Addr().Unmap(), local.Port())

	deadline := time.Now().Add(3 * time.Second)
	for {
		if info, ok := store.Lookup(key); ok {
			if info.OS() != OSLinuxAndroid || info.MSS == 0 || info.InitTTL != 64 {
				t.Fatalf("unexpected SYN of the local Linux stack: %+v", info)
			}
			t.Logf("captured %s", info.HeaderValue())
			break
		}
		if time.Now().After(deadline) {
			t.Fatal("the SYN was not captured")
		}
		time.Sleep(10 * time.Millisecond)
	}
	if puts, _ := store.Stats(); puts != 1 {
		t.Fatalf("%d SYNs recorded for one connection, want 1 (outgoing copies must be skipped)", puts)
	}
}
