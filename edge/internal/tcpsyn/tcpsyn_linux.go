//go:build linux

package tcpsyn

import (
	"errors"
	"fmt"
	"sync"
	"sync/atomic"

	"golang.org/x/sys/unix"
)

// snapLen covers an IPv6 header plus a TCP header with every option byte.
const snapLen = 128

// Capture is a running passive SYN capture.
type Capture struct {
	fd      int
	stopped atomic.Bool
	done    sync.WaitGroup
}

// Start opens an AF_PACKET socket that sees only inbound TCP SYNs addressed
// to dstPort and records them in store. It needs CAP_NET_RAW; without it an
// error is returned and the caller runs without SYN fingerprints.
func Start(dstPort uint16, store *Store) (*Capture, error) {
	filter, err := Filter(dstPort, snapLen)
	if err != nil {
		return nil, fmt.Errorf("tcpsyn: assemble filter: %w", err)
	}
	// Protocol 0 keeps the socket silent until it is bound, so nothing is
	// queued before the filter is in place.
	fd, err := unix.Socket(unix.AF_PACKET, unix.SOCK_DGRAM|unix.SOCK_CLOEXEC, 0)
	if err != nil {
		if errors.Is(err, unix.EPERM) || errors.Is(err, unix.EACCES) {
			return nil, fmt.Errorf("tcpsyn: packet socket needs CAP_NET_RAW: %w", err)
		}
		return nil, fmt.Errorf("tcpsyn: packet socket: %w", err)
	}

	prog := make([]unix.SockFilter, len(filter))
	for i, ins := range filter {
		prog[i] = unix.SockFilter{Code: ins.Op, Jt: ins.Jt, Jf: ins.Jf, K: ins.K}
	}
	fprog := unix.SockFprog{Len: uint16(len(prog)), Filter: &prog[0]}
	if err := unix.SetsockoptSockFprog(fd, unix.SOL_SOCKET, unix.SO_ATTACH_FILTER, &fprog); err != nil {
		unix.Close(fd)
		return nil, fmt.Errorf("tcpsyn: attach filter: %w", err)
	}
	// A receive timeout lets the reader notice Close.
	timeout := unix.Timeval{Sec: 1}
	if err := unix.SetsockoptTimeval(fd, unix.SOL_SOCKET, unix.SO_RCVTIMEO, &timeout); err != nil {
		unix.Close(fd)
		return nil, fmt.Errorf("tcpsyn: set receive timeout: %w", err)
	}
	if err := unix.Bind(fd, &unix.SockaddrLinklayer{Protocol: htons(unix.ETH_P_ALL)}); err != nil {
		unix.Close(fd)
		return nil, fmt.Errorf("tcpsyn: bind packet socket: %w", err)
	}

	c := &Capture{fd: fd}
	c.done.Add(1)
	go c.loop(dstPort, store)
	return c, nil
}

func (c *Capture) loop(dstPort uint16, store *Store) {
	defer c.done.Done()
	defer unix.Close(c.fd)
	buf := make([]byte, 256)
	for !c.stopped.Load() {
		n, from, err := unix.Recvfrom(c.fd, buf, 0)
		if err != nil {
			if err == unix.EINTR || err == unix.EAGAIN || err == unix.ENETDOWN {
				continue
			}
			return
		}
		// Packets this host sends are visible to the socket as well.
		if ll, ok := from.(*unix.SockaddrLinklayer); ok && ll.Pkttype == unix.PACKET_OUTGOING {
			continue
		}
		if src, info, ok := Parse(buf[:n], dstPort); ok {
			store.Put(src, info)
		}
	}
}

// Close stops the capture and waits for its reader to exit.
func (c *Capture) Close() error {
	if c == nil {
		return nil
	}
	c.stopped.Store(true)
	c.done.Wait()
	return nil
}

func htons(v uint16) uint16 { return v<<8 | v>>8 }
