//go:build !linux

package tcpsyn

import "errors"

// Capture is a running passive SYN capture. It is never created on this
// platform.
type Capture struct{}

// Start reports that passive SYN capture is only implemented on Linux; the
// edge then runs without SYN fingerprints.
func Start(dstPort uint16, store *Store) (*Capture, error) {
	return nil, errors.New("tcpsyn: passive SYN capture is only available on Linux")
}

// Close is a no-op.
func (c *Capture) Close() error { return nil }
