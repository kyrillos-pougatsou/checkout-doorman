//go:build unix

// Package ipintel reads the immutable DMIP v1 IP intelligence index.
//
// The index is produced by the Node updater (packages/ip-intel) and replaced
// atomically with rename(2). This package maps the very same file read-only
// and shared, so its pages live once in the kernel page cache no matter how
// many processes use it. Lookups never allocate; the only heap memory a
// Reader owns is a sampled search index of a few tens of kilobytes.
//
// File layout (little-endian):
//
//	header, 64 bytes
//	   0..3   magic "DMIP"
//	   4..7   version        uint32 = 1
//	   8..15  built_at_unix  uint64
//	  16..19  v4_count       uint32
//	  20..23  v4_offset      uint32 = 64
//	  24..27  v6_count       uint32
//	  28..31  v6_offset      uint32 = 64 + v4_count*16
//	  32..35  crc32          uint32, CRC-32/IEEE of bytes [0,32) then [64,EOF)
//	  36..63  reserved zeros
//	IPv4 record, 16 bytes: start u32, end u32 (inclusive), asn u32, country [2]byte, flags u16
//	IPv6 record, 24 bytes: start u64, end u64 (inclusive, upper 64 address bits),
//	                       asn u32, country [2]byte, flags u16
//
// Both tables hold disjoint intervals sorted by start.
package ipintel

import (
	"encoding/binary"
	"errors"
	"fmt"
	"hash/crc32"
	"net/netip"
	"os"
	"runtime"
	"sync"
	"sync/atomic"
	"syscall"
	"time"
)

const (
	// DefaultPath is where the updater installs the index.
	DefaultPath = "/var/lib/doorman/ip-intel/ip-intel.bin"
	// PathEnv overrides DefaultPath for the updater and for every reader.
	PathEnv = "DOORMAN_IP_INDEX_PATH"

	formatVersion   = 1
	headerSize      = 64
	crcHeaderPrefix = 32
	crcOffset       = 32
	v4RecordSize    = 16
	v6RecordSize    = 24

	// One interval start out of every 1<<sampleShift is copied into a small
	// in-memory array. A lookup first narrows the search there (a few tens of
	// kilobytes that stay in the CPU cache) and then touches at most one
	// 64-record block of the mapped table.
	sampleShift = 6
)

// Flags is the per-interval classification bitmask.
type Flags uint16

const (
	// FlagHosting marks cloud, VPS, datacenter and colocation space.
	FlagHosting Flags = 1 << iota
	// FlagVPN marks commercial VPN exits.
	FlagVPN
	// FlagProxy marks open, anonymizing and public proxy exits.
	FlagProxy
	// FlagTor marks Tor exit nodes.
	FlagTor
	// FlagRelay marks privacy relay egress. The compiler never combines it
	// with FlagHosting or FlagVPN: relay users are ordinary consumers.
	FlagRelay
	// FlagMobileCGNAT marks RFC 6598 space and mobile carrier networks, where
	// one address fronts thousands of subscribers.
	FlagMobileCGNAT
	// FlagBogon marks loopback, private, documentation, link-local, multicast
	// and reserved space.
	FlagBogon

	// nonCorroborationFlags disqualify a subnet from graph corroboration.
	nonCorroborationFlags = FlagHosting | FlagVPN | FlagProxy | FlagTor | FlagRelay | FlagMobileCGNAT | FlagBogon
)

// Result is the outcome of a lookup. The zero-information result (address
// not covered by any interval, or an invalid address) has Found == false,
// ASN 0, country "XX" and no flags.
type Result struct {
	ASN     uint32
	Country [2]byte
	Flags   Flags
	Found   bool
}

// CountryCode returns the ISO 3166-1 alpha-2 country, "XX" when unknown.
func (r Result) CountryCode() string { return string(r.Country[:]) }

// Has reports whether every bit of flag is set.
func (r Result) Has(flag Flags) bool { return r.Flags&flag == flag }

// CorroborationEligible reports whether the address belongs to a clean
// residential or business subnet: no hosting, VPN, proxy, Tor, relay, CGNAT
// or bogon flag.
func (r Result) CorroborationEligible() bool { return r.Flags&nonCorroborationFlags == 0 }

// ResolvePath returns the index path: $DOORMAN_IP_INDEX_PATH or DefaultPath.
func ResolvePath() string {
	if p := os.Getenv(PathEnv); p != "" {
		return p
	}
	return DefaultPath
}

// Reader is an immutable view of one DMIP image. It is safe for concurrent
// use by any number of goroutines.
type Reader struct {
	data    []byte
	v4      []byte
	v6      []byte
	v4Count int
	v6Count int
	builtAt uint64
	mapped  bool

	v4Samples []uint32 // start of every (i << sampleShift)-th IPv4 interval
	v6Samples []uint64 // start of every (i << sampleShift)-th IPv6 interval
}

// Open maps the index at path read-only and validates it.
//
// The mapping is released by Close, or by the garbage collector once the
// Reader is unreachable. Because the updater replaces the file with rename(2)
// instead of rewriting it, an open Reader keeps a consistent image for as
// long as it lives.
func Open(path string) (*Reader, error) {
	f, err := os.Open(path)
	if err != nil {
		return nil, err
	}
	defer f.Close()
	info, err := f.Stat()
	if err != nil {
		return nil, err
	}
	size := info.Size()
	if !info.Mode().IsRegular() || size < headerSize || size != int64(int(size)) {
		return nil, fmt.Errorf("ipintel: %s is not a usable index file (%d bytes)", path, size)
	}
	data, err := syscall.Mmap(int(f.Fd()), 0, int(size), syscall.PROT_READ, syscall.MAP_SHARED)
	if err != nil {
		return nil, fmt.Errorf("ipintel: mmap %s: %w", path, err)
	}
	r, err := newReader(data)
	if err != nil {
		_ = syscall.Munmap(data)
		return nil, fmt.Errorf("ipintel: %s: %w", path, err)
	}
	r.mapped = true
	runtime.SetFinalizer(r, func(r *Reader) { _ = r.Close() })
	return r, nil
}

// NewFromBytes validates an in-memory DMIP image and serves lookups from it.
// The caller must not modify image afterwards.
func NewFromBytes(image []byte) (*Reader, error) {
	r, err := newReader(image)
	if err != nil {
		return nil, fmt.Errorf("ipintel: %w", err)
	}
	return r, nil
}

func newReader(data []byte) (*Reader, error) {
	if len(data) < headerSize {
		return nil, fmt.Errorf("image too small: %d bytes", len(data))
	}
	if string(data[0:4]) != "DMIP" {
		return nil, errors.New("bad magic number")
	}
	le := binary.LittleEndian
	if v := le.Uint32(data[4:]); v != formatVersion {
		return nil, fmt.Errorf("unsupported format version %d", v)
	}
	v4Count := uint64(le.Uint32(data[16:]))
	v4Offset := uint64(le.Uint32(data[20:]))
	v6Count := uint64(le.Uint32(data[24:]))
	v6Offset := uint64(le.Uint32(data[28:]))
	if v4Offset != headerSize || v6Offset != v4Offset+v4Count*v4RecordSize {
		return nil, errors.New("inconsistent table offsets")
	}
	if end := v6Offset + v6Count*v6RecordSize; end != uint64(len(data)) {
		return nil, fmt.Errorf("size mismatch: header implies %d bytes, image has %d", end, len(data))
	}
	sum := crc32.Update(crc32.ChecksumIEEE(data[:crcHeaderPrefix]), crc32.IEEETable, data[headerSize:])
	if stored := le.Uint32(data[crcOffset:]); stored != sum {
		return nil, fmt.Errorf("CRC mismatch: stored %08x, computed %08x", stored, sum)
	}
	r := &Reader{
		data:    data,
		v4:      data[v4Offset:v6Offset],
		v6:      data[v6Offset:],
		v4Count: int(v4Count),
		v6Count: int(v6Count),
		builtAt: le.Uint64(data[8:]),
	}
	r.v4Samples = make([]uint32, (r.v4Count+1<<sampleShift-1)>>sampleShift)
	for i := range r.v4Samples {
		r.v4Samples[i] = le.Uint32(r.v4[(i<<sampleShift)*v4RecordSize:])
	}
	r.v6Samples = make([]uint64, (r.v6Count+1<<sampleShift-1)>>sampleShift)
	for i := range r.v6Samples {
		r.v6Samples[i] = le.Uint64(r.v6[(i<<sampleShift)*v6RecordSize:])
	}
	return r, nil
}

// BuiltAt returns the time at which the image was compiled.
func (r *Reader) BuiltAt() time.Time { return time.Unix(int64(r.builtAt), 0) }

// Len returns the number of IPv4 and IPv6 intervals.
func (r *Reader) Len() (v4, v6 int) { return r.v4Count, r.v6Count }

// LookupIP returns the classification of addr without allocating. IPv4-mapped
// IPv6 addresses are looked up as IPv4; IPv6 is matched on its upper 64 bits.
func (r *Reader) LookupIP(addr netip.Addr) Result {
	res := Result{Country: [2]byte{'X', 'X'}}
	le := binary.LittleEndian
	switch {
	case addr.Is4() || addr.Is4In6():
		b := addr.As4()
		ip := binary.BigEndian.Uint32(b[:])
		// Both searches keep the invariant "interval at base starts at or
		// before ip" and halve the window with a conditional move instead of
		// a branch: random addresses would mispredict every other step.
		samples := r.v4Samples
		if len(samples) > 0 && samples[0] <= ip {
			// Block whose first interval starts at or before ip ...
			base, n := 0, len(samples)
			for n > 1 {
				half := n >> 1
				if samples[base+half] <= ip {
					base += half
				}
				n -= half
			}
			// ... then the last interval of that block starting at or before ip.
			table := r.v4
			base <<= sampleShift
			n = min(1<<sampleShift, r.v4Count-base)
			for n > 1 {
				half := n >> 1
				if le.Uint32(table[(base+half)*v4RecordSize:]) <= ip {
					base += half
				}
				n -= half
			}
			rec := table[base*v4RecordSize : (base+1)*v4RecordSize]
			if le.Uint32(rec[4:]) >= ip {
				res.ASN = le.Uint32(rec[8:])
				res.Country = [2]byte{rec[12], rec[13]}
				res.Flags = Flags(le.Uint16(rec[14:]))
				res.Found = true
			}
		}
	case addr.Is6():
		b := addr.As16()
		ip := binary.BigEndian.Uint64(b[:8])
		samples := r.v6Samples
		if len(samples) > 0 && samples[0] <= ip {
			base, n := 0, len(samples)
			for n > 1 {
				half := n >> 1
				if samples[base+half] <= ip {
					base += half
				}
				n -= half
			}
			table := r.v6
			base <<= sampleShift
			n = min(1<<sampleShift, r.v6Count-base)
			for n > 1 {
				half := n >> 1
				if le.Uint64(table[(base+half)*v6RecordSize:]) <= ip {
					base += half
				}
				n -= half
			}
			rec := table[base*v6RecordSize : (base+1)*v6RecordSize]
			if le.Uint64(rec[8:]) >= ip {
				res.ASN = le.Uint32(rec[16:])
				res.Country = [2]byte{rec[20], rec[21]}
				res.Flags = Flags(le.Uint16(rec[22:]))
				res.Found = true
			}
		}
	}
	// The tables point into the mapping, which the collector does not track:
	// keep r (and with it the mapping) alive until the last read is done.
	runtime.KeepAlive(r)
	return res
}

// Close unmaps the image. It must not be called while lookups on r may still
// be running; after Close every lookup reports no data. Closing is optional:
// an unreachable Reader is unmapped by the garbage collector.
func (r *Reader) Close() error {
	data, mapped := r.data, r.mapped
	r.data, r.v4, r.v6, r.v4Count, r.v6Count, r.mapped = nil, nil, nil, 0, 0, false
	r.v4Samples, r.v6Samples = nil, nil
	if !mapped {
		return nil
	}
	runtime.SetFinalizer(r, nil)
	return syscall.Munmap(data)
}

// fileID identifies one version of the index file.
type fileID struct {
	ino   uint64
	size  int64
	mtime time.Time
}

func statID(path string) (fileID, error) {
	info, err := os.Stat(path)
	if err != nil {
		return fileID{}, err
	}
	id := fileID{size: info.Size(), mtime: info.ModTime()}
	if st, ok := info.Sys().(*syscall.Stat_t); ok {
		id.ino = uint64(st.Ino)
	}
	return id, nil
}

// HotReader serves lookups from the current index and swaps in a new image
// when the updater replaces the file. Lookups are lock-free and may run
// concurrently with ReloadIfChanged; a replaced image is unmapped by the
// garbage collector once the last in-flight lookup has finished with it.
type HotReader struct {
	path    string
	current atomic.Pointer[Reader]

	mu   sync.Mutex // serializes reloads
	seen fileID     // file behind the last load attempt, successful or not
}

// OpenHot opens the index at path for hot-reloading use.
func OpenHot(path string) (*HotReader, error) {
	h := &HotReader{path: path}
	if _, err := h.reload(true); err != nil {
		return nil, err
	}
	return h, nil
}

// Reader returns the image currently being served.
func (h *HotReader) Reader() *Reader { return h.current.Load() }

// LookupIP looks addr up in the image currently being served.
func (h *HotReader) LookupIP(addr netip.Addr) Result { return h.current.Load().LookupIP(addr) }

// ReloadIfChanged re-opens the index if the file at the configured path was
// replaced (different inode, size or modification time) and reports whether
// a new image went live. A replacement that fails validation returns an
// error once and the previous image keeps being served. Call it from a
// ticker; one stat(2) per call is the whole cost when nothing changed.
func (h *HotReader) ReloadIfChanged() (bool, error) { return h.reload(false) }

func (h *HotReader) reload(initial bool) (bool, error) {
	h.mu.Lock()
	defer h.mu.Unlock()
	// Stat before opening: if the file is replaced in between, the next call
	// sees a newer identity and reloads again instead of pinning a stale image.
	id, err := statID(h.path)
	if err != nil {
		return false, err
	}
	if !initial && id == h.seen {
		return false, nil
	}
	h.seen = id
	r, err := Open(h.path)
	if err != nil {
		return false, err
	}
	h.current.Store(r)
	return true, nil
}
