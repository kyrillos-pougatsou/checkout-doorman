// Package tcpsyn passively fingerprints the TCP SYN of incoming connections.
//
// A capture source (AF_PACKET on Linux) feeds raw IP packets to Parse; the
// result is kept for a short time in a Store keyed by the client address and
// port, where the TLS listener picks it up once the connection is accepted.
package tcpsyn

import (
	"crypto/sha256"
	"encoding/hex"
	"net/netip"
	"strconv"
	"sync"
	"sync/atomic"
	"time"

	"golang.org/x/net/bpf"
)

// OS families a SYN can be attributed to.
const (
	OSWindows      = "windows"
	OSMacIOS       = "macos_ios"
	OSLinuxAndroid = "linux_android"
	OSUnknown      = "unknown"
)

// Prefix starts every TCP SYN fingerprint produced by this package.
const Prefix = "dm_tcpsyn_"

// TCP option kinds.
const (
	optEOL       = 0
	optNOP       = 1
	optMSS       = 2
	optWScale    = 3
	optSACKPerm  = 4
	optTimestamp = 8
)

// Info describes one observed SYN.
type Info struct {
	TTL     uint8 // as received
	InitTTL uint8 // nearest initial TTL at or above TTL: 64, 128 or 255
	Window  uint16
	MSS     uint16
	WScale  int8 // -1 when the option is absent
	SackOK  bool
	TSOK    bool
	DF      bool
	EOL     bool // options end with an explicit End-of-Option-List
	// Opts holds the option kinds in wire order (at most len(Opts)).
	Opts    [16]uint8
	OptsLen uint8
}

// OS returns the inferred operating system family.
func (i Info) OS() string {
	kinds := i.Opts[:i.OptsLen]
	// Linux and Android put SACK-permitted and timestamps right after MSS.
	linuxLayout := len(kinds) >= 3 && kinds[0] == optMSS && kinds[1] == optSACKPerm && kinds[2] == optTimestamp
	switch i.InitTTL {
	case 128:
		// A Linux option layout behind a TTL of 128 is a tunnel or a
		// rewritten TTL, not a Windows stack.
		if linuxLayout || i.OptsLen == 0 {
			return OSUnknown
		}
		return OSWindows
	case 64:
		if i.WScale == 6 && i.EOL {
			return OSMacIOS
		}
		if i.MSS != 0 {
			return OSLinuxAndroid
		}
	}
	return OSUnknown
}

// Fingerprint returns "dm_tcpsyn_<ttl>_<win>_<mss>_<opts_hash8>". The TTL is
// the inferred initial one, so the value does not depend on the hop count;
// opts_hash8 is the truncated SHA-256 of the option kinds in wire order.
func (i Info) Fingerprint() string {
	var list [64]byte
	text := list[:0]
	for n, kind := range i.Opts[:i.OptsLen] {
		if n > 0 {
			text = append(text, ',')
		}
		text = strconv.AppendUint(text, uint64(kind), 10)
	}
	sum := sha256.Sum256(text)

	out := make([]byte, 0, 48)
	out = append(out, Prefix...)
	out = strconv.AppendUint(out, uint64(i.InitTTL), 10)
	out = append(out, '_')
	out = strconv.AppendUint(out, uint64(i.Window), 10)
	out = append(out, '_')
	out = strconv.AppendUint(out, uint64(i.MSS), 10)
	out = append(out, '_')
	out = hex.AppendEncode(out, sum[:4])
	return string(out)
}

// HeaderValue is what the edge reports upstream: "<os>|<fingerprint>".
func (i Info) HeaderValue() string {
	return i.OS() + "|" + i.Fingerprint()
}

func initialTTL(ttl uint8) uint8 {
	switch {
	case ttl <= 64:
		return 64
	case ttl <= 128:
		return 128
	}
	return 255
}

// Parse decodes an IPv4 or IPv6 packet that starts at the network header and
// returns the client endpoint and SYN details. ok is false unless the packet
// is an unfragmented, pure TCP SYN addressed to dstPort.
func Parse(pkt []byte, dstPort uint16) (src netip.AddrPort, info Info, ok bool) {
	if len(pkt) < 40 {
		return src, info, false
	}
	var (
		addr netip.Addr
		tcp  []byte
	)
	switch pkt[0] >> 4 {
	case 4:
		ihl := int(pkt[0]&0x0f) * 4
		if ihl < 20 || len(pkt) < ihl+20 || pkt[9] != 6 {
			return src, info, false
		}
		// Skip fragments: only the first one carries the TCP header and a
		// fragmented SYN is not something a real client stack sends.
		if (uint16(pkt[6])<<8|uint16(pkt[7]))&0x3fff != 0 {
			return src, info, false
		}
		info.TTL = pkt[8]
		info.DF = pkt[6]&0x40 != 0
		addr = netip.AddrFrom4([4]byte(pkt[12:16]))
		tcp = pkt[ihl:]
	case 6:
		if len(pkt) < 60 || pkt[6] != 6 {
			return src, info, false
		}
		info.TTL = pkt[7]
		info.DF = true // IPv6 routers never fragment
		addr = netip.AddrFrom16([16]byte(pkt[8:24])).Unmap()
		tcp = pkt[40:]
	default:
		return src, info, false
	}

	if len(tcp) < 20 || uint16(tcp[2])<<8|uint16(tcp[3]) != dstPort {
		return src, info, false
	}
	// SYN set; ACK, RST and FIN clear.
	if tcp[13]&0x17 != 0x02 {
		return src, info, false
	}
	dataOff := int(tcp[12]>>4) * 4
	if dataOff < 20 || len(tcp) < dataOff {
		return src, info, false
	}
	info.InitTTL = initialTTL(info.TTL)
	info.Window = uint16(tcp[14])<<8 | uint16(tcp[15])
	info.WScale = -1

	opts := tcp[20:dataOff]
	for i := 0; i < len(opts); {
		kind := opts[i]
		if kind == optEOL {
			info.addOpt(kind)
			info.EOL = true
			break
		}
		if kind == optNOP {
			info.addOpt(kind)
			i++
			continue
		}
		if i+1 >= len(opts) {
			break
		}
		size := int(opts[i+1])
		if size < 2 || i+size > len(opts) {
			break
		}
		info.addOpt(kind)
		switch kind {
		case optMSS:
			if size == 4 {
				info.MSS = uint16(opts[i+2])<<8 | uint16(opts[i+3])
			}
		case optWScale:
			if size == 3 && opts[i+2] <= 14 {
				info.WScale = int8(opts[i+2])
			}
		case optSACKPerm:
			info.SackOK = true
		case optTimestamp:
			info.TSOK = true
		}
		i += size
	}

	srcPort := uint16(tcp[0])<<8 | uint16(tcp[1])
	return netip.AddrPortFrom(addr, srcPort), info, true
}

func (i *Info) addOpt(kind uint8) {
	if int(i.OptsLen) < len(i.Opts) {
		i.Opts[i.OptsLen] = kind
		i.OptsLen++
	}
}

// Filter returns a classic BPF program for a packet socket that delivers
// packets from the network header on (SOCK_DGRAM). It accepts unfragmented
// TCP SYN packets without ACK addressed to dstPort, over IPv4 or IPv6, and
// truncates them to snapLen bytes.
func Filter(dstPort uint16, snapLen uint32) ([]bpf.RawInstruction, error) {
	return bpf.Assemble(filterProgram(dstPort, snapLen))
}

func filterProgram(dstPort uint16, snapLen uint32) []bpf.Instruction {
	const (
		tcpSYN = 0x02
		tcpACK = 0x10
	)
	return []bpf.Instruction{
		/*  0 */ bpf.LoadAbsolute{Off: 0, Size: 1},
		/*  1 */ bpf.ALUOpConstant{Op: bpf.ALUOpAnd, Val: 0xf0},
		/*  2 */ bpf.JumpIf{Cond: bpf.JumpEqual, Val: 0x40, SkipTrue: 0, SkipFalse: 10}, // not IPv4 -> 13
		// IPv4
		/*  3 */ bpf.LoadAbsolute{Off: 9, Size: 1},
		/*  4 */ bpf.JumpIf{Cond: bpf.JumpEqual, Val: 6, SkipTrue: 0, SkipFalse: 16}, // not TCP -> drop
		/*  5 */ bpf.LoadAbsolute{Off: 6, Size: 2},
		/*  6 */ bpf.JumpIf{Cond: bpf.JumpBitsSet, Val: 0x3fff, SkipTrue: 14, SkipFalse: 0}, // fragment -> drop
		/*  7 */ bpf.LoadMemShift{Off: 0}, // X = IPv4 header length
		/*  8 */ bpf.LoadIndirect{Off: 2, Size: 2},
		/*  9 */ bpf.JumpIf{Cond: bpf.JumpEqual, Val: uint32(dstPort), SkipTrue: 0, SkipFalse: 11},
		/* 10 */ bpf.LoadIndirect{Off: 13, Size: 1},
		/* 11 */ bpf.JumpIf{Cond: bpf.JumpBitsSet, Val: tcpSYN, SkipTrue: 0, SkipFalse: 9},
		/* 12 */ bpf.JumpIf{Cond: bpf.JumpBitsSet, Val: tcpACK, SkipTrue: 8, SkipFalse: 9}, // ACK -> drop, else accept
		// IPv6
		/* 13 */ bpf.JumpIf{Cond: bpf.JumpEqual, Val: 0x60, SkipTrue: 0, SkipFalse: 7},
		/* 14 */ bpf.LoadAbsolute{Off: 6, Size: 1},
		/* 15 */ bpf.JumpIf{Cond: bpf.JumpEqual, Val: 6, SkipTrue: 0, SkipFalse: 5},
		/* 16 */ bpf.LoadAbsolute{Off: 42, Size: 2},
		/* 17 */ bpf.JumpIf{Cond: bpf.JumpEqual, Val: uint32(dstPort), SkipTrue: 0, SkipFalse: 3},
		/* 18 */ bpf.LoadAbsolute{Off: 53, Size: 1},
		/* 19 */ bpf.JumpIf{Cond: bpf.JumpBitsSet, Val: tcpSYN, SkipTrue: 0, SkipFalse: 1},
		/* 20 */ bpf.JumpIf{Cond: bpf.JumpBitsSet, Val: tcpACK, SkipTrue: 0, SkipFalse: 1},
		/* 21 */ bpf.RetConstant{Val: 0},
		/* 22 */ bpf.RetConstant{Val: snapLen},
	}
}

const (
	storeShards   = 256
	storeRingSize = 64
	// EntryTTL bounds how long a SYN waits for its connection to be accepted.
	EntryTTL = 60 * time.Second
)

// Store is a fixed-size, sharded ring buffer of recently seen SYNs. Each
// shard overwrites its oldest slot, so memory use is constant no matter how
// many SYNs arrive, and a shard lock is only ever held for a few dozen
// comparisons.
type Store struct {
	now    func() int64 // unix nanoseconds
	shards [storeShards]storeShard

	puts atomic.Uint64
	hits atomic.Uint64
}

type storeShard struct {
	mu   sync.Mutex
	next uint32
	ring [storeRingSize]storeEntry
	_    [32]byte // keeps neighbouring shard locks off one cache line
}

type storeEntry struct {
	key    netip.AddrPort
	seenAt int64
	info   Info
}

// NewStore returns an empty Store.
func NewStore() *Store {
	return &Store{now: func() int64 { return time.Now().UnixNano() }}
}

func shardOf(key netip.AddrPort) uint32 {
	a := key.Addr().As16()
	h := uint64(14695981039346656037)
	for _, b := range a[8:] { // the low half carries IPv4 and the IPv6 interface id
		h = (h ^ uint64(b)) * 1099511628211
	}
	for _, b := range a[:8] {
		h = (h ^ uint64(b)) * 1099511628211
	}
	h = (h ^ uint64(key.Port()&0xff)) * 1099511628211
	h = (h ^ uint64(key.Port()>>8)) * 1099511628211
	return uint32(h>>32) % storeShards
}

// Put records the SYN seen from src.
func (s *Store) Put(src netip.AddrPort, info Info) {
	sh := &s.shards[shardOf(src)]
	now := s.now()
	sh.mu.Lock()
	sh.ring[sh.next%storeRingSize] = storeEntry{key: src, seenAt: now, info: info}
	sh.next++
	sh.mu.Unlock()
	s.puts.Add(1)
}

// Lookup returns the most recent SYN seen from src within EntryTTL.
func (s *Store) Lookup(src netip.AddrPort) (Info, bool) {
	sh := &s.shards[shardOf(src)]
	cutoff := s.now() - int64(EntryTTL)
	sh.mu.Lock()
	defer sh.mu.Unlock()
	// Newest first: a reused source port must not return a stale entry.
	for i := uint32(1); i <= storeRingSize; i++ {
		e := &sh.ring[(sh.next-i)%storeRingSize]
		if e.seenAt == 0 {
			break
		}
		if e.key == src {
			if e.seenAt < cutoff {
				return Info{}, false
			}
			s.hits.Add(1)
			return e.info, true
		}
	}
	return Info{}, false
}

// Stats returns how many SYNs were recorded and how many lookups matched.
func (s *Store) Stats() (puts, hits uint64) {
	return s.puts.Load(), s.hits.Load()
}
