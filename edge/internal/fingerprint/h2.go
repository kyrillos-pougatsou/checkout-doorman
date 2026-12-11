package fingerprint

import (
	"crypto/sha256"
	"encoding/hex"
	"strconv"

	"golang.org/x/net/http2/hpack"
)

// H2Prefix starts every HTTP/2 client fingerprint produced by this package.
const H2Prefix = "dm_h2_"

const (
	h2ClientPreface = "PRI * HTTP/2.0\r\n\r\nSM\r\n\r\n"

	h2FrameHeaders      = 0x1
	h2FrameSettings     = 0x4
	h2FrameWindowUpdate = 0x8
	h2FrameContinuation = 0x9

	h2FlagAck        = 0x1
	h2FlagEndHeaders = 0x4
	h2FlagPadded     = 0x8
	h2FlagPriority   = 0x20

	// The opening of a connection is observed for at most this many frames
	// and bytes; a client that has not sent its first request by then gets a
	// fingerprint of what was seen.
	h2MaxFrames     = 32
	h2MaxBytes      = 64 << 10
	h2MaxSettings   = 32
	h2MaxHeaderList = 32 << 10
)

// H2 is the fingerprint of the opening of an HTTP/2 connection.
type H2 struct {
	// Fingerprint is "dm_h2_" followed by 12 hex digits: the truncated
	// SHA-256 of Canonical.
	Fingerprint string
	// Canonical is the hashed text,
	// "<id>:<value>;...|<window update>|<pseudo-header order>", for example
	// "1:65536;2:0;4:6291456;6:262144|15663105|m,a,s,p".
	Canonical string
}

// H2Parser consumes the bytes a client sends on a fresh HTTP/2 connection
// and fingerprints the SETTINGS frame (identifiers and values in wire order),
// the connection-level WINDOW_UPDATE increment and the pseudo-header order of
// the first request.
//
// Feed accepts chunks of any size. The zero value is ready to use.
type H2Parser struct {
	buf      []byte
	consumed int // bytes of the stream parsed so far
	frames   int
	started  bool // client preface verified
	done     bool

	settings     []h2Setting
	sawSettings  bool
	windowUpdate uint32
	sawWindow    bool
	pseudo       []byte
	block        []byte // header block of the first request
	inHeaders    bool
}

type h2Setting struct {
	id    uint16
	value uint32
}

// Done reports whether the parser has seen everything it needs, or gave up.
func (p *H2Parser) Done() bool { return p.done }

// Feed consumes the next bytes of the client stream and reports whether the
// fingerprint is complete. Once it returns true further calls are no-ops.
func (p *H2Parser) Feed(chunk []byte) bool {
	if p.done {
		return true
	}
	p.buf = append(p.buf, chunk...)
	for !p.done {
		if !p.started {
			if len(p.buf) < len(h2ClientPreface) {
				break
			}
			if string(p.buf[:len(h2ClientPreface)]) != h2ClientPreface {
				p.finish()
				break
			}
			p.advance(len(h2ClientPreface))
			p.started = true
			continue
		}
		if len(p.buf) < 9 {
			break
		}
		length := int(p.buf[0])<<16 | int(p.buf[1])<<8 | int(p.buf[2])
		if p.consumed+9+length > h2MaxBytes {
			p.finish()
			break
		}
		if len(p.buf) < 9+length {
			break
		}
		typ, flags := p.buf[3], p.buf[4]
		streamID := (uint32(p.buf[5])<<24 | uint32(p.buf[6])<<16 | uint32(p.buf[7])<<8 | uint32(p.buf[8])) & 0x7fffffff
		p.frame(typ, flags, streamID, p.buf[9:9+length])
		if p.done {
			break
		}
		p.advance(9 + length)
		p.frames++
		if p.frames >= h2MaxFrames {
			p.finish()
		}
	}
	return p.done
}

func (p *H2Parser) advance(n int) {
	p.buf = p.buf[n:]
	p.consumed += n
}

func (p *H2Parser) finish() {
	p.done = true
	p.buf = nil
	p.block = nil
}

func (p *H2Parser) frame(typ, flags byte, streamID uint32, payload []byte) {
	if p.inHeaders {
		// Only CONTINUATION may follow HEADERS without END_HEADERS.
		if typ != h2FrameContinuation {
			p.finish()
			return
		}
		p.appendBlock(payload, flags)
		return
	}
	switch typ {
	case h2FrameSettings:
		if flags&h2FlagAck != 0 || p.sawSettings || streamID != 0 || len(payload)%6 != 0 {
			return
		}
		p.sawSettings = true
		for i := 0; i+6 <= len(payload) && len(p.settings) < h2MaxSettings; i += 6 {
			p.settings = append(p.settings, h2Setting{
				id:    uint16(payload[i])<<8 | uint16(payload[i+1]),
				value: uint32(payload[i+2])<<24 | uint32(payload[i+3])<<16 | uint32(payload[i+4])<<8 | uint32(payload[i+5]),
			})
		}
	case h2FrameWindowUpdate:
		if streamID == 0 && len(payload) == 4 && !p.sawWindow {
			p.sawWindow = true
			p.windowUpdate = (uint32(payload[0])<<24 | uint32(payload[1])<<16 | uint32(payload[2])<<8 | uint32(payload[3])) & 0x7fffffff
		}
	case h2FrameHeaders:
		fragment := payload
		if flags&h2FlagPadded != 0 {
			if len(fragment) < 1 {
				p.finish()
				return
			}
			pad := int(fragment[0])
			fragment = fragment[1:]
			if pad > len(fragment) {
				p.finish()
				return
			}
			fragment = fragment[:len(fragment)-pad]
		}
		if flags&h2FlagPriority != 0 {
			if len(fragment) < 5 {
				p.finish()
				return
			}
			fragment = fragment[5:]
		}
		p.inHeaders = true
		p.appendBlock(fragment, flags)
	}
}

func (p *H2Parser) appendBlock(fragment []byte, flags byte) {
	if len(p.block)+len(fragment) > h2MaxHeaderList {
		p.finish()
		return
	}
	p.block = append(p.block, fragment...)
	if flags&h2FlagEndHeaders == 0 {
		return
	}
	p.decodePseudoOrder()
	p.finish()
}

func (p *H2Parser) decodePseudoOrder() {
	dec := hpack.NewDecoder(4096, func(f hpack.HeaderField) {
		if len(f.Name) == 0 || f.Name[0] != ':' || len(p.pseudo) >= 8 {
			return
		}
		switch f.Name {
		case ":method":
			p.pseudo = append(p.pseudo, 'm')
		case ":authority":
			p.pseudo = append(p.pseudo, 'a')
		case ":scheme":
			p.pseudo = append(p.pseudo, 's')
		case ":path":
			p.pseudo = append(p.pseudo, 'p')
		case ":protocol":
			p.pseudo = append(p.pseudo, 'c')
		default:
			p.pseudo = append(p.pseudo, 'x')
		}
	})
	dec.SetMaxStringLength(8 << 10)
	// A decoding error still leaves the pseudo-headers seen before it.
	_, _ = dec.Write(p.block)
}

// Result returns the fingerprint of what was observed. ok is false while
// nothing HTTP/2 specific was seen, for example when the preface was invalid.
func (p *H2Parser) Result() (H2, bool) {
	if !p.sawSettings && !p.sawWindow && len(p.pseudo) == 0 {
		return H2{}, false
	}
	canonical := make([]byte, 0, 96)
	for i, s := range p.settings {
		if i > 0 {
			canonical = append(canonical, ';')
		}
		canonical = strconv.AppendUint(canonical, uint64(s.id), 10)
		canonical = append(canonical, ':')
		canonical = strconv.AppendUint(canonical, uint64(s.value), 10)
	}
	canonical = append(canonical, '|')
	canonical = strconv.AppendUint(canonical, uint64(p.windowUpdate), 10)
	canonical = append(canonical, '|')
	for i, c := range p.pseudo {
		if i > 0 {
			canonical = append(canonical, ',')
		}
		canonical = append(canonical, c)
	}
	sum := sha256.Sum256(canonical)
	return H2{
		Fingerprint: H2Prefix + hex.EncodeToString(sum[:6]),
		Canonical:   string(canonical),
	}, true
}
