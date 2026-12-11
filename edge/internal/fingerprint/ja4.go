// Package fingerprint derives passive client fingerprints from bytes the
// client sends before any application data: the TLS ClientHello (JA4) and the
// opening frames of an HTTP/2 connection (dm_h2).
//
// JA4 here is the TLS client fingerprint only, an independent implementation
// of its published BSD 3-Clause specification. The HTTP/2 fingerprint is this
// project's own format.
package fingerprint

import (
	"crypto/sha256"
	"errors"
)

// Limits of the ClientHello parser. Lists longer than these are truncated in
// the hashed part; the two-digit counters of JA4 saturate at 99 anyway.
const (
	maxCipherSuites = 128
	maxExtensions   = 96
	maxSigAlgs      = 64
	maxSNILength    = 255
)

const (
	recordTypeHandshake  = 0x16
	handshakeClientHello = 0x01

	extServerName        = 0x0000
	extSignatureAlgs     = 0x000d
	extALPN              = 0x0010
	extSupportedVersions = 0x002b
)

// ErrMalformedClientHello is returned when the bytes are not a well-formed
// TLS ClientHello handshake message.
var ErrMalformedClientHello = errors.New("fingerprint: malformed ClientHello")

// ClientHello is what the edge keeps from a TLS ClientHello.
type ClientHello struct {
	// SNI is the lower-cased server name, empty when the client sent none.
	SNI string
	// JA4 is the TLS client fingerprint, e.g.
	// "t13d1516h2_8daaf6152771_e5627efa2ab1".
	JA4 string
}

// ParseClientHello parses one complete ClientHello handshake message: the
// 4-byte handshake header (type 0x01, uint24 length) followed by the body.
// The TLS record layer must already be removed.
//
// It works on fixed-size stack buffers; the two returned strings are the only
// heap allocations.
func ParseClientHello(msg []byte) (ClientHello, error) {
	var out ClientHello
	if len(msg) < 4 || msg[0] != handshakeClientHello {
		return out, ErrMalformedClientHello
	}
	bodyLen := int(msg[1])<<16 | int(msg[2])<<8 | int(msg[3])
	if bodyLen > len(msg)-4 {
		return out, ErrMalformedClientHello
	}
	r := reader{b: msg[4 : 4+bodyLen]}

	legacyVersion, ok := r.u16()
	if !ok || !r.skip(32) { // client random
		return out, ErrMalformedClientHello
	}
	if _, ok = r.vec8(); !ok { // legacy session id
		return out, ErrMalformedClientHello
	}
	suites, ok := r.vec16()
	if !ok || len(suites)%2 != 0 {
		return out, ErrMalformedClientHello
	}
	if _, ok = r.vec8(); !ok { // compression methods
		return out, ErrMalformedClientHello
	}

	var (
		ciphers     [maxCipherSuites]uint16
		cipherCount int // every non-GREASE suite, even beyond the array
		cipherKept  int
		exts        [maxExtensions]uint16
		extCount    int // every non-GREASE extension, SNI and ALPN included
		extKept     int // without SNI and ALPN
		sigAlgs     [maxSigAlgs]uint16
		sigAlgCount int
		version     = legacyVersion
		hasSNI      bool
		sni         []byte
		alpnFirst   []byte
	)

	for i := 0; i+1 < len(suites); i += 2 {
		id := uint16(suites[i])<<8 | uint16(suites[i+1])
		if isGREASE(id) {
			continue
		}
		cipherCount++
		if cipherKept < maxCipherSuites {
			ciphers[cipherKept] = id
			cipherKept++
		}
	}

	// A ClientHello without extensions ends here (SSL 3.0 / TLS 1.0 clients).
	if r.len() > 0 {
		extBlock, ok := r.vec16()
		if !ok {
			return out, ErrMalformedClientHello
		}
		er := reader{b: extBlock}
		for er.len() > 0 {
			id, ok1 := er.u16()
			data, ok2 := er.vec16()
			if !ok1 || !ok2 {
				return out, ErrMalformedClientHello
			}
			if isGREASE(id) {
				continue
			}
			extCount++
			switch id {
			case extServerName:
				hasSNI = true
				sni = parseSNI(data)
				continue
			case extALPN:
				alpnFirst = parseFirstALPN(data)
				continue
			case extSupportedVersions:
				version = highestVersion(data, version)
			case extSignatureAlgs:
				sr := reader{b: data}
				if list, ok := sr.vec16(); ok {
					for i := 0; i+1 < len(list) && sigAlgCount < maxSigAlgs; i += 2 {
						alg := uint16(list[i])<<8 | uint16(list[i+1])
						if !isGREASE(alg) {
							sigAlgs[sigAlgCount] = alg
							sigAlgCount++
						}
					}
				}
			}
			if extKept < maxExtensions {
				exts[extKept] = id
				extKept++
			}
		}
	}

	sortU16(ciphers[:cipherKept])
	sortU16(exts[:extKept])

	// JA4_a: protocol, version, SNI flag, cipher count, extension count, ALPN.
	var ja4 [36]byte
	ja4[0] = 't'
	v0, v1 := versionCode(version)
	ja4[1], ja4[2] = v0, v1
	if hasSNI {
		ja4[3] = 'd'
	} else {
		ja4[3] = 'i'
	}
	putCount(ja4[4:6], cipherCount)
	putCount(ja4[6:8], extCount)
	ja4[8], ja4[9] = alpnCode(alpnFirst)
	ja4[10] = '_'

	// JA4_b: sorted cipher suites. JA4_c: sorted extensions, then the
	// signature algorithms in wire order.
	var scratch [(maxExtensions + maxSigAlgs) * 5]byte
	if cipherKept == 0 {
		copy(ja4[11:23], "000000000000")
	} else {
		n := appendHexList(scratch[:0], ciphers[:cipherKept])
		sum := sha256.Sum256(n)
		hexEncode(ja4[11:23], sum[:6])
	}
	ja4[23] = '_'
	if extKept == 0 {
		copy(ja4[24:36], "000000000000")
	} else {
		n := appendHexList(scratch[:0], exts[:extKept])
		if sigAlgCount > 0 {
			n = append(n, '_')
			n = appendHexList(n, sigAlgs[:sigAlgCount])
		}
		sum := sha256.Sum256(n)
		hexEncode(ja4[24:36], sum[:6])
	}

	out.JA4 = string(ja4[:])
	if len(sni) > 0 {
		out.SNI = lowerASCIIString(sni)
	}
	return out, nil
}

// isGREASE reports whether v is one of the RFC 8701 reserved values
// (0x0a0a, 0x1a1a, ... 0xfafa).
func isGREASE(v uint16) bool {
	return v&0x0f0f == 0x0a0a && v>>8 == v&0xff
}

func parseSNI(data []byte) []byte {
	r := reader{b: data}
	list, ok := r.vec16()
	if !ok {
		return nil
	}
	lr := reader{b: list}
	for lr.len() > 0 {
		nameType, ok1 := lr.u8()
		name, ok2 := lr.vec16()
		if !ok1 || !ok2 {
			return nil
		}
		if nameType == 0 {
			if len(name) == 0 || len(name) > maxSNILength {
				return nil
			}
			return name
		}
	}
	return nil
}

func parseFirstALPN(data []byte) []byte {
	r := reader{b: data}
	list, ok := r.vec16()
	if !ok {
		return nil
	}
	lr := reader{b: list}
	first, ok := lr.vec8()
	if !ok {
		return nil
	}
	return first
}

func highestVersion(data []byte, fallback uint16) uint16 {
	r := reader{b: data}
	list, ok := r.vec8()
	if !ok {
		return fallback
	}
	var best uint16
	for i := 0; i+1 < len(list); i += 2 {
		v := uint16(list[i])<<8 | uint16(list[i+1])
		if !isGREASE(v) && v > best {
			best = v
		}
	}
	if best == 0 {
		return fallback
	}
	return best
}

func versionCode(v uint16) (byte, byte) {
	switch v {
	case 0x0304:
		return '1', '3'
	case 0x0303:
		return '1', '2'
	case 0x0302:
		return '1', '1'
	case 0x0301:
		return '1', '0'
	case 0x0300:
		return 's', '3'
	case 0x0002:
		return 's', '2'
	}
	return '0', '0'
}

// alpnCode returns the first and last character of the first ALPN value, or
// the outer hex digits of the value when either is not alphanumeric.
func alpnCode(alpn []byte) (byte, byte) {
	if len(alpn) == 0 {
		return '0', '0'
	}
	first, last := alpn[0], alpn[len(alpn)-1]
	if isAlnum(first) && isAlnum(last) {
		return first, last
	}
	const digits = "0123456789abcdef"
	return digits[first>>4], digits[last&0x0f]
}

func isAlnum(c byte) bool {
	return c >= '0' && c <= '9' || c >= 'a' && c <= 'z' || c >= 'A' && c <= 'Z'
}

func putCount(dst []byte, n int) {
	if n > 99 {
		n = 99
	}
	dst[0] = byte('0' + n/10)
	dst[1] = byte('0' + n%10)
}

// appendHexList appends the values as comma-separated 4-digit lower-case hex.
func appendHexList(dst []byte, values []uint16) []byte {
	const digits = "0123456789abcdef"
	for i, v := range values {
		if i > 0 {
			dst = append(dst, ',')
		}
		dst = append(dst, digits[v>>12], digits[v>>8&0xf], digits[v>>4&0xf], digits[v&0xf])
	}
	return dst
}

func hexEncode(dst, src []byte) {
	const digits = "0123456789abcdef"
	for i, b := range src {
		dst[2*i] = digits[b>>4]
		dst[2*i+1] = digits[b&0x0f]
	}
}

// sortU16 is an insertion sort: the lists hold a few dozen values at most and
// this keeps the parser free of allocations.
func sortU16(v []uint16) {
	for i := 1; i < len(v); i++ {
		x := v[i]
		j := i
		for j > 0 && v[j-1] > x {
			v[j] = v[j-1]
			j--
		}
		v[j] = x
	}
}

func lowerASCIIString(b []byte) string {
	for _, c := range b {
		if c >= 'A' && c <= 'Z' {
			lowered := make([]byte, len(b))
			for i, c := range b {
				if c >= 'A' && c <= 'Z' {
					c += 'a' - 'A'
				}
				lowered[i] = c
			}
			return string(lowered)
		}
	}
	return string(b)
}

// reader is a bounds-checked cursor over a TLS structure.
type reader struct{ b []byte }

func (r *reader) len() int { return len(r.b) }

func (r *reader) skip(n int) bool {
	if len(r.b) < n {
		return false
	}
	r.b = r.b[n:]
	return true
}

func (r *reader) u8() (byte, bool) {
	if len(r.b) < 1 {
		return 0, false
	}
	v := r.b[0]
	r.b = r.b[1:]
	return v, true
}

func (r *reader) u16() (uint16, bool) {
	if len(r.b) < 2 {
		return 0, false
	}
	v := uint16(r.b[0])<<8 | uint16(r.b[1])
	r.b = r.b[2:]
	return v, true
}

// vec8 reads a vector with a one-byte length prefix.
func (r *reader) vec8() ([]byte, bool) {
	n, ok := r.u8()
	if !ok || len(r.b) < int(n) {
		return nil, false
	}
	v := r.b[:n]
	r.b = r.b[n:]
	return v, true
}

// vec16 reads a vector with a two-byte length prefix.
func (r *reader) vec16() ([]byte, bool) {
	n, ok := r.u16()
	if !ok || len(r.b) < int(n) {
		return nil, false
	}
	v := r.b[:n]
	r.b = r.b[n:]
	return v, true
}

// HandshakeFromRecords extracts the first handshake message from the start of
// a TLS record stream. raw must begin with a handshake record carrying a
// ClientHello.
//
// It returns the handshake message and need == 0 once the whole message is
// available. While more bytes are required it returns need > 0: the total
// number of stream bytes that must be buffered before calling again. A
// ClientHello that fits one record is returned as a sub-slice of raw; one
// split across records is reassembled into scratch.
func HandshakeFromRecords(raw, scratch []byte, maxBytes int) (msg []byte, need int, err error) {
	const recordHeader = 5
	if len(raw) < recordHeader {
		return nil, recordHeader, nil
	}
	if raw[0] != recordTypeHandshake {
		return nil, 0, ErrMalformedClientHello
	}
	recLen := int(raw[3])<<8 | int(raw[4])
	if recLen < 4 || recLen > 16384+256 {
		return nil, 0, ErrMalformedClientHello
	}
	if recordHeader+recLen > maxBytes {
		return nil, 0, ErrMalformedClientHello
	}
	if len(raw) < recordHeader+recLen {
		return nil, recordHeader + recLen, nil
	}
	first := raw[recordHeader : recordHeader+recLen]
	if first[0] != handshakeClientHello {
		return nil, 0, ErrMalformedClientHello
	}
	msgLen := 4 + (int(first[1])<<16 | int(first[2])<<8 | int(first[3]))
	if msgLen <= recLen {
		return first[:msgLen], 0, nil
	}
	if msgLen > maxBytes {
		return nil, 0, ErrMalformedClientHello
	}

	// The message continues in following handshake records.
	assembled := append(scratch[:0], first...)
	off := recordHeader + recLen
	for len(assembled) < msgLen {
		if len(raw) < off+recordHeader {
			return nil, off + recordHeader, nil
		}
		if raw[off] != recordTypeHandshake {
			return nil, 0, ErrMalformedClientHello
		}
		n := int(raw[off+3])<<8 | int(raw[off+4])
		if n == 0 || n > 16384+256 || off+recordHeader+n > maxBytes {
			return nil, 0, ErrMalformedClientHello
		}
		if len(raw) < off+recordHeader+n {
			return nil, off + recordHeader + n, nil
		}
		assembled = append(assembled, raw[off+recordHeader:off+recordHeader+n]...)
		off += recordHeader + n
	}
	return assembled[:msgLen], 0, nil
}
