package outboundrelay

import (
	"crypto/sha256"
	"encoding/binary"
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	"net"
	"strings"
)

const (
	// MaxClientHelloBytes caps the pre-read TLS ClientHello record on the public
	// listener to bound memory per unauthenticated connection.
	MaxClientHelloBytes = 16 << 10

	tlsRecordHeaderLen = 5
	tlsContentTypeHS   = 0x16
	tlsHandshakeCH     = 0x01
	tlsExtServerName   = 0x0000
	tlsSNIHostNameType = 0x00
)

// DeterministicSNIPrefix returns the deterministic first DNS label derived from
// the chain ID and worker operator address: w-<sha256(chain_id + ":" + operator)[:16]>.
func DeterministicSNIPrefix(chainID, operator string) string {
	sum := sha256.Sum256([]byte(strings.TrimSpace(chainID) + ":" + strings.TrimSpace(operator)))
	return "w-" + hex.EncodeToString(sum[:8])
}

// NormalizeSNIHost lowercases host and strips whitespace and any trailing dot.
func NormalizeSNIHost(host string) string {
	return strings.TrimSuffix(strings.ToLower(strings.TrimSpace(host)), ".")
}

// ValidateDNSName checks that host is a syntactically valid multi-label DNS name
// and not an IP literal.
func ValidateDNSName(host string) error {
	h := NormalizeSNIHost(host)
	if h == "" || len(h) > 253 {
		return errors.New("sni_host must be a non-empty DNS hostname up to 253 bytes")
	}
	if net.ParseIP(h) != nil {
		return errors.New("sni_host must be a DNS hostname, not an IP address")
	}
	labels := strings.Split(h, ".")
	if len(labels) < 2 {
		return errors.New("sni_host must include a subdomain and relay domain")
	}
	for _, label := range labels {
		if len(label) == 0 || len(label) > 63 {
			return fmt.Errorf("sni_host has invalid DNS label %q", label)
		}
		for i := 0; i < len(label); i++ {
			c := label[i]
			ok := (c >= 'a' && c <= 'z') || (c >= '0' && c <= '9') || (c == '-' && i > 0 && i < len(label)-1)
			if !ok {
				return fmt.Errorf("sni_host has invalid character in label %q", label)
			}
		}
	}
	return nil
}

// ValidateSNIHost checks that sniHost is a valid DNS hostname and, when chainID
// and operator are provided, that its first label matches DeterministicSNIPrefix.
func ValidateSNIHost(sniHost, chainID, operator string) error {
	if err := ValidateDNSName(sniHost); err != nil {
		return err
	}
	if strings.TrimSpace(chainID) != "" && strings.TrimSpace(operator) != "" {
		want := DeterministicSNIPrefix(chainID, operator)
		first := strings.SplitN(NormalizeSNIHost(sniHost), ".", 2)[0]
		if first != want {
			return fmt.Errorf("sni_host first label %q does not match deterministic prefix %q", first, want)
		}
	}
	return nil
}

// PeekClientHello reads a single TLS ClientHello record from r (handling
// arbitrary TCP fragmentation up to maxBytes) and returns the normalized SNI
// hostname together with the exact raw bytes read so they can be replayed
// verbatim to the worker.
func PeekClientHello(r io.Reader, maxBytes int) (string, []byte, error) {
	if maxBytes <= tlsRecordHeaderLen {
		maxBytes = MaxClientHelloBytes
	}
	var hdr [tlsRecordHeaderLen]byte
	if _, err := io.ReadFull(r, hdr[:]); err != nil {
		return "", nil, fmt.Errorf("read TLS record header: %w", err)
	}
	if hdr[0] != tlsContentTypeHS {
		return "", nil, fmt.Errorf("not a TLS handshake record (0x%02x)", hdr[0])
	}
	if hdr[1] != 0x03 || hdr[2] > 0x04 {
		return "", nil, fmt.Errorf("unsupported TLS record version 0x%02x%02x", hdr[1], hdr[2])
	}
	recLen := int(binary.BigEndian.Uint16(hdr[3:5]))
	if recLen == 0 || tlsRecordHeaderLen+recLen > maxBytes {
		return "", nil, fmt.Errorf("TLS ClientHello record length %d exceeds bound %d", recLen, maxBytes-tlsRecordHeaderLen)
	}
	raw := make([]byte, tlsRecordHeaderLen+recLen)
	copy(raw[:tlsRecordHeaderLen], hdr[:])
	if _, err := io.ReadFull(r, raw[tlsRecordHeaderLen:]); err != nil {
		return "", nil, fmt.Errorf("read TLS ClientHello body: %w", err)
	}
	sni, err := parseClientHelloSNI(raw[tlsRecordHeaderLen:])
	if err != nil {
		return "", nil, err
	}
	return sni, raw, nil
}

func parseClientHelloSNI(payload []byte) (string, error) {
	if len(payload) < 4 {
		return "", errors.New("truncated TLS handshake header")
	}
	if payload[0] != tlsHandshakeCH {
		return "", fmt.Errorf("expected TLS ClientHello (0x01), got 0x%02x", payload[0])
	}
	hsLen := int(payload[1])<<16 | int(payload[2])<<8 | int(payload[3])
	if hsLen < 38 || 4+hsLen > len(payload) {
		return "", errors.New("truncated TLS ClientHello message")
	}
	body := payload[4 : 4+hsLen]
	off := 2 + 32 // legacy_version (2) + random (32)
	// legacy_session_id
	if off+1 > len(body) {
		return "", errors.New("truncated session_id length")
	}
	sidLen := int(body[off])
	off += 1 + sidLen
	// cipher_suites
	if off+2 > len(body) {
		return "", errors.New("truncated cipher_suites length")
	}
	csLen := int(binary.BigEndian.Uint16(body[off : off+2]))
	off += 2 + csLen
	// legacy_compression_methods
	if off+1 > len(body) {
		return "", errors.New("truncated compression_methods length")
	}
	cmLen := int(body[off])
	off += 1 + cmLen
	// extensions
	if off == len(body) {
		return "", errors.New("TLS ClientHello has no extensions (missing SNI)")
	}
	if off+2 > len(body) {
		return "", errors.New("truncated extensions length")
	}
	extTotal := int(binary.BigEndian.Uint16(body[off : off+2]))
	off += 2
	if off+extTotal > len(body) {
		return "", errors.New("truncated extensions block")
	}
	exts := body[off : off+extTotal]
	for len(exts) >= 4 {
		extType := binary.BigEndian.Uint16(exts[0:2])
		extLen := int(binary.BigEndian.Uint16(exts[2:4]))
		if 4+extLen > len(exts) {
			return "", errors.New("truncated TLS extension")
		}
		extData := exts[4 : 4+extLen]
		exts = exts[4+extLen:]
		if extType != tlsExtServerName {
			continue
		}
		if len(extData) < 2 {
			return "", errors.New("truncated server_name extension")
		}
		listLen := int(binary.BigEndian.Uint16(extData[0:2]))
		if 2+listLen > len(extData) {
			return "", errors.New("truncated server_name list")
		}
		list := extData[2 : 2+listLen]
		for len(list) >= 3 {
			nameType := list[0]
			nameLen := int(binary.BigEndian.Uint16(list[1:3]))
			if 3+nameLen > len(list) {
				return "", errors.New("truncated server_name entry")
			}
			name := string(list[3 : 3+nameLen])
			list = list[3+nameLen:]
			if nameType == tlsSNIHostNameType {
				norm := NormalizeSNIHost(name)
				if err := ValidateDNSName(norm); err != nil {
					return "", fmt.Errorf("invalid SNI hostname: %w", err)
				}
				return norm, nil
			}
		}
	}
	return "", errors.New("TLS ClientHello has no SNI hostname")
}
