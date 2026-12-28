package outboundrelay

import (
	"bufio"
	"crypto/sha256"
	"crypto/tls"
	"encoding/binary"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"net/netip"
	"strings"
	"time"
)

const (
	AuthModeServiceKey = "service_key"
	AuthModeToken      = "token"

	authDomainSeparator = "TRUEOPEN_OUTBOUND_RELAY_AUTH_V1"

	maxControlLineBytes = 4096
	challengeTTL        = 30 * time.Second
)

// controlMsg is the newline-delimited JSON envelope exchanged on the TLS 1.3
// control/data listener between workers and the relay.
type controlMsg struct {
	Op          string `json:"op"`
	ChainID     string `json:"chain_id,omitempty"`
	Operator    string `json:"operator,omitempty"`
	SNIHost     string `json:"sni_host,omitempty"`
	AuthMode    string `json:"auth_mode,omitempty"`
	RelayID     string `json:"relay_id,omitempty"`
	Nonce       string `json:"nonce,omitempty"`
	ExpiresUnix int64  `json:"expires_unix,omitempty"`
	Signature   string `json:"signature,omitempty"`
	AuthNonce   uint64 `json:"auth_nonce,omitempty"`
	Token       string `json:"token,omitempty"`
	ConnID      string `json:"conn_id,omitempty"`
	ClientIP    string `json:"client_ip,omitempty"`
	ClientPort  int    `json:"client_port,omitempty"`
	Error       string `json:"error,omitempty"`
}

// ChallengeDigest computes the domain-separated 32-byte digest signed by a
// worker's ACTIVE on-chain service key during relay registration.
func ChallengeDigest(chainID, relayID, operator, sniHost string, nonce [32]byte, expiresUnix int64) [32]byte {
	h := sha256.New()
	writeLP := func(b []byte) {
		var lenBuf [4]byte
		binary.BigEndian.PutUint32(lenBuf[:], uint32(len(b)))
		_, _ = h.Write(lenBuf[:])
		_, _ = h.Write(b)
	}
	writeLP([]byte(authDomainSeparator))
	writeLP([]byte(strings.TrimSpace(chainID)))
	writeLP([]byte(strings.ToLower(strings.TrimSpace(relayID))))
	writeLP([]byte(strings.TrimSpace(operator)))
	writeLP([]byte(NormalizeSNIHost(sniHost)))
	writeLP(nonce[:])
	var expBuf [8]byte
	binary.BigEndian.PutUint64(expBuf[:], uint64(expiresUnix))
	_, _ = h.Write(expBuf[:])
	var out [32]byte
	copy(out[:], h.Sum(nil))
	return out
}

func writeControlMsg(w io.Writer, m controlMsg) error {
	raw, err := json.Marshal(m)
	if err != nil {
		return err
	}
	if len(raw)+1 > maxControlLineBytes {
		return errors.New("control message exceeds size limit")
	}
	raw = append(raw, '\n')
	_, err = w.Write(raw)
	return err
}

func readControlMsg(r *bufio.Reader) (controlMsg, error) {
	line, err := readLineBounded(r, maxControlLineBytes)
	if err != nil {
		return controlMsg{}, err
	}
	var m controlMsg
	if err := json.Unmarshal(line, &m); err != nil {
		return controlMsg{}, fmt.Errorf("malformed control frame: %w", err)
	}
	return m, nil
}

func readLineBounded(r *bufio.Reader, limit int) ([]byte, error) {
	var out []byte
	for {
		frag, isPrefix, err := r.ReadLine()
		if err != nil {
			return nil, err
		}
		if len(out)+len(frag) > limit {
			return nil, errors.New("control frame exceeds maximum line size")
		}
		out = append(out, frag...)
		if !isPrefix {
			return out, nil
		}
	}
}

// CertSPKISHA256 returns the SHA-256 of the leaf certificate's DER SPKI.
func CertSPKISHA256(cert tls.Certificate) ([32]byte, error) {
	var zero [32]byte
	if len(cert.Certificate) == 0 {
		return zero, errors.New("empty TLS certificate")
	}
	return spkiFromDER(cert.Certificate[0])
}

func spkiFromDER(der []byte) ([32]byte, error) {
	var zero [32]byte
	cert, err := parseX509Cert(der)
	if err != nil {
		return zero, err
	}
	return sha256.Sum256(cert.RawSubjectPublicKeyInfo), nil
}

// pinnedControlTLS returns a TLS 1.3 client config pinned strictly to pin.
func pinnedControlTLS(pin [32]byte) *tls.Config {
	return &tls.Config{
		MinVersion:         tls.VersionTLS13,
		InsecureSkipVerify: true, // replaced by SPKI pin verification below
		VerifyConnection: func(cs tls.ConnectionState) error {
			if len(cs.PeerCertificates) == 0 || sha256.Sum256(cs.PeerCertificates[0].RawSubjectPublicKeyInfo) != pin {
				return errors.New("relay server public key does not match tls_pubkey_hash")
			}
			return nil
		},
	}
}

// parseClientRemoteAddr converts a relay-supplied client IP/port into a safe
// *net.TCPAddr for peerGate bucketing only (never for auth). Invalid values
// fall back to the fixed sentinel 0.0.0.0:0.
func parseClientRemoteAddr(ipStr string, port int) *net.TCPAddr {
	addr, err := netip.ParseAddr(strings.TrimSpace(ipStr))
	if err != nil || !addr.IsValid() {
		return &net.TCPAddr{IP: net.IPv4zero, Port: 0}
	}
	addr = addr.Unmap()
	if port < 0 || port > 65535 {
		port = 0
	}
	return &net.TCPAddr{IP: net.IP(addr.AsSlice()), Port: port}
}

// prefixConn drains any bytes already buffered by bufio.Reader before reading
// directly from the underlying net.Conn, and overrides RemoteAddr when set.
type prefixConn struct {
	net.Conn
	br     *bufio.Reader
	remote net.Addr
}

func (c *prefixConn) Read(p []byte) (int, error) {
	if c.br != nil {
		if c.br.Buffered() > 0 {
			return c.br.Read(p)
		}
		c.br = nil
	}
	return c.Conn.Read(p)
}

func (c *prefixConn) RemoteAddr() net.Addr {
	if c.remote != nil {
		return c.remote
	}
	return c.Conn.RemoteAddr()
}

func (c *prefixConn) CloseWrite() error {
	if cw, ok := c.Conn.(interface{ CloseWrite() error }); ok {
		return cw.CloseWrite()
	}
	return nil
}
