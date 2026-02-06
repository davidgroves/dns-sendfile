package client

import (
	"context"
	"crypto/tls"
	"encoding/binary"
	"fmt"
	"io"
	"sync"
	"time"

	"github.com/miekg/dns"
	"github.com/quic-go/quic-go"
)

const doqALPN = "doq"

// DoQTransport sends DNS queries over QUIC (RFC 9250).
type DoQTransport struct {
	addr       string
	serverName string
	insecure   bool
	mu         sync.Mutex
	conn       *quic.Conn
}

// NewDoQTransport returns a Transport that uses DoQ to the given address (host:port).
// serverName is used for TLS SNI. insecure skips cert verification.
func NewDoQTransport(addr, serverName string, insecure bool) (*DoQTransport, error) {
	t := &DoQTransport{addr: addr, serverName: serverName, insecure: insecure}
	// Connection established on first Exchange
	return t, nil
}

func (d *DoQTransport) getConn(ctx context.Context) (*quic.Conn, error) {
	d.mu.Lock()
	defer d.mu.Unlock()
	if d.conn != nil {
		return d.conn, nil
	}
	tlsConf := &tls.Config{
		ServerName:         d.serverName,
		InsecureSkipVerify: d.insecure,
		NextProtos:         []string{doqALPN},
	}
	conn, err := quic.DialAddr(ctx, d.addr, tlsConf, &quic.Config{})
	if err != nil {
		return nil, err
	}
	d.conn = conn
	return d.conn, nil
}

// Exchange sends m and returns the response or an error.
// Per RFC 9250, Message ID is set to 0 and each message is prefixed with 2-octet length (big-endian).
func (d *DoQTransport) Exchange(m *dns.Msg) (*dns.Msg, error) {
	m.Id = 0 // DoQ requires Message ID 0
	packed, err := m.Pack()
	if err != nil {
		return nil, err
	}

	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()

	conn, err := d.getConn(ctx)
	if err != nil {
		return nil, err
	}

	stream, err := conn.OpenStreamSync(ctx)
	if err != nil {
		return nil, err
	}
	defer stream.Close()

	// Write: 2-byte length (big-endian) + message
	lenBuf := make([]byte, 2)
	binary.BigEndian.PutUint16(lenBuf, uint16(len(packed)))
	if _, err := stream.Write(lenBuf); err != nil {
		return nil, err
	}
	if _, err := stream.Write(packed); err != nil {
		return nil, err
	}
	if err := stream.Close(); err != nil {
		return nil, err
	}

	// Read: 2-byte length + response
	if _, err := io.ReadFull(stream, lenBuf); err != nil {
		return nil, err
	}
	respLen := binary.BigEndian.Uint16(lenBuf)
	respBuf := make([]byte, respLen)
	if _, err := io.ReadFull(stream, respBuf); err != nil {
		return nil, err
	}
	r := new(dns.Msg)
	if err := r.Unpack(respBuf); err != nil {
		return nil, err
	}
	return r, nil
}

func newDoQTransport(cfg Config) (Transport, error) {
	if cfg.DNSServer == "" {
		return nil, fmt.Errorf("doq transport requires --dns-server")
	}
	port := cfg.Port
	if port <= 0 {
		port = 8853
	}
	addr, err := Resolve(cfg.DNSServer, port, cfg.ForceIPv4, cfg.ForceIPv6)
	if err != nil {
		return nil, err
	}
	return NewDoQTransport(addr, cfg.DNSServer, cfg.InsecureTLS)
}
