package client

import (
	"github.com/miekg/dns"
)

// TCPTransport sends DNS queries over TCP.
type TCPTransport struct {
	addr   string
	client *dns.Client
}

// NewTCPTransport returns a Transport that uses TCP to the given address (host:port).
func NewTCPTransport(addr string) *TCPTransport {
	c := new(dns.Client)
	c.Net = "tcp"
	return &TCPTransport{addr: addr, client: c}
}

// Exchange sends m and returns the response or an error.
func (t *TCPTransport) Exchange(m *dns.Msg) (*dns.Msg, error) {
	r, _, err := t.client.Exchange(m, t.addr)
	return r, err
}
