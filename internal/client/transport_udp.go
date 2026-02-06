package client

import (
	"github.com/miekg/dns"
)

// UDPTransport sends DNS queries over UDP.
type UDPTransport struct {
	addr   string
	client *dns.Client
}

// NewUDPTransport returns a Transport that uses UDP to the given address (host:port).
func NewUDPTransport(addr string) *UDPTransport {
	c := new(dns.Client)
	c.Net = "udp"
	return &UDPTransport{addr: addr, client: c}
}

// Exchange sends m and returns the response or an error.
func (u *UDPTransport) Exchange(m *dns.Msg) (*dns.Msg, error) {
	r, _, err := u.client.Exchange(m, u.addr)
	return r, err
}
