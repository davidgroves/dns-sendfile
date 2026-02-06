package client

import (
	"crypto/tls"
	"fmt"

	"github.com/miekg/dns"
)

// DoTTransport sends DNS queries over TLS (DNS over TLS).
type DoTTransport struct {
	addr   string
	client *dns.Client
}

// NewDoTTransport returns a Transport that uses TCP-TLS to the given address (host:port).
// serverName is used for TLS SNI (e.g. the original hostname). insecure skips cert verification.
func NewDoTTransport(addr, serverName string, insecure bool) *DoTTransport {
	c := &dns.Client{
		Net: "tcp-tls",
		TLSConfig: &tls.Config{
			ServerName:         serverName,
			InsecureSkipVerify: insecure,
		},
	}
	return &DoTTransport{addr: addr, client: c}
}

// Exchange sends m and returns the response or an error.
func (d *DoTTransport) Exchange(m *dns.Msg) (*dns.Msg, error) {
	r, _, err := d.client.Exchange(m, d.addr)
	return r, err
}

func newDoTTransport(cfg Config) (Transport, error) {
	if cfg.DNSServer == "" {
		return nil, fmt.Errorf("dot transport requires --dns-server")
	}
	port := cfg.Port
	if port <= 0 {
		port = 853
	}
	addr, err := Resolve(cfg.DNSServer, port, cfg.ForceIPv4, cfg.ForceIPv6)
	if err != nil {
		return nil, err
	}
	return NewDoTTransport(addr, cfg.DNSServer, cfg.InsecureTLS), nil
}
