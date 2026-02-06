package client

import (
	"fmt"
	"net"
	"strconv"

	"github.com/miekg/dns"
)

// Transport sends a DNS query and returns the response.
type Transport interface {
	Exchange(m *dns.Msg) (*dns.Msg, error)
}

// NewTransport builds a Transport from client config. Returns nil, nil when transport is udp and DNSServer is empty (system resolver).
func NewTransport(cfg Config) (Transport, error) {
	port := cfg.Port
	if port <= 0 {
		port = 53
	}
	switch cfg.Transport {
	case TransportUDP:
		if cfg.DNSServer == "" {
			return nil, nil
		}
		addr, err := Resolve(cfg.DNSServer, port, cfg.ForceIPv4, cfg.ForceIPv6)
		if err != nil {
			return nil, err
		}
		return NewUDPTransport(addr), nil
	case TransportTCP:
		if cfg.DNSServer == "" {
			return nil, fmt.Errorf("tcp transport requires --dns-server")
		}
		addr, err := Resolve(cfg.DNSServer, port, cfg.ForceIPv4, cfg.ForceIPv6)
		if err != nil {
			return nil, err
		}
		return NewTCPTransport(addr), nil
	case TransportDoT:
		return newDoTTransport(cfg) // in transport_dot.go
	case TransportDoH:
		return newDoHTransport(cfg) // in transport_doh.go
	case TransportDoQ:
		return newDoQTransport(cfg) // in transport_doq.go
	default:
		// default: treat as udp
		if cfg.DNSServer == "" {
			return nil, nil
		}
		addr, err := Resolve(cfg.DNSServer, port, cfg.ForceIPv4, cfg.ForceIPv6)
		if err != nil {
			return nil, err
		}
		return NewUDPTransport(addr), nil
	}
}

// Resolve picks the best IP for the DNS server: IPv6 if AAAA present (unless forceIPv4), else IPv4.
func Resolve(host string, port int, forceIPv4, forceIPv6 bool) (string, error) {
	if forceIPv4 && forceIPv6 {
		return "", fmt.Errorf("cannot force both ip4 and ip6")
	}
	// If host is already an IP, use it
	if ip := net.ParseIP(host); ip != nil {
		return net.JoinHostPort(host, strconv.Itoa(port)), nil
	}
	ips, err := net.LookupIP(host)
	if err != nil {
		return "", fmt.Errorf("lookup %s: %w", host, err)
	}
	var ipv4, ipv6 net.IP
	for _, ip := range ips {
		if ip.To4() != nil {
			ipv4 = ip
			break
		}
	}
	for _, ip := range ips {
		if ip.To4() == nil && ip.To16() != nil {
			ipv6 = ip
			break
		}
	}
	if forceIPv6 {
		if ipv6 != nil {
			return net.JoinHostPort(ipv6.String(), strconv.Itoa(port)), nil
		}
		return "", fmt.Errorf("no AAAA record for %s", host)
	}
	if forceIPv4 {
		if ipv4 != nil {
			return net.JoinHostPort(ipv4.String(), strconv.Itoa(port)), nil
		}
		return "", fmt.Errorf("no A record for %s", host)
	}
	// Prefer IPv6 if present
	if ipv6 != nil {
		return net.JoinHostPort(ipv6.String(), strconv.Itoa(port)), nil
	}
	if ipv4 != nil {
		return net.JoinHostPort(ipv4.String(), strconv.Itoa(port)), nil
	}
	return "", fmt.Errorf("no A or AAAA record for %s", host)
}
