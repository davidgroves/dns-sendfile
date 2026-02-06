package server

import (
	"fmt"
	"net"
	"strconv"

	"github.com/dns-sendfile/dns-sendfile/internal/logging"
	"github.com/miekg/dns"
)

// Config holds server options. Use RunWithConfig to start with optional DoT/DoH/DoQ.
type Config struct {
	Outdir    string
	Port      int
	Domain    string
	BindAddrs []string
	ServerIPs []net.IP // A/AAAA for zone apex (repeatable --server-ip)
	ServerNS  []string // NS hostnames for zone apex, same as parent (repeatable --server-ns)
	ServeDoT  bool
	DotPort   int // default 853
	ServeDoH  bool
	DohPort   int // default 8443
	ServeDoQ  bool
	DoqPort   int // default 8853
	WebPort   int // 0 = disabled; HTTPS file browser using TLSCert/TLSKey
	TLSCert   string
	TLSKey    string
}

// Run starts the DNS server on UDP and TCP on port; writes received files to outdir.
// If domain is non-empty, only queries whose name ends with that domain are reassembled.
// If bindAddrs is empty, listens on all interfaces. Otherwise listens on each address.
func Run(outdir string, port int, domain string, bindAddrs []string) error {
	return RunWithConfig(Config{
		Outdir:    outdir,
		Port:      port,
		Domain:    domain,
		BindAddrs: bindAddrs,
	})
}

// RunWithConfig starts the DNS server and optionally DoT/DoH/DoQ listeners.
func RunWithConfig(cfg Config) error {
	outdir := cfg.Outdir
	port := cfg.Port
	domain := cfg.Domain
	bindAddrs := cfg.BindAddrs
	handler := NewHandler(outdir, domain, cfg.ServerIPs, cfg.ServerNS)
	portStr := strconv.Itoa(port)

	// Start optional encrypted transports in goroutines
	if cfg.ServeDoT && cfg.TLSCert != "" && cfg.TLSKey != "" {
		dotPort := cfg.DotPort
		if dotPort <= 0 {
			dotPort = 853
		}
		go func() {
			if err := ServeDoT(handler, dotPort, cfg.TLSCert, cfg.TLSKey); err != nil {
				logging.Criticalf("DoT server: %v", err)
			}
		}()
	}
	if cfg.ServeDoH {
		dohPort := cfg.DohPort
		if dohPort <= 0 {
			dohPort = 8443
		}
		go func() {
			if err := ServeDoH(handler, dohPort, cfg.TLSCert, cfg.TLSKey); err != nil {
				logging.Criticalf("DoH server: %v", err)
			}
		}()
	}
	if cfg.ServeDoQ && cfg.TLSCert != "" && cfg.TLSKey != "" {
		doqPort := cfg.DoqPort
		if doqPort <= 0 {
			doqPort = 8853
		}
		go func() {
			if err := ServeDoQ(handler, doqPort, cfg.TLSCert, cfg.TLSKey); err != nil {
				logging.Criticalf("DoQ server: %v", err)
			}
		}()
	}
	if cfg.WebPort > 0 && cfg.TLSCert != "" && cfg.TLSKey != "" {
		go func() {
			if err := ServeWeb(cfg.WebPort, cfg.Outdir, cfg.TLSCert, cfg.TLSKey); err != nil {
				logging.Criticalf("Web server: %v", err)
			}
		}()
	}

	if len(bindAddrs) == 0 {
		udpConn, err := net.ListenUDP("udp", &net.UDPAddr{Port: port})
		if err != nil {
			return fmt.Errorf("udp listen: %w", err)
		}
		defer udpConn.Close()
		tcpListener, err := net.ListenTCP("tcp", &net.TCPAddr{Port: port})
		if err != nil {
			return fmt.Errorf("tcp listen: %w", err)
		}
		defer tcpListener.Close()

		if domain != "" {
			logging.Infof("DNS server listening on UDP and TCP port %d outdir=%s domain=%s", port, outdir, domain)
		} else {
			logging.Infof("DNS server listening on UDP and TCP port %d outdir=%s", port, outdir)
		}
		return dns.ActivateAndServe(tcpListener, udpConn, handler)
	}

	// Listen on each bind address; start one ActivateAndServe goroutine per address.
	var closers []func()
	defer func() {
		for _, closeFn := range closers {
			closeFn()
		}
	}()
	for _, addr := range bindAddrs {
		udpAddr, err := net.ResolveUDPAddr("udp", net.JoinHostPort(addr, portStr))
		if err != nil {
			return fmt.Errorf("resolve udp %s:%s: %w", addr, portStr, err)
		}
		tcpAddr, err := net.ResolveTCPAddr("tcp", net.JoinHostPort(addr, portStr))
		if err != nil {
			return fmt.Errorf("resolve tcp %s:%s: %w", addr, portStr, err)
		}
		udpConn, err := net.ListenUDP("udp", udpAddr)
		if err != nil {
			return fmt.Errorf("udp listen %s: %w", addr, err)
		}
		uc := udpConn
		closers = append(closers, func() { uc.Close() })
		tcpListener, err := net.ListenTCP("tcp", tcpAddr)
		if err != nil {
			return fmt.Errorf("tcp listen %s: %w", addr, err)
		}
		tl := tcpListener
		closers = append(closers, func() { tl.Close() })

		if domain != "" {
			logging.Infof("DNS server listening on %s port %d outdir=%s domain=%s", addr, port, outdir, domain)
		} else {
			logging.Infof("DNS server listening on %s port %d outdir=%s", addr, port, outdir)
		}
		tcpL := tcpListener
		udpC := udpConn
		go func() {
			_ = dns.ActivateAndServe(tcpL, udpC, handler)
		}()
	}
	closers = nil // do not close on return; we block below
	select {}
}
