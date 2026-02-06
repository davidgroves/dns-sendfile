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
	ServeUDP  bool     // serve plain DNS over UDP on port (default when no -serve-* given)
	ServeTCP  bool     // serve plain DNS over TCP on port
	ServeDoT  bool
	DotPort   int // default 853
	ServeDoH  bool
	DohPort   int // default 443
	ServeDoQ  bool
	DoqPort   int // default 853
	WebPort   int // 0 = disabled; HTTPS file browser using TLSCert/TLSKey
	TLSCert   string
	TLSKey    string
}

func logTransports(serveUDP, serveTCP bool, port int, addr, domain, outdir string) {
	var transports []string
	if serveUDP {
		transports = append(transports, "UDP")
	}
	if serveTCP {
		transports = append(transports, "TCP")
	}
	trans := transports[0]
	for i := 1; i < len(transports); i++ {
		trans += " and " + transports[i]
	}
	if addr != "" {
		logging.Infof("Listening on %s %s port %d", trans, addr, port)
	} else {
		logging.Infof("Listening on %s port %d", trans, port)
	}
	if domain != "" {
		logging.Infof("outdir=%s domain=%s", outdir, domain)
	} else {
		logging.Infof("outdir=%s", outdir)
	}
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
		ServeUDP:  true,
		ServeTCP:  true,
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
			dohPort = 443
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
			doqPort = 853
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
		// Single-address path: create only the sockets for enabled transports.
		if !cfg.ServeUDP && !cfg.ServeTCP {
			return fmt.Errorf("server: at least one of -serve-udp or -serve-tcp required")
		}
		var udpConn *net.UDPConn
		var tcpListener *net.TCPListener
		if cfg.ServeUDP {
			var err error
			udpConn, err = net.ListenUDP("udp", &net.UDPAddr{Port: port})
			if err != nil {
				return fmt.Errorf("udp listen: %w", err)
			}
			defer udpConn.Close()
		}
		if cfg.ServeTCP {
			var err error
			tcpListener, err = net.ListenTCP("tcp", &net.TCPAddr{Port: port})
			if err != nil {
				return fmt.Errorf("tcp listen: %w", err)
			}
			defer tcpListener.Close()
		}
		logTransports(cfg.ServeUDP, cfg.ServeTCP, port, "", domain, outdir)
		if cfg.ServeTCP {
			go func() { _ = dns.ActivateAndServe(tcpListener, nil, handler) }()
		}
		if cfg.ServeUDP {
			return dns.ActivateAndServe(nil, udpConn, handler)
		}
		return dns.ActivateAndServe(tcpListener, nil, handler)
	}

	// Listen on each bind address; start one goroutine per enabled transport per address.
	if !cfg.ServeUDP && !cfg.ServeTCP {
		return fmt.Errorf("server: at least one of -serve-udp or -serve-tcp required")
	}
	var closers []func()
	defer func() {
		for _, closeFn := range closers {
			closeFn()
		}
	}()
	for _, addr := range bindAddrs {
		if cfg.ServeUDP {
			udpAddr, err := net.ResolveUDPAddr("udp", net.JoinHostPort(addr, portStr))
			if err != nil {
				return fmt.Errorf("resolve udp %s:%s: %w", addr, portStr, err)
			}
			udpConn, err := net.ListenUDP("udp", udpAddr)
			if err != nil {
				return fmt.Errorf("udp listen %s: %w", addr, err)
			}
			uc := udpConn
			closers = append(closers, func() { uc.Close() })
			udpC := udpConn
			go func() { _ = dns.ActivateAndServe(nil, udpC, handler) }()
		}
		if cfg.ServeTCP {
			tcpAddr, err := net.ResolveTCPAddr("tcp", net.JoinHostPort(addr, portStr))
			if err != nil {
				return fmt.Errorf("resolve tcp %s:%s: %w", addr, portStr, err)
			}
			tcpListener, err := net.ListenTCP("tcp", tcpAddr)
			if err != nil {
				return fmt.Errorf("tcp listen %s: %w", addr, err)
			}
			tl := tcpListener
			closers = append(closers, func() { tl.Close() })
			go func() { _ = dns.ActivateAndServe(tl, nil, handler) }()
		}
		logTransports(cfg.ServeUDP, cfg.ServeTCP, port, addr, domain, outdir)
	}
	closers = nil // do not close on return; we block below
	select {}
}
