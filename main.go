package main

import (
	"context"
	"flag"
	"fmt"
	"io"
	"net"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"time"

	"github.com/dns-sendfile/dns-sendfile/internal/acmeclient"
	"github.com/dns-sendfile/dns-sendfile/internal/client"
	"github.com/dns-sendfile/dns-sendfile/internal/logging"
	"github.com/dns-sendfile/dns-sendfile/internal/server"
)

// version is set at build time via -ldflags "-X main.version=..."
var version string

func getVersion() string {
	if version != "" {
		return version
	}
	// Detect from git when not set at build time
	dir, err := findGitRoot()
	if err != nil {
		return "unknown"
	}
	tag, err := exec.Command("git", "-C", dir, "describe", "--tags", "--exact-match", "HEAD").Output()
	if err == nil {
		return strings.TrimSpace(string(tag))
	}
	hash, err := exec.Command("git", "-C", dir, "rev-parse", "--short", "HEAD").Output()
	if err != nil {
		return "unknown"
	}
	return fmt.Sprintf("dev-%s-%s", time.Now().Format("20060102"), strings.TrimSpace(string(hash)))
}

func findGitRoot() (string, error) {
	dir, err := os.Getwd()
	if err != nil {
		return "", err
	}
	for {
		if _, err := os.Stat(filepath.Join(dir, ".git")); err == nil {
			return dir, nil
		}
		parent := filepath.Dir(dir)
		if parent == dir {
			return "", fmt.Errorf("not in a git repo")
		}
		dir = parent
	}
}

// bindAddrs collects repeated -bindaddr values for the server.
type bindAddrs []string

func (b *bindAddrs) String() string { return "" }
func (b *bindAddrs) Set(s string) error {
	*b = append(*b, s)
	return nil
}

// serverIPs collects repeated -server-ip values (IPv4 or IPv6) for the zone apex.
type serverIPs []net.IP

func (s *serverIPs) String() string { return "" }
func (s *serverIPs) Set(str string) error {
	ip := net.ParseIP(str)
	if ip == nil {
		return fmt.Errorf("invalid IP: %s", str)
	}
	*s = append(*s, ip)
	return nil
}

// serverNSList collects repeated -server-ns values (NS hostnames for zone apex).
type serverNSList []string

func (s *serverNSList) String() string { return "" }
func (s *serverNSList) Set(str string) error {
	*s = append(*s, str)
	return nil
}

var (
	bothFlags   = []string{"domain", "port", "loglevel", "version"}
	clientFlags = []string{"transport", "dns-server", "doh-url", "ip4", "ip6", "insecure", "file", "fileid", "min-delay", "max-delay", "redundancy", "labels"}
	serverFlags = []string{"server", "outdir", "bindaddr", "server-ip", "server-ns", "serve-udp", "serve-tcp", "serve-dot", "serve-doh", "serve-doq", "dot-port", "doh-port", "doq-port", "webport", "tls-cert", "tls-key", "obtain-cert", "acme-domain", "acme-account-key", "acme-url", "acme-port"}
)

func printFlagsByNames(w io.Writer, names []string) {
	for _, name := range names {
		f := flag.Lookup(name)
		if f == nil {
			continue
		}
		if b, ok := f.Value.(interface{ IsBoolFlag() bool }); ok && b.IsBoolFlag() {
			fmt.Fprintf(w, "  -%s\n    \t%s\n", name, f.Usage)
		} else {
			def := ""
			if f.DefValue != "" {
				def = fmt.Sprintf(" (default %q)", f.DefValue)
			}
			fmt.Fprintf(w, "  -%s value\n    \t%s%s\n", name, f.Usage, def)
		}
	}
}

func printSectionedHelp() {
	prog := filepath.Base(os.Args[0])
	fmt.Fprintf(os.Stderr, "Usage of %s:\n\n", prog)
	fmt.Fprintf(os.Stderr, "Flags (both client and server):\n")
	printFlagsByNames(os.Stderr, bothFlags)
	fmt.Fprintf(os.Stderr, "\nClient-only flags:\n")
	printFlagsByNames(os.Stderr, clientFlags)
	fmt.Fprintf(os.Stderr, "\nServer-only flags:\n")
	printFlagsByNames(os.Stderr, serverFlags)
}

func main() {
	serverMode := flag.Bool("server", false, "run as DNS server (receive files)")
	outdir := flag.String("outdir", ".", "server: directory to write received files")
	port := flag.Int("port", 0, "server: port to listen on (default 53); client: DNS server port (default: 53 udp/tcp, 853 dot/doq, 443 doh)")
	bindAddrsFlag := bindAddrs(nil)
	flag.Var(&bindAddrsFlag, "bindaddr", "server: address to bind to (can be repeated); 0.0.0.0 or :: for all; default: all interfaces")
	serverIPsFlag := serverIPs(nil)
	flag.Var(&serverIPsFlag, "server-ip", "server: A or AAAA for zone apex (repeatable); makes the domain functional")
	serverNSFlag := serverNSList(nil)
	flag.Var(&serverNSFlag, "server-ns", "server: NS hostname for zone apex, same as parent (repeatable)")
	serveUDP := flag.Bool("serve-udp", false, "server: serve DNS over UDP on port")
	serveTCP := flag.Bool("serve-tcp", false, "server: serve DNS over TCP on port")
	serveDoT := flag.Bool("serve-dot", false, "server: also serve DNS over TLS on --dot-port")
	serveDoH := flag.Bool("serve-doh", false, "server: also serve DNS over HTTPS on --doh-port")
	serveDoQ := flag.Bool("serve-doq", false, "server: also serve DNS over QUIC on --doq-port")
	dotPort := flag.Int("dot-port", 853, "server: DoT listen port")
	dohPort := flag.Int("doh-port", 443, "server: DoH listen port")
	doqPort := flag.Int("doq-port", 853, "server: DoQ listen port")
	webport := flag.Int("webport", 0, "server: port for HTTPS file browser (optional); uses --tls-cert/--tls-key")
	tlsCert := flag.String("tls-cert", "", "server: TLS certificate file (for DoT/DoH/DoQ); obtain-cert: output path")
	tlsKey := flag.String("tls-key", "", "server: TLS key file (for DoT/DoH/DoQ); obtain-cert: output path")
	obtainCert := flag.Bool("obtain-cert", false, "obtain Let's Encrypt certificate via ACME HTTP-01 and exit")
	acmeDomain := flag.String("acme-domain", "", "comma-separated domain(s) for ACME (e.g. dot.example.com)")
	acmeAccountKey := flag.String("acme-account-key", "", "path to ACME account key PEM (created if missing)")
	acmeURL := flag.String("acme-url", "", "ACME directory URL (default: Let's Encrypt production)")
	acmePort := flag.Int("acme-port", 80, "port for ACME HTTP-01 challenge (default 80)")
	loglevel := flag.String("loglevel", "info", "log level: data, debug, info, warn, critical")
	showVersion := flag.Bool("version", false, "print version and exit")

	// Client flags
	transport := flag.String("transport", "udp", "client: udp, tcp, dot, doh, or doq")
	dnsServer := flag.String("dns-server", "", "client: DNS server hostname or IP (for doh: URL when transport is doh)")
	dohURL := flag.String("doh-url", "", "client: DoH URL (e.g. https://host/dns-query); used when transport is doh")
	domain := flag.String("domain", "", "domain: server only processes queries under this domain; client appends it to query names (required)")
	ip4 := flag.Bool("ip4", false, "client: force IPv4")
	ip6 := flag.Bool("ip6", false, "client: force IPv6")
	insecure := flag.Bool("insecure", false, "client: skip TLS certificate verification (testing only)")
	file := flag.String("file", "", "client: file to send")
	fileid := flag.String("fileid", "", "client: transfer ID (default: random 16-char alphanumeric)")
	minDelay := flag.Int("min-delay", 0, "client: min inter-packet delay (ms)")
	maxDelay := flag.Int("max-delay", 100, "client: max inter-packet delay (ms)")
	redundancy := flag.Int("redundancy", 2, "client: FEC parity chunks (K)")
	labels := flag.Int("labels", 1, "client: Base32 payload labels per query (1-3)")

	flag.Usage = func() {
		fmt.Fprintf(os.Stderr, "Run '%s -h' for usage.\n", filepath.Base(os.Args[0]))
		os.Exit(2)
	}
	for _, arg := range os.Args[1:] {
		if arg == "-h" || arg == "--help" {
			printSectionedHelp()
			os.Exit(0)
		}
	}
	flag.Parse()

	if *showVersion {
		fmt.Println(getVersion())
		os.Exit(0)
	}

	level, err := logging.ParseLevel(*loglevel)
	if err != nil {
		fmt.Fprintf(os.Stderr, "loglevel: %v\n", err)
		os.Exit(1)
	}
	logging.Init(level, os.Stdout)

	if *obtainCert {
		if *acmeDomain == "" || *tlsCert == "" || *tlsKey == "" {
			fmt.Fprintf(os.Stderr, "obtain-cert requires: --acme-domain, --tls-cert, --tls-key\n")
			os.Exit(1)
		}
		parts := strings.Split(*acmeDomain, ",")
		var domains []string
		for _, p := range parts {
			if d := strings.TrimSpace(p); d != "" {
				domains = append(domains, d)
			}
		}
		if len(domains) == 0 {
			fmt.Fprintf(os.Stderr, "obtain-cert: at least one domain required in --acme-domain\n")
			os.Exit(1)
		}
		ctx, cancel := context.WithTimeout(context.Background(), 5*time.Minute)
		defer cancel()
		if err := acmeclient.Obtain(ctx, acmeclient.ObtainConfig{
			Domains:          domains,
			ACMEDirectoryURL: *acmeURL,
			AccountKeyPath:   *acmeAccountKey,
			CertOutputPath:   *tlsCert,
			KeyOutputPath:    *tlsKey,
			HTTPPort:         *acmePort,
		}); err != nil {
			logging.Criticalf("obtain-cert failed: %v", err)
			os.Exit(1)
		}
		return
	}

	if *serverMode {
		if *domain == "" {
			fmt.Fprintf(os.Stderr, "server requires --domain\n")
			os.Exit(1)
		}
		if (*serveDoT || *serveDoQ || *webport > 0) && (*tlsCert == "" || *tlsKey == "") {
			fmt.Fprintf(os.Stderr, "server: --serve-dot, --serve-doq, and --webport require --tls-cert and --tls-key\n")
			os.Exit(1)
		}
		serveUDPVal := *serveUDP
		serveTCPVal := *serveTCP
		if !serveUDPVal && !serveTCPVal {
			serveUDPVal = true // default: UDP only
		}
		serverPort := *port
		if serverPort <= 0 {
			serverPort = 53
		}
		cfg := server.Config{
			Outdir:    *outdir,
			Port:      serverPort,
			Domain:    *domain,
			BindAddrs: []string(bindAddrsFlag),
			ServerIPs: []net.IP(serverIPsFlag),
			ServerNS:  []string(serverNSFlag),
			ServeUDP:  serveUDPVal,
			ServeTCP:  serveTCPVal,
			ServeDoT:  *serveDoT,
			DotPort:   *dotPort,
			ServeDoH:  *serveDoH,
			DohPort:   *dohPort,
			ServeDoQ:  *serveDoQ,
			DoqPort:   *doqPort,
			WebPort:   *webport,
			TLSCert:   *tlsCert,
			TLSKey:    *tlsKey,
		}
		if err := server.RunWithConfig(cfg); err != nil {
			logging.Criticalf("server failed: %v", err)
			os.Exit(1)
		}
		return
	}

	// Client mode
	if *domain == "" || *file == "" {
		fmt.Fprintf(os.Stderr, "client requires: --domain, --file\n")
		os.Exit(1)
	}
	if *labels < 1 || *labels > 3 {
		fmt.Fprintf(os.Stderr, "client: --labels must be 1, 2, or 3\n")
		os.Exit(1)
	}
	trKind := client.TransportKind(*transport)
	switch trKind {
	case client.TransportUDP, client.TransportTCP, client.TransportDoT, client.TransportDoH, client.TransportDoQ:
		// valid
	default:
		trKind = client.TransportUDP
	}
	if err := client.Run(client.Config{
		Transport:   trKind,
		DNSServer:   *dnsServer,
		DOHURL:      *dohURL,
		Domain:      *domain,
		Port:        *port,
		ForceIPv4:   *ip4,
		ForceIPv6:   *ip6,
		InsecureTLS: *insecure,
		File:        *file,
		FileID:      *fileid,
		MinDelay:    *minDelay,
		MaxDelay:    *maxDelay,
		Redundancy:  *redundancy,
		Labels:      *labels,
	}); err != nil {
		logging.Criticalf("client failed: %v", err)
		os.Exit(1)
	}
}
