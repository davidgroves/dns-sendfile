package server

import (
	"crypto/tls"
	"fmt"
	"net"

	"github.com/dns-sendfile/dns-sendfile/internal/logging"
	"github.com/miekg/dns"
)

// ServeDoT starts a DoT listener and serves DNS over TLS. It blocks until the listener fails.
func ServeDoT(handler *Handler, port int, tlsCert, tlsKey string) error {
	if port <= 0 {
		port = 853
	}
	cert, err := tls.LoadX509KeyPair(tlsCert, tlsKey)
	if err != nil {
		return fmt.Errorf("dot tls: %w", err)
	}
	tlsConfig := &tls.Config{Certificates: []tls.Certificate{cert}}
	listener, err := tls.Listen("tcp", net.JoinHostPort("", fmt.Sprintf("%d", port)), tlsConfig)
	if err != nil {
		return fmt.Errorf("dot listen: %w", err)
	}
	defer listener.Close()
	logging.Infof("DoT server listening on port %d", port)
	dnsServer := &dns.Server{Listener: listener, Handler: handler}
	return dnsServer.ActivateAndServe()
}
