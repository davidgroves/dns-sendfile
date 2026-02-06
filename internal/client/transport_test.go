package client

import (
	"testing"
)

func TestResolve_HostIsIP(t *testing.T) {
	tests := []struct {
		host      string
		port      int
		forceIPv4 bool
		forceIPv6 bool
		want      string
	}{
		{"127.0.0.1", 53, false, false, "127.0.0.1:53"},
		{"::1", 5353, false, false, "[::1]:5353"},
		{"192.168.1.1", 53, true, false, "192.168.1.1:53"},
		{"192.168.1.1", 53, false, true, "192.168.1.1:53"},
	}
	for _, tt := range tests {
		got, err := Resolve(tt.host, tt.port, tt.forceIPv4, tt.forceIPv6)
		if err != nil {
			t.Errorf("Resolve(%q, %d, %v, %v): %v", tt.host, tt.port, tt.forceIPv4, tt.forceIPv6, err)
			continue
		}
		if got != tt.want {
			t.Errorf("Resolve(%q, %d, ...) = %q, want %q", tt.host, tt.port, got, tt.want)
		}
	}
}

func TestResolve_ForceBoth(t *testing.T) {
	_, err := Resolve("127.0.0.1", 53, true, true)
	if err == nil {
		t.Error("Resolve with forceIPv4 and forceIPv6 should error")
	}
	if err != nil && err.Error() != "cannot force both ip4 and ip6" {
		t.Errorf("Resolve: got %v, want 'cannot force both ip4 and ip6'", err)
	}
}

func TestNewTransport_UDPEmptyServer(t *testing.T) {
	cfg := Config{Transport: TransportUDP, DNSServer: "", Port: 53}
	tr, err := NewTransport(cfg)
	if err != nil {
		t.Fatalf("NewTransport: %v", err)
	}
	if tr != nil {
		t.Errorf("NewTransport(UDP, empty server) = %v, want nil", tr)
	}
}

func TestNewTransport_TCPEmptyServer(t *testing.T) {
	cfg := Config{Transport: TransportTCP, DNSServer: ""}
	tr, err := NewTransport(cfg)
	if err == nil {
		t.Fatal("NewTransport(TCP, empty server) expected error")
	}
	if tr != nil {
		t.Errorf("NewTransport should return nil transport on error: %v", tr)
	}
	if err != nil && err.Error() != "tcp transport requires --dns-server" {
		t.Errorf("NewTransport: got %v, want 'tcp transport requires --dns-server'", err)
	}
}

func TestNewTransport_UDPWithIP(t *testing.T) {
	cfg := Config{Transport: TransportUDP, DNSServer: "127.0.0.1", Port: 53}
	tr, err := NewTransport(cfg)
	if err != nil {
		t.Fatalf("NewTransport: %v", err)
	}
	if tr == nil {
		t.Fatal("NewTransport(UDP, 127.0.0.1) expected non-nil transport")
	}
	if _, ok := tr.(*UDPTransport); !ok {
		t.Errorf("NewTransport(UDP, ...) = %T, want *UDPTransport", tr)
	}
}
