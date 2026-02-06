package server

import (
	"net"
	"testing"

	"github.com/miekg/dns"
)

func TestHandle_NoQuestion(t *testing.T) {
	h := NewHandler(t.TempDir(), "", nil, nil)
	req := new(dns.Msg)
	msg := h.Handle(req)
	if msg.Rcode != dns.RcodeFormatError {
		t.Errorf("Handle(no question) Rcode = %s, want FormatError", dns.RcodeToString[msg.Rcode])
	}
}

func TestHandle_NonApexQuery(t *testing.T) {
	h := NewHandler(t.TempDir(), "", nil, nil)
	req := new(dns.Msg)
	req.SetQuestion("foo.bar.example.com.", dns.TypeA)
	msg := h.Handle(req)
	if msg.Rcode != dns.RcodeSuccess {
		t.Errorf("Handle(A query) Rcode = %s, want Success", dns.RcodeToString[msg.Rcode])
	}
	if len(msg.Answer) != 1 {
		t.Fatalf("Handle(A query) Answer length = %d, want 1", len(msg.Answer))
	}
	if a, ok := msg.Answer[0].(*dns.A); !ok {
		t.Errorf("Handle(A query) Answer[0] = %T, want *dns.A", msg.Answer[0])
	} else if a.A == nil || a.A.To4() == nil {
		t.Errorf("Handle(A query) A record has no IPv4")
	}
}

func TestHandle_ApexSOA(t *testing.T) {
	h := NewHandler(t.TempDir(), "example.com", nil, nil)
	req := new(dns.Msg)
	req.SetQuestion("example.com.", dns.TypeSOA)
	msg := h.Handle(req)
	if msg.Rcode != dns.RcodeSuccess {
		t.Errorf("Handle(SOA apex) Rcode = %s, want Success", dns.RcodeToString[msg.Rcode])
	}
	if len(msg.Answer) != 1 {
		t.Fatalf("Handle(SOA apex) Answer length = %d, want 1", len(msg.Answer))
	}
	if soa, ok := msg.Answer[0].(*dns.SOA); !ok {
		t.Errorf("Handle(SOA apex) Answer[0] = %T, want *dns.SOA", msg.Answer[0])
	} else if soa.Ns != "example.com." {
		t.Errorf("Handle(SOA apex) Ns = %q, want example.com.", soa.Ns)
	}
}

func TestHandle_ApexA_WithServerIPs(t *testing.T) {
	ips := []net.IP{net.ParseIP("192.168.1.1")}
	h := NewHandler(t.TempDir(), "example.com", ips, nil)
	req := new(dns.Msg)
	req.SetQuestion("example.com.", dns.TypeA)
	msg := h.Handle(req)
	if msg.Rcode != dns.RcodeSuccess {
		t.Errorf("Handle(A apex with IPs) Rcode = %s, want Success", dns.RcodeToString[msg.Rcode])
	}
	if len(msg.Answer) != 1 {
		t.Fatalf("Handle(A apex with IPs) Answer length = %d, want 1", len(msg.Answer))
	}
	if a, ok := msg.Answer[0].(*dns.A); !ok {
		t.Errorf("Handle(A apex) Answer[0] = %T, want *dns.A", msg.Answer[0])
	} else if a.A.String() != "192.168.1.1" {
		t.Errorf("Handle(A apex) A = %s, want 192.168.1.1", a.A)
	}
}

func TestHandle_ApexNS_WithServerNS(t *testing.T) {
	ns := []string{"ns1.example.com"}
	h := NewHandler(t.TempDir(), "example.com", nil, ns)
	req := new(dns.Msg)
	req.SetQuestion("example.com.", dns.TypeNS)
	msg := h.Handle(req)
	if msg.Rcode != dns.RcodeSuccess {
		t.Errorf("Handle(NS apex with NS) Rcode = %s, want Success", dns.RcodeToString[msg.Rcode])
	}
	if len(msg.Answer) != 1 {
		t.Fatalf("Handle(NS apex with NS) Answer length = %d, want 1", len(msg.Answer))
	}
	if nsRR, ok := msg.Answer[0].(*dns.NS); !ok {
		t.Errorf("Handle(NS apex) Answer[0] = %T, want *dns.NS", msg.Answer[0])
	} else if nsRR.Ns != "ns1.example.com." {
		t.Errorf("Handle(NS apex) Ns = %q, want ns1.example.com.", nsRR.Ns)
	}
}

func TestHandle_NotImplemented(t *testing.T) {
	h := NewHandler(t.TempDir(), "", nil, nil)
	req := new(dns.Msg)
	req.SetQuestion("foo.example.com.", dns.TypeMX)
	msg := h.Handle(req)
	if msg.Rcode != dns.RcodeNotImplemented {
		t.Errorf("Handle(MX) Rcode = %s, want NotImplemented", dns.RcodeToString[msg.Rcode])
	}
}
