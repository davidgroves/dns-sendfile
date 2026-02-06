package server

import (
	"math/rand"
	"net"
	"strings"

	"github.com/dns-sendfile/dns-sendfile/internal/logging"
	"github.com/miekg/dns"
)

// Handler implements dns.Handler and reassembles exfil streams
type Handler struct {
	outdir  string
	domain  string // if set, only process queries whose name ends with this domain
	reassem *Reassembler
}

// NewHandler returns a DNS handler that writes received files to outdir.
// If domain is non-empty, only query names ending with that domain are reassembled.
func NewHandler(outdir, domain string) *Handler {
	return &Handler{
		outdir:  outdir,
		domain:  strings.TrimSuffix(strings.ToLower(domain), "."),
		reassem: NewReassembler(outdir),
	}
}

// ServeDNS implements dns.Handler (TCP path)
func (h *Handler) ServeDNS(w dns.ResponseWriter, r *dns.Msg) {
	if len(r.Question) > 0 {
		q := r.Question[0]
		logging.Debugf("packet from %s: %s %s", w.RemoteAddr(), q.Name, dns.TypeToString[q.Qtype])
	} else {
		logging.Debugf("packet from %s: no question", w.RemoteAddr())
	}
	msg := h.Handle(r)
	_ = w.WriteMsg(msg)
}

// Handle processes one DNS query and returns response with random A/AAAA/TXT/CNAME
func (h *Handler) Handle(r *dns.Msg) *dns.Msg {
	msg := new(dns.Msg)
	msg.SetReply(r)
	msg.Authoritative = true

	if len(r.Question) == 0 {
		msg.Rcode = dns.RcodeFormatError
		return msg
	}
	q := r.Question[0]
	// If server domain is set, only reassemble queries whose name ends with that domain
	if h.domain == "" {
		h.reassem.ProcessQuery(q.Name, q.Qtype)
	} else {
		nameNorm := strings.TrimSuffix(strings.ToLower(q.Name), ".")
		if nameNorm == h.domain || strings.HasSuffix(nameNorm, "."+h.domain) {
			h.reassem.ProcessQuery(q.Name, q.Qtype)
		}
	}

	// Respond with random answer based on qtype
	switch q.Qtype {
	case dns.TypeA:
		msg.Answer = append(msg.Answer, &dns.A{
			Hdr: dns.RR_Header{Name: q.Name, Rrtype: dns.TypeA, Class: dns.ClassINET, Ttl: 60},
			A:   randomIPv4(),
		})
	case dns.TypeAAAA:
		msg.Answer = append(msg.Answer, &dns.AAAA{
			Hdr:  dns.RR_Header{Name: q.Name, Rrtype: dns.TypeAAAA, Class: dns.ClassINET, Ttl: 60},
			AAAA: randomIPv6(),
		})
	case dns.TypeTXT:
		msg.Answer = append(msg.Answer, &dns.TXT{
			Hdr: dns.RR_Header{Name: q.Name, Rrtype: dns.TypeTXT, Class: dns.ClassINET, Ttl: 60},
			Txt: []string{randomTXT()},
		})
	case dns.TypeCNAME:
		msg.Answer = append(msg.Answer, &dns.CNAME{
			Hdr:    dns.RR_Header{Name: q.Name, Rrtype: dns.TypeCNAME, Class: dns.ClassINET, Ttl: 60},
			Target: randomCNAME(),
		})
	default:
		msg.Rcode = dns.RcodeNotImplemented
	}
	return msg
}

func randomIPv4() net.IP {
	// 10.x.x.x
	return net.IPv4(10, byte(rand.Intn(256)), byte(rand.Intn(256)), byte(rand.Intn(256)))
}

func randomIPv6() net.IP {
	// fd00::/8
	ip := make(net.IP, 16)
	ip[0] = 0xfd
	ip[1] = byte(rand.Intn(256))
	for i := 2; i < 16; i++ {
		ip[i] = byte(rand.Intn(256))
	}
	return ip
}

func randomTXT() string {
	const chars = "abcdefghijklmnopqrstuvwxyz0123456789"
	b := make([]byte, 8+rand.Intn(16))
	for i := range b {
		b[i] = chars[rand.Intn(len(chars))]
	}
	return string(b)
}

func randomCNAME() string {
	const chars = "abcdefghijklmnopqrstuvwxyz0123456789"
	b := make([]byte, 8+rand.Intn(8))
	for i := range b {
		b[i] = chars[rand.Intn(len(chars))]
	}
	return string(b) + ".example.com."
}
