package client

import (
	"encoding/binary"
	"errors"
	"fmt"
	"hash/crc32"
	"math/rand"
	"net"
	"time"

	"github.com/dns-sendfile/dns-sendfile/internal/logging"
	"github.com/dns-sendfile/dns-sendfile/internal/protocol"
	"github.com/miekg/dns"
)

// SendQuery builds a DNS query with name = label1.label2....labelX.seqno.fileid.domain and sends it.
// If tr is nil, uses the system resolver API (net.LookupIP). Otherwise uses tr.Exchange.
func SendQuery(tr Transport, domain, fileid string, labels []string, seqno uint32, qtype uint16) error {
	name := buildName(labels, seqno, fileid, domain)
	logging.Dataf("send query name=%s", name)

	if tr == nil {
		_, err := net.LookupIP(name)
		if err == nil {
			return nil
		}
		var dnsErr *net.DNSError
		if errors.As(err, &dnsErr) && dnsErr.IsNotFound {
			return nil
		}
		return err
	}

	m := new(dns.Msg)
	m.SetQuestion(dns.Fqdn(name), qtype)
	m.RecursionDesired = false

	r, err := tr.Exchange(m)
	if err != nil {
		return err
	}
	if r != nil && r.Rcode != dns.RcodeSuccess && r.Rcode != dns.RcodeNotAuth {
		return fmt.Errorf("response rcode %s", dns.RcodeToString[r.Rcode])
	}
	return nil
}

func buildName(labels []string, seqno uint32, fileid, domain string) string {
	// label1.label2....seqno.fileid.domain
	s := ""
	for _, l := range labels {
		if s != "" {
			s += "."
		}
		s += l
	}
	s += "." + fmt.Sprintf("%d", seqno) + "." + fileid + "." + domain
	return s
}

// RandomDelay sleeps a random duration between min and max milliseconds.
func RandomDelay(minMs, maxMs int) {
	if maxMs <= minMs {
		return
	}
	ms := minMs + rand.Intn(maxMs-minMs+1)
	time.Sleep(time.Duration(ms) * time.Millisecond)
}

// SendHeader sends the header packet (seqno 0, start sentinel + metadata).
func SendHeader(tr Transport, domain, fileid string, labels int, h *protocol.HeaderPayload) error {
	payload, err := protocol.EncodeHeaderPayload(h)
	if err != nil {
		return err
	}
	full := append([]byte(protocol.StartSentinel), payload...)
	labelStrs := protocol.EncodeToLabels(full, labels)
	return SendQuery(tr, domain, fileid, labelStrs, protocol.SeqNoHeader, dns.TypeA)
}

// SendTail sends the tail packet (seqno max uint32, end sentinel + CRC32).
func SendTail(tr Transport, domain, fileid string, labels int, checksum uint32) error {
	b := make([]byte, len(protocol.EndSentinel)+protocol.TailChecksumLen)
	copy(b, protocol.EndSentinel)
	binary.BigEndian.PutUint32(b[len(protocol.EndSentinel):], checksum)
	labelStrs := protocol.EncodeToLabels(b, labels)
	return SendQuery(tr, domain, fileid, labelStrs, protocol.SeqNoTail, dns.TypeA)
}

// SendShard sends one data or parity shard (seqno 1..N+K).
func SendShard(tr Transport, domain, fileid string, labels int, seqno uint32, shard []byte) error {
	labelStrs := protocol.EncodeToLabels(shard, labels)
	return SendQuery(tr, domain, fileid, labelStrs, seqno, dns.TypeA)
}

// FileCRC32 returns CRC32 IEEE of data.
func FileCRC32(data []byte) uint32 {
	return crc32.ChecksumIEEE(data)
}
