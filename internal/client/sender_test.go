package client

import (
	"hash/crc32"
	"io"
	"os"
	"testing"

	"github.com/dns-sendfile/dns-sendfile/internal/logging"
	"github.com/dns-sendfile/dns-sendfile/internal/protocol"
	"github.com/miekg/dns"
)

func TestMain(m *testing.M) {
	logging.Init(logging.LevelCritical, io.Discard)
	os.Exit(m.Run())
}

// fakeTransport records the last Exchange call and returns success.
type fakeTransport struct {
	lastMsg *dns.Msg
}

func (f *fakeTransport) Exchange(m *dns.Msg) (*dns.Msg, error) {
	f.lastMsg = m.Copy()
	r := m.Copy()
	r.Response = true
	r.Rcode = dns.RcodeSuccess
	return r, nil
}

func TestBuildName(t *testing.T) {
	tests := []struct {
		labels []string
		seqno  uint32
		fileid string
		domain string
		want   string
	}{
		{[]string{"a"}, 1, "f1", "example.com", "a.1.f1.example.com"},
		{[]string{"a", "b"}, 2, "id", "test.local", "a.b.2.id.test.local"},
		{[]string{}, 0, "h", "zone", ".0.h.zone"},
		{[]string{"x"}, protocol.SeqNoHeader, "fid", "d", "x.0.fid.d"},
		{[]string{"l1", "l2"}, protocol.SeqNoTail, "tail", "d", "l1.l2.4294967295.tail.d"},
	}
	for _, tt := range tests {
		got := buildName(tt.labels, tt.seqno, tt.fileid, tt.domain)
		if got != tt.want {
			t.Errorf("buildName(%q, %d, %q, %q) = %q, want %q",
				tt.labels, tt.seqno, tt.fileid, tt.domain, got, tt.want)
		}
	}
}

func TestFileCRC32(t *testing.T) {
	// Known CRC32 IEEE for "hello"
	data := []byte("hello")
	got := FileCRC32(data)
	want := crc32.ChecksumIEEE(data)
	if got != want {
		t.Errorf("FileCRC32(%q) = %d, want %d", data, got, want)
	}
	if got != 0x3610a686 {
		t.Errorf("FileCRC32(hello) = %08x, expected known value 3610a686", got)
	}
}

func TestSendHeader(t *testing.T) {
	fake := &fakeTransport{}
	h := &protocol.HeaderPayload{N: 5, K: 2, TotalSize: 1000}
	err := SendHeader(fake, "example.com", "file1", 2, h)
	if err != nil {
		t.Fatalf("SendHeader: %v", err)
	}
	if fake.lastMsg == nil || len(fake.lastMsg.Question) == 0 {
		t.Fatal("SendHeader did not send a query")
	}
	name := fake.lastMsg.Question[0].Name
	if len(name) < 10 {
		t.Errorf("query name too short: %q", name)
	}
	// Name should end with .0.file1.example.com. (seqno 0, fileid, domain)
	wantSuffix := ".0.file1.example.com."
	if len(name) < len(wantSuffix) || name[len(name)-len(wantSuffix):] != wantSuffix {
		t.Errorf("query name should end with %q, got %q", wantSuffix, name)
	}
	if fake.lastMsg.Question[0].Qtype != dns.TypeA {
		t.Errorf("Qtype = %s, want A", dns.TypeToString[fake.lastMsg.Question[0].Qtype])
	}
}

func TestSendShard(t *testing.T) {
	fake := &fakeTransport{}
	shard := []byte("shard data here")
	err := SendShard(fake, "test.local", "fid", 2, 1, shard)
	if err != nil {
		t.Fatalf("SendShard: %v", err)
	}
	if fake.lastMsg == nil || len(fake.lastMsg.Question) == 0 {
		t.Fatal("SendShard did not send a query")
	}
	name := fake.lastMsg.Question[0].Name
	// Should end with .1.fid.test.local.
	if name[len(name)-1] != '.' {
		t.Errorf("query name should be FQDN: %q", name)
	}
	if fake.lastMsg.Question[0].Qtype != dns.TypeA {
		t.Errorf("Qtype = %s, want A", dns.TypeToString[fake.lastMsg.Question[0].Qtype])
	}
}

func TestSendTail(t *testing.T) {
	fake := &fakeTransport{}
	err := SendTail(fake, "zone", "tailid", 1, 0x12345678)
	if err != nil {
		t.Fatalf("SendTail: %v", err)
	}
	if fake.lastMsg == nil || len(fake.lastMsg.Question) == 0 {
		t.Fatal("SendTail did not send a query")
	}
	// Seqno for tail is MaxUint32
	name := fake.lastMsg.Question[0].Name
	if name[len(name)-1] != '.' {
		t.Errorf("query name should be FQDN: %q", name)
	}
	if fake.lastMsg.Question[0].Qtype != dns.TypeA {
		t.Errorf("Qtype = %s, want A", dns.TypeToString[fake.lastMsg.Question[0].Qtype])
	}
}
