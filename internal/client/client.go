package client

import (
	"crypto/rand"
	"fmt"
	"math/big"
	"os"

	"github.com/dns-sendfile/dns-sendfile/internal/logging"
	"github.com/dns-sendfile/dns-sendfile/internal/protocol"
)

// TransportKind is the client transport: udp, tcp, dot, doh, doq.
type TransportKind string

const (
	TransportUDP TransportKind = "udp"
	TransportTCP TransportKind = "tcp"
	TransportDoT TransportKind = "dot"
	TransportDoH TransportKind = "doh"
	TransportDoQ TransportKind = "doq"
)

// Config holds client options
type Config struct {
	Transport   TransportKind
	DNSServer   string
	DOHURL      string // for DoH: URL (e.g. https://host/dns-query); used when Transport is doh
	Domain      string
	Port        int
	ForceIPv4   bool
	ForceIPv6   bool
	File        string
	FileID      string
	MinDelay    int
	MaxDelay    int
	Redundancy  int
	Labels      int
	InsecureTLS bool // skip certificate verification (testing only)
}

const fileIDChars = "abcdefghijklmnopqrstuvwxyz0123456789"

// Run runs the client: build transport, read file, FEC encode, send header + shards + tail.
func Run(cfg Config) error {
	tr, err := NewTransport(cfg)
	if err != nil {
		return err
	}
	if tr != nil {
		logging.Infof("using transport %s", cfg.Transport)
	} else {
		logging.Infof("using system resolver")
	}

	fileid := cfg.FileID
	if fileid == "" {
		fileid = randomFileID(16)
	}
	logging.Infof("file transfer fileid=%s file=%s", fileid, cfg.File)

	data, err := os.ReadFile(cfg.File)
	if err != nil {
		return fmt.Errorf("read file: %w", err)
	}
	shardSize := protocol.BytesPerLabel * cfg.Labels
	N := (len(data) + shardSize - 1) / shardSize
	if N == 0 {
		N = 1
	}
	K := cfg.Redundancy
	if K < 0 {
		K = 0
	}

	shards, err := protocol.FECEncode(data, N, K, shardSize)
	if err != nil {
		return fmt.Errorf("FEC encode: %w", err)
	}

	// Header: start sentinel + N, K, TotalSize (no filename; server uses fileid)
	h := &protocol.HeaderPayload{
		N:         uint32(N),
		K:         uint32(K),
		TotalSize: uint64(len(data)),
	}
	headerPayload, _ := protocol.EncodeHeaderPayload(h)
	headerFullLen := len(protocol.StartSentinel) + len(headerPayload)
	headerLabels := (headerFullLen + protocol.BytesPerLabel - 1) / protocol.BytesPerLabel
	if headerLabels < 1 {
		headerLabels = 1
	}
	if err := SendHeader(tr, cfg.Domain, fileid, headerLabels, h); err != nil {
		return fmt.Errorf("send header: %w", err)
	}
	RandomDelay(cfg.MinDelay, cfg.MaxDelay)

	// Shards (seqno 1..N+K)
	for i, shard := range shards {
		seqno := uint32(i + 1)
		if err := SendShard(tr, cfg.Domain, fileid, cfg.Labels, seqno, shard); err != nil {
			return fmt.Errorf("send shard %d: %w", i, err)
		}
		logging.Debugf("sent shard seqno=%d", seqno)
		RandomDelay(cfg.MinDelay, cfg.MaxDelay)
	}

	// Tail (checksum)
	checksum := FileCRC32(data)
	if err := SendTail(tr, cfg.Domain, fileid, cfg.Labels, checksum); err != nil {
		return fmt.Errorf("send tail: %w", err)
	}
	RandomDelay(cfg.MinDelay, cfg.MaxDelay)

	logging.Infof("transfer complete fileid=%s size=%d", fileid, len(data))
	return nil
}

func randomFileID(n int) string {
	b := make([]byte, n)
	for i := range b {
		x, _ := rand.Int(rand.Reader, big.NewInt(int64(len(fileIDChars))))
		b[i] = fileIDChars[int(x.Int64())]
	}
	return string(b)
}
