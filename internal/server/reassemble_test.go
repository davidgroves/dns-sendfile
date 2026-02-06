package server

import (
	"bytes"
	"encoding/binary"
	"hash/crc32"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"testing"

	"github.com/dns-sendfile/dns-sendfile/internal/logging"
	"github.com/dns-sendfile/dns-sendfile/internal/protocol"
)

func TestMain(m *testing.M) {
	logging.Init(logging.LevelCritical, os.Stdout)
	os.Exit(m.Run())
}

// buildQueryName builds name in format label1.label2....seqno.fileid.domain (no trailing dot)
func buildQueryName(labels []string, seqno uint32, fileid, domain string) string {
	s := strings.Join(labels, ".") + "." + strconv.FormatUint(uint64(seqno), 10) + "." + fileid + "." + domain
	return s
}

func TestProcessQuery_SafeFilename_Rejected(t *testing.T) {
	dir := t.TempDir()
	r := NewReassembler(dir)

	// Build valid header payload but with unsafe fileid "a/b"
	h := &protocol.HeaderPayload{N: 1, K: 0, TotalSize: 10}
	payload, _ := protocol.EncodeHeaderPayload(h)
	full := append([]byte(protocol.StartSentinel), payload...)
	labels := protocol.EncodeToLabels(full, 2)
	name := buildQueryName(labels, protocol.SeqNoHeader, "a/b", "example.com")

	r.ProcessQuery(name, 1)

	// Should not create a file (safeFilename rejects "a/b")
	path := filepath.Join(dir, "a")
	if _, err := os.Stat(path); err == nil {
		t.Error("expected no file for unsafe fileid a/b")
	}
	// Also "a/b" as filename would be dir/a/b - we just check no file under dir with path escape
	entries, _ := os.ReadDir(dir)
	if len(entries) > 0 {
		t.Errorf("expected no files in outdir, got %d", len(entries))
	}
}

func TestProcessQuery_FullReassembly(t *testing.T) {
	dir := t.TempDir()
	r := NewReassembler(dir)
	fileid := "f1"
	domain := "example.com"
	original := []byte("hello world, FEC reassembly test")

	N := 2
	K := 1
	// Use 1 label per shard so server's shardSize = BytesPerLabel*1 = 39
	shardSize := protocol.BytesPerLabel
	shards, err := protocol.FECEncode(original, N, K, shardSize)
	if err != nil {
		t.Fatalf("FECEncode: %v", err)
	}
	labelsPerShard := 1

	// Header
	h := &protocol.HeaderPayload{N: uint32(N), K: uint32(K), TotalSize: uint64(len(original))}
	payload, _ := protocol.EncodeHeaderPayload(h)
	full := append([]byte(protocol.StartSentinel), payload...)
	headerLabels := protocol.EncodeToLabels(full, 2)
	r.ProcessQuery(buildQueryName(headerLabels, protocol.SeqNoHeader, fileid, domain), 1)

	// Shards
	for i, shard := range shards {
		seqno := uint32(i + 1)
		labelStrs := protocol.EncodeToLabels(shard, labelsPerShard)
		r.ProcessQuery(buildQueryName(labelStrs, seqno, fileid, domain), 1)
	}

	// Tail
	checksum := crc32.ChecksumIEEE(original)
	tail := make([]byte, len(protocol.EndSentinel)+protocol.TailChecksumLen)
	copy(tail, protocol.EndSentinel)
	binary.BigEndian.PutUint32(tail[len(protocol.EndSentinel):], checksum)
	tailLabels := protocol.EncodeToLabels(tail, 1)
	r.ProcessQuery(buildQueryName(tailLabels, protocol.SeqNoTail, fileid, domain), 1)

	// Assert file exists and content matches
	path := filepath.Join(dir, fileid)
	data, err := os.ReadFile(path)
	if err != nil {
		t.Fatalf("ReadFile: %v", err)
	}
	if string(data) != string(original) {
		t.Errorf("recovered = %q, want %q", data, original)
	}
}

func TestProcessQuery_FullReassembly_WithMissingShard(t *testing.T) {
	dir := t.TempDir()
	r := NewReassembler(dir)
	fileid := "f2"
	domain := "example.com"
	original := bytes.Repeat([]byte{0x41}, 64)
	N, K := 4, 2
	shardSize := protocol.BytesPerLabel // 39 bytes per shard
	shards, err := protocol.FECEncode(original, N, K, shardSize)
	if err != nil {
		t.Fatalf("FECEncode: %v", err)
	}
	labelsPerShard := 1

	h := &protocol.HeaderPayload{N: uint32(N), K: uint32(K), TotalSize: uint64(len(original))}
	payload, _ := protocol.EncodeHeaderPayload(h)
	full := append([]byte(protocol.StartSentinel), payload...)
	headerLabels := protocol.EncodeToLabels(full, 2)
	r.ProcessQuery(buildQueryName(headerLabels, protocol.SeqNoHeader, fileid, domain), 1)

	// Send all shards except index 1 (simulate loss)
	for i, shard := range shards {
		if i == 1 {
			continue
		}
		seqno := uint32(i + 1)
		labelStrs := protocol.EncodeToLabels(shard, labelsPerShard)
		r.ProcessQuery(buildQueryName(labelStrs, seqno, fileid, domain), 1)
	}

	checksum := crc32.ChecksumIEEE(original)
	tail := make([]byte, len(protocol.EndSentinel)+protocol.TailChecksumLen)
	copy(tail, protocol.EndSentinel)
	binary.BigEndian.PutUint32(tail[len(protocol.EndSentinel):], checksum)
	tailLabels := protocol.EncodeToLabels(tail, 1)
	r.ProcessQuery(buildQueryName(tailLabels, protocol.SeqNoTail, fileid, domain), 1)

	path := filepath.Join(dir, fileid)
	data, err := os.ReadFile(path)
	if err != nil {
		t.Fatalf("ReadFile: %v", err)
	}
	if string(data) != string(original) {
		t.Errorf("recovered with missing shard = %q, want %q", data, original)
	}
}

func TestWriteFileOnlyIfRegular(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, "out")

	// Write new file
	err := writeFileOnlyIfRegular(path, []byte("content"))
	if err != nil {
		t.Fatalf("writeFileOnlyIfRegular (new): %v", err)
	}
	data, _ := os.ReadFile(path)
	if string(data) != "content" {
		t.Errorf("file content = %q, want %q", data, "content")
	}

	// Overwrite with same content (regular file) should succeed
	err = writeFileOnlyIfRegular(path, []byte("content2"))
	if err != nil {
		t.Fatalf("writeFileOnlyIfRegular (overwrite): %v", err)
	}
	data, _ = os.ReadFile(path)
	if string(data) != "content2" {
		t.Errorf("file content after overwrite = %q, want %q", data, "content2")
	}

	// Overwrite a directory should fail
	subdir := filepath.Join(dir, "sub")
	if err := os.Mkdir(subdir, 0755); err != nil {
		t.Fatalf("Mkdir: %v", err)
	}
	err = writeFileOnlyIfRegular(subdir, []byte("x"))
	if err == nil {
		t.Error("writeFileOnlyIfRegular(dir) expected error")
	}
}
