package server

import (
	"encoding/binary"
	"fmt"
	"hash/crc32"
	"os"
	"path/filepath"
	"strconv"
	"strings"

	"github.com/dns-sendfile/dns-sendfile/internal/logging"
	"github.com/dns-sendfile/dns-sendfile/internal/protocol"
)

// Reassembler holds per-fileid state and writes completed files to outdir
type Reassembler struct {
	outdir string
	byID   map[string]*stream
}

type stream struct {
	header *protocol.HeaderPayload
	shards map[uint32][]byte // seqno -> shard bytes
	labels int               // X payload labels
}

func NewReassembler(outdir string) *Reassembler {
	return &Reassembler{
		outdir: outdir,
		byID:   make(map[string]*stream),
	}
}

// ProcessQuery parses query name and updates reassembly state
// Name format: label1.label2....labelX.seqno.fileid.domain
func (r *Reassembler) ProcessQuery(name string, _ uint16) {
	parts := strings.Split(strings.TrimSuffix(name, "."), ".")
	if len(parts) < 4 {
		logging.Debugf("query name too few parts: %s", name)
		return
	}
	// Find first numeric label from the left = seqno; next = fileid; rest = domain
	var seqnoIdx, fileidIdx int
	for i, p := range parts {
		if _, err := strconv.ParseUint(p, 10, 32); err == nil {
			seqnoIdx = i
			fileidIdx = i + 1
			break
		}
	}
	if fileidIdx >= len(parts) {
		logging.Debugf("no seqno/fileid in name: %s", name)
		return
	}
	seqnoStr := parts[seqnoIdx]
	fileid := parts[fileidIdx]
	payloadLabels := parts[:seqnoIdx]
	_ = parts[fileidIdx+1:] // domain

	seqno, err := strconv.ParseUint(seqnoStr, 10, 32)
	if err != nil {
		return
	}
	seqno32 := uint32(seqno)

	numLabels := len(payloadLabels)
	if numLabels == 0 {
		return
	}

	st, ok := r.byID[fileid]
	if !ok {
		st = &stream{shards: make(map[uint32][]byte), labels: 0}
		r.byID[fileid] = st
	}
	// Header and tail can have variable labels; data shards must match
	if seqno32 != protocol.SeqNoHeader && seqno32 != protocol.SeqNoTail {
		if st.labels == 0 {
			st.labels = numLabels
		}
		if st.labels != numLabels {
			logging.Debugf("labels mismatch for fileid %s: %d vs %d", fileid, st.labels, numLabels)
			return
		}
	}

	decoded, err := protocol.DecodeFromLabels(payloadLabels)
	if err != nil {
		logging.Debugf("decode labels: %v", err)
		return
	}

	logging.Dataf("query fileid=%s seqno=%d len=%d", fileid, seqno32, len(decoded))

	if seqno32 == protocol.SeqNoHeader {
		// Header: start sentinel + metadata
		if len(decoded) < len(protocol.StartSentinel) {
			return
		}
		if string(decoded[:len(protocol.StartSentinel)]) != protocol.StartSentinel {
			return
		}
		meta := decoded[len(protocol.StartSentinel):]
		h, err := protocol.DecodeHeaderPayload(meta)
		if err != nil {
			logging.Debugf("decode header payload: %v", err)
			return
		}
		if !safeFilename(fileid) {
			logging.Warnf("rejected unsafe fileid: %s", fileid)
			return
		}
		st.header = h
		logging.Infof("start of file fileid=%s N=%d K=%d", fileid, h.N, h.K)
		return
	}

	if seqno32 == protocol.SeqNoTail {
		// Tail: end sentinel + checksum (4 bytes)
		if len(decoded) < len(protocol.EndSentinel)+protocol.TailChecksumLen {
			return
		}
		if string(decoded[:len(protocol.EndSentinel)]) != protocol.EndSentinel {
			return
		}
		expectedCRC := binary.BigEndian.Uint32(decoded[len(protocol.EndSentinel) : len(protocol.EndSentinel)+protocol.TailChecksumLen])
		r.finishStream(fileid, expectedCRC)
		return
	}

	// Data/parity shard: seqno 1..N+K
	if st.header == nil {
		logging.Debugf("shard before header for fileid %s", fileid)
		return
	}
	st.shards[seqno32] = decoded
}

func safeFilename(name string) bool {
	if name == "" {
		return false
	}
	if strings.Contains(name, "..") || strings.ContainsAny(name, "/\\\x00") {
		return false
	}
	base := filepath.Base(name)
	return base == name
}

func (r *Reassembler) finishStream(fileid string, expectedCRC uint32) {
	st, ok := r.byID[fileid]
	if !ok || st.header == nil {
		return
	}
	defer delete(r.byID, fileid)

	N, K := int(st.header.N), int(st.header.K)
	totalShards := N + K
	if st.labels == 0 {
		logging.Warnf("no data shards received for fileid %s", fileid)
		return
	}
	shardSize := protocol.BytesPerLabel * st.labels

	// Build shards array; missing shards = nil; pad to shardSize
	shards := make([][]byte, totalShards)
	for i := 0; i < totalShards; i++ {
		raw := st.shards[uint32(i+1)]
		if raw != nil {
			if len(raw) < shardSize {
				padded := make([]byte, shardSize)
				copy(padded, raw)
				shards[i] = padded
			} else {
				shards[i] = raw
			}
		}
	}

	recovered, err := protocol.FECDecode(shards, N, int(st.header.TotalSize))
	if err != nil {
		logging.Warnf("FEC decode failed for fileid %s: %v", fileid, err)
		return
	}

	actualCRC := crc32.ChecksumIEEE(recovered)
	if actualCRC != expectedCRC {
		logging.Warnf("checksum mismatch for fileid %s: expected %08x got %08x", fileid, expectedCRC, actualCRC)
		return
	}

	// Output file is named by fileid only (no filename in protocol)
	outPath := filepath.Join(r.outdir, fileid)
	cleanOut := filepath.Clean(outPath)
	cleanOutdir := filepath.Clean(r.outdir)
	if !strings.HasPrefix(cleanOut, cleanOutdir+string(filepath.Separator)) && cleanOut != cleanOutdir {
		logging.Warnf("path escape attempted: %s", outPath)
		return
	}

	if err := writeFileOnlyIfRegular(cleanOut, recovered); err != nil {
		logging.Warnf("write failed for %s: %v", cleanOut, err)
		return
	}
	logging.Infof("file received fileid=%s path=%s size=%d", fileid, cleanOut, len(recovered))
}

// writeFileOnlyIfRegular writes data to path only if path does not exist or is a regular file.
func writeFileOnlyIfRegular(path string, data []byte) error {
	fi, err := os.Stat(path)
	if err == nil {
		if !fi.Mode().IsRegular() {
			return fmt.Errorf("refusing to overwrite non-regular file: %s", path)
		}
	}
	return os.WriteFile(path, data, 0644)
}
