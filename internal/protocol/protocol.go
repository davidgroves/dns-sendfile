package protocol

import (
	"encoding/binary"
	"fmt"
	"math"
)

const (
	// SeqNoHeader is seqno for header (start sentinel + metadata)
	SeqNoHeader = 0
	// SeqNoTail is seqno for tail (end sentinel ENDOFFILE + checksum); max uint32
	SeqNoTail = math.MaxUint32
)

const (
	// StartSentinel identifies header packet
	StartSentinel = "STARTOFTRANSFER"
	// EndSentinel identifies tail packet
	EndSentinel = "ENDOFFILE"
)

// BytesPerLabel is max decoded bytes per 63-char Base32 label (63*5/8 = 39)
const BytesPerLabel = 39

// MaxLabelLen DNS label max length
const MaxLabelLen = 63

// HeaderPayload is encoded in header (after start sentinel): N (4) + K (4) + totalSize (8). Only fileid identifies the transfer; no filename.
const HeaderPayloadLen = 4 + 4 + 8

// HeaderPayload holds FEC metadata; output filename on server is the fileid.
type HeaderPayload struct {
	N         uint32 // data shards
	K         uint32 // parity shards
	TotalSize uint64 // original file size
}

// EncodeHeaderPayload serializes HeaderPayload for Base32 encoding
func EncodeHeaderPayload(h *HeaderPayload) ([]byte, error) {
	b := make([]byte, HeaderPayloadLen)
	binary.BigEndian.PutUint32(b[0:4], h.N)
	binary.BigEndian.PutUint32(b[4:8], h.K)
	binary.BigEndian.PutUint64(b[8:16], h.TotalSize)
	return b, nil
}

// DecodeHeaderPayload deserializes from Base32-decoded bytes
func DecodeHeaderPayload(b []byte) (*HeaderPayload, error) {
	if len(b) < HeaderPayloadLen {
		return nil, fmt.Errorf("header too short")
	}
	n := binary.BigEndian.Uint32(b[0:4])
	k := binary.BigEndian.Uint32(b[4:8])
	totalSize := binary.BigEndian.Uint64(b[8:16])
	return &HeaderPayload{N: n, K: k, TotalSize: totalSize}, nil
}

// TailPayload is checksum (4 bytes CRC32) in tail packet
const TailChecksumLen = 4
