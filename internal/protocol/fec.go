package protocol

import (
	"fmt"

	"github.com/klauspost/reedsolomon"
)

// FECEncode splits data into N data shards, computes K parity shards.
// dataShards = N, parityShards = K. Each shard has size shardSize.
// Returns [][]byte of length N+K, each shard shardSize bytes.
func FECEncode(data []byte, N, K int, shardSize int) ([][]byte, error) {
	if N < 1 || K < 0 {
		return nil, fmt.Errorf("invalid N=%d K=%d", N, K)
	}
	enc, err := reedsolomon.New(N, K)
	if err != nil {
		return nil, err
	}
	// Pad data to N * shardSize
	total := N * shardSize
	if len(data) > total {
		return nil, fmt.Errorf("data too large for N*shardSize")
	}
	padded := make([]byte, total)
	copy(padded, data)

	shards, err := enc.Split(padded)
	if err != nil {
		return nil, err
	}
	if err := enc.Encode(shards); err != nil {
		return nil, err
	}
	return shards, nil
}

// FECDecode takes N+K shards (some may be nil for missing), reconstructs missing, returns joined data of size outSize.
func FECDecode(shards [][]byte, dataShards, outSize int) ([]byte, error) {
	if dataShards < 1 {
		return nil, fmt.Errorf("invalid dataShards")
	}
	parityShards := len(shards) - dataShards
	if parityShards < 0 {
		return nil, fmt.Errorf("too few shards")
	}
	enc, err := reedsolomon.New(dataShards, parityShards)
	if err != nil {
		return nil, err
	}
	if err := enc.Reconstruct(shards); err != nil {
		return nil, err
	}
	out := make([]byte, outSize)
	// Join only data shards
	return out, enc.Join(&byteWriter{b: out}, shards, outSize)
}

type byteWriter struct {
	b []byte
	n int
}

func (w *byteWriter) Write(p []byte) (int, error) {
	remain := len(w.b) - w.n
	if remain <= 0 {
		return 0, nil
	}
	n := len(p)
	if n > remain {
		n = remain
	}
	copy(w.b[w.n:w.n+n], p)
	w.n += n
	return n, nil
}
