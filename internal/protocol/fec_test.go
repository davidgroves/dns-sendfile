package protocol

import (
	"bytes"
	"testing"
)

func TestFECEncode_FECDecode_Roundtrip(t *testing.T) {
	data := []byte("hello world, FEC roundtrip test data")
	N, K := 3, 1
	shardSize := 16
	shards, err := FECEncode(data, N, K, shardSize)
	if err != nil {
		t.Fatalf("FECEncode: %v", err)
	}
	if len(shards) != N+K {
		t.Errorf("shards length = %d, want %d", len(shards), N+K)
	}
	recovered, err := FECDecode(shards, N, len(data))
	if err != nil {
		t.Fatalf("FECDecode: %v", err)
	}
	if !bytes.Equal(recovered, data) {
		t.Errorf("recovered = %q, want %q", recovered, data)
	}
}

func TestFECEncode_FECDecode_WithMissingShard(t *testing.T) {
	data := bytes.Repeat([]byte{0x41}, 64)
	N, K := 4, 2
	shardSize := 32
	shards, err := FECEncode(data, N, K, shardSize)
	if err != nil {
		t.Fatalf("FECEncode: %v", err)
	}
	// Drop one data shard (simulate loss)
	shards[1] = nil
	recovered, err := FECDecode(shards, N, len(data))
	if err != nil {
		t.Fatalf("FECDecode: %v", err)
	}
	if !bytes.Equal(recovered, data) {
		t.Errorf("recovered with missing shard = %q, want %q", recovered, data)
	}
}

func TestFECEncode_InvalidParams(t *testing.T) {
	tests := []struct {
		name      string
		data      []byte
		N, K      int
		shardSize int
		wantErr   string
	}{
		{"N zero", []byte("x"), 0, 0, 1, "invalid"},
		{"N negative", []byte("x"), -1, 0, 1, "invalid"},
		{"K negative", []byte("x"), 1, -1, 1, "invalid"},
		{"data too large", bytes.Repeat([]byte{0}, 5), 1, 0, 4, "data too large"},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			_, err := FECEncode(tt.data, tt.N, tt.K, tt.shardSize)
			if err == nil {
				t.Fatal("expected error")
			}
			if tt.wantErr != "" && !bytes.Contains([]byte(err.Error()), []byte(tt.wantErr)) {
				t.Errorf("error = %v, want substring %q", err, tt.wantErr)
			}
		})
	}
}

func TestFECDecode_InvalidParams(t *testing.T) {
	validShards := [][]byte{[]byte("a"), []byte("b")}
	tests := []struct {
		name       string
		shards     [][]byte
		dataShards int
		outSize    int
		wantErr    string
	}{
		{"dataShards zero", validShards, 0, 1, "invalid dataShards"},
		{"too few shards", validShards, 3, 1, "too few shards"},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			_, err := FECDecode(tt.shards, tt.dataShards, tt.outSize)
			if err == nil {
				t.Fatal("expected error")
			}
			if tt.wantErr != "" && !bytes.Contains([]byte(err.Error()), []byte(tt.wantErr)) {
				t.Errorf("error = %v, want substring %q", err, tt.wantErr)
			}
		})
	}
}

func TestByteWriter_Remain(t *testing.T) {
	// byteWriter when len(p) > remain: only remain bytes written
	out := make([]byte, 3)
	w := &byteWriter{b: out}
	n, err := w.Write([]byte{1, 2, 3, 4, 5})
	if err != nil {
		t.Fatalf("Write: %v", err)
	}
	if n != 3 {
		t.Errorf("Write returned n = %d, want 3", n)
	}
	if out[0] != 1 || out[1] != 2 || out[2] != 3 {
		t.Errorf("out = %v, want [1 2 3]", out)
	}
	n2, _ := w.Write([]byte{9})
	if n2 != 0 {
		t.Errorf("second Write returned n = %d, want 0 (buffer full)", n2)
	}
}
