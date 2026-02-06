package protocol

import (
	"testing"
)

func TestEncodeHeaderPayload_DecodeHeaderPayload_Roundtrip(t *testing.T) {
	tests := []struct {
		name string
		h    *HeaderPayload
	}{
		{"zero", &HeaderPayload{N: 0, K: 0, TotalSize: 0}},
		{"small", &HeaderPayload{N: 1, K: 0, TotalSize: 100}},
		{"typical", &HeaderPayload{N: 10, K: 3, TotalSize: 4096}},
		{"large", &HeaderPayload{N: 100, K: 20, TotalSize: 1 << 20}},
		{"max u32", &HeaderPayload{N: 0xffffffff, K: 0xffffffff, TotalSize: 0xffffffffffffffff}},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			encoded, err := EncodeHeaderPayload(tt.h)
			if err != nil {
				t.Fatalf("EncodeHeaderPayload: %v", err)
			}
			if len(encoded) != HeaderPayloadLen {
				t.Errorf("encoded length = %d, want %d", len(encoded), HeaderPayloadLen)
			}
			decoded, err := DecodeHeaderPayload(encoded)
			if err != nil {
				t.Fatalf("DecodeHeaderPayload: %v", err)
			}
			if decoded.N != tt.h.N || decoded.K != tt.h.K || decoded.TotalSize != tt.h.TotalSize {
				t.Errorf("decoded = N=%d K=%d TotalSize=%d, want N=%d K=%d TotalSize=%d",
					decoded.N, decoded.K, decoded.TotalSize, tt.h.N, tt.h.K, tt.h.TotalSize)
			}
		})
	}
}

func TestDecodeHeaderPayload_TooShort(t *testing.T) {
	for _, b := range [][]byte{nil, {}, {0}, make([]byte, HeaderPayloadLen-1)} {
		_, err := DecodeHeaderPayload(b)
		if err == nil {
			t.Errorf("DecodeHeaderPayload(%v) expected error", b)
		}
		if err != nil && err.Error() != "header too short" {
			t.Errorf("DecodeHeaderPayload: got %v, want 'header too short'", err)
		}
	}
}
