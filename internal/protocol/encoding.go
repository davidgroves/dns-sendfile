package protocol

import (
	"encoding/base32"
	"strings"
)

// DNS-safe Base32: RFC 4648 without padding (padding char = is not DNS-safe)
var b32 = base32.StdEncoding.WithPadding(base32.NoPadding)

// EncodeLabel encodes up to BytesPerLabel bytes to a single DNS label (max 63 chars).
// If data is longer than BytesPerLabel, only first BytesPerLabel bytes are encoded;
// call with chunks for more.
func EncodeLabel(data []byte) string {
	if len(data) > BytesPerLabel {
		data = data[:BytesPerLabel]
	}
	s := b32.EncodeToString(data)
	if len(s) > MaxLabelLen {
		s = s[:MaxLabelLen]
	}
	return strings.ToLower(s)
}

// DecodeLabel decodes one Base32 label to bytes
func DecodeLabel(label string) ([]byte, error) {
	label = strings.ToUpper(label)
	return b32.DecodeString(label)
}

// EncodeToLabels encodes data into exactly numLabels labels (each up to BytesPerLabel bytes).
// Data is split across labels; last label may be shorter.
func EncodeToLabels(data []byte, numLabels int) []string {
	chunkSize := BytesPerLabel
	out := make([]string, 0, numLabels)
	for i := 0; i < numLabels && len(data) > 0; i++ {
		n := chunkSize
		if n > len(data) {
			n = len(data)
		}
		out = append(out, EncodeLabel(data[:n]))
		data = data[n:]
	}
	// Pad to numLabels if needed. Never use empty labels (DNS uses length 0 = end of name).
	for len(out) < numLabels {
		out = append(out, EncodeLabel([]byte{0}))
	}
	return out
}

// DecodeFromLabels decodes labels back to bytes
func DecodeFromLabels(labels []string) ([]byte, error) {
	var out []byte
	for _, l := range labels {
		b, err := DecodeLabel(l)
		if err != nil {
			return nil, err
		}
		out = append(out, b...)
	}
	return out, nil
}
