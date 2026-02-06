package protocol

import (
	"bytes"
	"testing"
)

func TestEncodeLabel_DecodeLabel_Roundtrip(t *testing.T) {
	tests := []struct {
		name string
		data []byte
	}{
		{"empty", nil},
		{"empty slice", []byte{}},
		{"one byte", []byte{0}},
		{"short", []byte("hello")},
		{"max bytes", bytes.Repeat([]byte{0x41}, BytesPerLabel)},
		{"under max", bytes.Repeat([]byte{0x42}, BytesPerLabel-1)},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			label := EncodeLabel(tt.data)
			decoded, err := DecodeLabel(label)
			if err != nil {
				t.Fatalf("DecodeLabel: %v", err)
			}
			want := tt.data
			if want == nil {
				want = []byte{}
			}
			if len(tt.data) > BytesPerLabel {
				want = tt.data[:BytesPerLabel]
			}
			if !bytes.Equal(decoded, want) {
				t.Errorf("DecodeLabel(EncodeLabel(...)) = %q, want %q", decoded, want)
			}
		})
	}
}

func TestEncodeLabel_Truncation(t *testing.T) {
	// Input longer than BytesPerLabel: only first BytesPerLabel bytes used
	data := bytes.Repeat([]byte{0x41}, BytesPerLabel+10)
	label := EncodeLabel(data)
	decoded, err := DecodeLabel(label)
	if err != nil {
		t.Fatalf("DecodeLabel: %v", err)
	}
	if len(decoded) != BytesPerLabel {
		t.Errorf("decoded length = %d, want %d (truncation at BytesPerLabel)", len(decoded), BytesPerLabel)
	}
	// Label string must not exceed MaxLabelLen
	if len(label) > MaxLabelLen {
		t.Errorf("label length = %d, want <= %d", len(label), MaxLabelLen)
	}
}

func TestDecodeLabel_InvalidBase32(t *testing.T) {
	invalid := []string{"!!!", "0O1l", " ", "a.b", "."}
	for _, s := range invalid {
		_, err := DecodeLabel(s)
		if err == nil {
			t.Errorf("DecodeLabel(%q) expected error", s)
		}
	}
}

func TestEncodeToLabels_DecodeFromLabels_Roundtrip(t *testing.T) {
	tests := []struct {
		name      string
		data      []byte
		numLabels int
	}{
		{"empty one label", []byte{}, 1},
		{"short one label", []byte("hi"), 1},
		{"exact one label", bytes.Repeat([]byte{0x41}, BytesPerLabel), 1},
		{"two labels", bytes.Repeat([]byte{0x41}, BytesPerLabel*2), 2},
		{"two labels with pad", []byte("hello"), 3},
		{"many labels", bytes.Repeat([]byte{0x41}, BytesPerLabel*5), 5},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			labels := EncodeToLabels(tt.data, tt.numLabels)
			if len(labels) != tt.numLabels {
				t.Errorf("EncodeToLabels num labels = %d, want %d", len(labels), tt.numLabels)
			}
			decoded, err := DecodeFromLabels(labels)
			if err != nil {
				t.Fatalf("DecodeFromLabels: %v", err)
			}
			if !bytes.Equal(decoded, tt.data) {
				t.Errorf("DecodeFromLabels(...) = %q, want %q", decoded, tt.data)
			}
		})
	}
}

func TestEncodeToLabels_Padding(t *testing.T) {
	// Data fits in 1 label; numLabels=3 => two empty labels at end
	data := []byte("x")
	labels := EncodeToLabels(data, 3)
	if len(labels) != 3 {
		t.Fatalf("want 3 labels, got %d", len(labels))
	}
	decoded, err := DecodeFromLabels(labels)
	if err != nil {
		t.Fatalf("DecodeFromLabels: %v", err)
	}
	if !bytes.Equal(decoded, data) {
		t.Errorf("decoded = %q, want %q", decoded, data)
	}
}

func TestDecodeFromLabels_InvalidLabel(t *testing.T) {
	labels := []string{EncodeLabel([]byte("ok")), "!!invalid!!"}
	_, err := DecodeFromLabels(labels)
	if err == nil {
		t.Error("DecodeFromLabels expected error for invalid label")
	}
}
