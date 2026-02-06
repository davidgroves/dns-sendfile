package logging

import (
	"testing"
)

func TestParseLevel(t *testing.T) {
	tests := []struct {
		name    string
		s       string
		want    Level
		wantErr bool
	}{
		{"data", "data", LevelData, false},
		{"debug", "debug", LevelDebug, false},
		{"info", "info", LevelInfo, false},
		{"warn", "warn", LevelWarn, false},
		{"critical", "critical", LevelCritical, false},
		{"mixed case data", "Data", LevelData, false},
		{"mixed case critical", "CRITICAL", LevelCritical, false},
		{"invalid", "invalid", LevelInfo, true},
		{"empty", "", LevelInfo, true},
		{"number", "3", LevelInfo, true},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			got, err := ParseLevel(tt.s)
			if (err != nil) != tt.wantErr {
				t.Errorf("ParseLevel(%q) err = %v, wantErr %v", tt.s, err, tt.wantErr)
				return
			}
			if got != tt.want {
				t.Errorf("ParseLevel(%q) = %v, want %v", tt.s, got, tt.want)
			}
		})
	}
}
