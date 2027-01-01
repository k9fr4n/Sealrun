package datacontract

import (
	"context"
	"testing"
)

func TestOutputCapContext(t *testing.T) {
	const fallback = 32768
	cases := []struct {
		name string
		ctx  context.Context
		want int
	}{
		{"absent", context.Background(), fallback},
		{"nil context", nil, fallback},
		{"zero is no-op", WithOutputCap(context.Background(), 0), fallback},
		{"negative is no-op", WithOutputCap(context.Background(), -1024), fallback},
		{"valid round-trip", WithOutputCap(context.Background(), 8192), 8192},
		{"minimum positive", WithOutputCap(context.Background(), 1), 1},
		{"nested override latest wins",
			WithOutputCap(WithOutputCap(context.Background(), 8192), 4096), 4096},
		{"nested no-op keeps outer value",
			WithOutputCap(WithOutputCap(context.Background(), 8192), 0), 8192},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			if got := OutputCapFromContext(tc.ctx, fallback); got != tc.want {
				t.Errorf("OutputCapFromContext = %d, want %d", got, tc.want)
			}
		})
	}
	// The fallback itself is honoured verbatim when absent.
	if got := OutputCapFromContext(context.Background(), 12345); got != 12345 {
		t.Errorf("custom fallback = %d, want 12345", got)
	}
}
