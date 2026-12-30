//go:build !windows

package cli

import (
	"context"
	"errors"
	"io"
	"os"
	"strings"
	"testing"
	"time"
)

func TestTerminalReader(t *testing.T) {
	// a pipe returns what was written to it, as a terminal does for a line
	tests := []struct {
		name    string
		input   string
		want    string
		wantErr error
	}{
		{name: "line", input: "http://cb\n", want: "http://cb\n"},
		{name: "longest line", input: strings.Repeat("a", maxTerminalLine-1) + "\n", want: strings.Repeat("a", maxTerminalLine-1) + "\n"},
		{name: "cut off", input: strings.Repeat("a", maxTerminalLine) + "\n", wantErr: errLineTooLong},
		{name: "end of input", wantErr: io.EOF},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			r, w, err := os.Pipe()
			if err != nil {
				t.Fatal(err)
			}
			defer func() { _ = r.Close() }()
			if _, err := w.WriteString(tt.input); err != nil {
				t.Fatal(err)
			}
			_ = w.Close()

			got, err := terminalReader(r)(t.Context())
			if !errors.Is(err, tt.wantErr) || got != tt.want {
				t.Errorf("read %d characters, error = %v, want %d, %v", len(got), err, len(tt.want), tt.wantErr)
			}
		})
	}

	// input that arrives after the context is done is left for others to read
	t.Run("cancelled", func(t *testing.T) {
		r, w, err := os.Pipe()
		if err != nil {
			t.Fatal(err)
		}
		defer func() { _, _ = r.Close(), w.Close() }()

		ctx, cancel := context.WithTimeout(t.Context(), 20*time.Millisecond)
		defer cancel()
		if _, err := terminalReader(r)(ctx); !errors.Is(err, context.DeadlineExceeded) {
			t.Errorf("read error = %v, want %v", err, context.DeadlineExceeded)
		}

		if _, err := w.WriteString("password\n"); err != nil {
			t.Fatal(err)
		}
		if got, err := terminalReader(r)(t.Context()); err != nil || got != "password\n" {
			t.Errorf("next read = %q, %v, want the whole line", got, err)
		}
	})
}
