package cli

import (
	"bytes"
	"context"
	"errors"
	"io"
	"net"
	"os"
	"slices"
	"strings"
	"syscall"
	"testing"
	"time"

	"github.com/andrewheberle/ssh-ca-client/internal/pkg/auth"
)

func TestCallbackPrompt(t *testing.T) {
	inUse := &net.OpError{Op: "listen", Net: "tcp", Err: os.NewSyscallError("bind", syscall.EADDRINUSE)}
	rejected := &auth.RejectedCallbackError{Reason: "Not that one."}

	type read struct {
		line string
		err  error
	}
	tests := []struct {
		name          string
		listenErr     error
		reads         []read
		submitErrs    []error
		cancelled     bool
		wantErr       error
		wantSubmitted []string
		want          []string
	}{
		{
			name:          "accepted",
			reads:         []read{{line: "  http://cb \r\n"}},
			submitErrs:    []error{nil},
			wantSubmitted: []string{"http://cb"},
			want:          []string{"\n  https://idp.example.com/authorize\n", "If the browser can't connect", "times out in 5 minutes"},
		},
		{
			name:          "port in use",
			listenErr:     inUse,
			reads:         []read{{line: "http://cb\n"}},
			submitErrs:    []error{nil},
			wantSubmitted: []string{"http://cb"},
			want:          []string{"Could not listen on localhost:3000 (" + syscall.EADDRINUSE.Error() + ")", "The browser won't be able"},
		},
		{
			name:          "asks again",
			reads:         []read{{line: "\n"}, {err: errLineTooLong}, {line: "http://cb\n"}},
			submitErrs:    []error{rejected, nil},
			wantSubmitted: []string{"", "http://cb"},
			want:          []string{"Not that one.", "cut off that URL", "forwarding for localhost:3000"},
		},
		{
			name:          "login failed",
			reads:         []read{{line: "http://cb\n"}},
			submitErrs:    []error{auth.ErrLoginFailed},
			wantSubmitted: []string{"http://cb"},
		},
		{name: "end of input", reads: []read{{err: io.EOF}}, wantErr: io.EOF},
		{name: "cancelled", reads: []read{{err: context.Canceled}}, cancelled: true},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			ctx, cancel := context.WithCancel(t.Context())
			defer cancel()
			if tt.cancelled {
				cancel()
			}

			reads, submitErrs := tt.reads, tt.submitErrs
			readLine := func(context.Context) (string, error) {
				r := reads[0]
				reads = reads[1:]
				return r.line, r.err
			}
			var submitted []string
			submit := func(callbackURL string) error {
				submitted = append(submitted, callbackURL)
				err := submitErrs[0]
				submitErrs = submitErrs[1:]
				return err
			}

			var out bytes.Buffer
			err := callbackPrompt(readLine, &out)(ctx, auth.PromptedLogin{
				URL:        "https://idp.example.com/authorize",
				Timeout:    5 * time.Minute,
				ListenAddr: "localhost:3000",
				ListenErr:  tt.listenErr,
			}, submit)

			if !errors.Is(err, tt.wantErr) {
				t.Errorf("prompt error = %v, want %v", err, tt.wantErr)
			}
			if !slices.Equal(submitted, tt.wantSubmitted) {
				t.Errorf("submitted %q, want %q", submitted, tt.wantSubmitted)
			}
			if len(reads) != 0 {
				t.Errorf("%d lines were not read", len(reads))
			}
			for _, want := range tt.want {
				if !strings.Contains(out.String(), want) {
					t.Errorf("output does not contain %q:\n%s", want, out.String())
				}
			}
		})
	}
}

func TestInteractive_NotTerminal(t *testing.T) {
	r, w, err := os.Pipe()
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _, _ = r.Close(), w.Close() }()
	if interactive(r) {
		t.Errorf("interactive() = true for a pipe, want false")
	}

	null, err := os.Open(os.DevNull)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = null.Close() }()
	if interactive(null) {
		t.Errorf("interactive() = true for %s, want false", os.DevNull)
	}
}
