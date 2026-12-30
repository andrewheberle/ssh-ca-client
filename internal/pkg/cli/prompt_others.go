//go:build !windows

package cli

import (
	"context"
	"errors"
	"io"
	"os"
	"time"

	"golang.org/x/sys/unix"
)

const (
	// maxTerminalLine is the most characters Linux keeps of a line, without
	// its newline. The rest is dropped without an error.
	maxTerminalLine = 4095

	// pollInterval is how often a read checks if its context is done
	pollInterval = 100 * time.Millisecond
)

// interactive reports whether f is the terminal this process is in the
// foreground of
func interactive(f *os.File) bool {
	pgrp, err := unix.IoctlGetInt(int(f.Fd()), unix.TIOCGPGRP)

	return err == nil && pgrp == unix.Getpgrp()
}

// terminalReader returns a [lineReader] for the terminal f.
//
// It waits for a line before reading, rather than leave a read blocked once
// the context is done, as that would take input from whatever uses the
// terminal next, such as a password prompt from a reload command.
func terminalReader(f *os.File) lineReader {
	return func(ctx context.Context) (string, error) {
		fds := []unix.PollFd{{Fd: int32(f.Fd()), Events: unix.POLLIN}}
		for {
			if err := ctx.Err(); err != nil {
				return "", err
			}

			n, err := unix.Poll(fds, int(pollInterval/time.Millisecond))
			if err != nil && !errors.Is(err, unix.EINTR) {
				return "", os.NewSyscallError("poll", err)
			}
			if err == nil && n > 0 {
				break
			}
		}

		// a terminal returns at most one line for each read
		buf := make([]byte, maxTerminalLine+1)
		n, err := f.Read(buf)
		if err != nil {
			return "", err
		}
		if n == 0 {
			return "", io.EOF
		}
		if n > maxTerminalLine {
			return "", errLineTooLong
		}

		return string(buf[:n]), nil
	}
}
