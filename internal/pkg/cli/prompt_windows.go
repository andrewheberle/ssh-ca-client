package cli

import (
	"bufio"
	"context"
	"os"

	"golang.org/x/sys/windows"
)

// interactive reports whether f is a console
func interactive(f *os.File) bool {
	var mode uint32

	return windows.GetConsoleMode(windows.Handle(f.Fd()), &mode) == nil
}

// terminalReader returns a [lineReader] for the console f. A console read
// can't be interrupted, so one may be left blocked once the context is done.
// The next call then takes its line.
func terminalReader(f *os.File) lineReader {
	type result struct {
		line string
		err  error
	}

	var (
		r       = bufio.NewReader(f)
		results = make(chan result, 1)
		reading bool
	)

	return func(ctx context.Context) (string, error) {
		if !reading {
			reading = true
			go func() {
				line, err := r.ReadString('\n')
				results <- result{line, err}
			}()
		}

		select {
		case res := <-results:
			reading = false
			return res.line, res.err
		case <-ctx.Done():
			return "", ctx.Err()
		}
	}
}
