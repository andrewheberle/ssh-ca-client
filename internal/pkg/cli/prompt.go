package cli

import (
	"context"
	"errors"
	"fmt"
	"io"
	"os"
	"strings"
	"time"

	"github.com/andrewheberle/ssh-ca-client/internal/pkg/auth"
)

// errLineTooLong is returned by a [lineReader] when the terminal may have
// dropped the end of the line
var errLineTooLong = errors.New("line too long for the terminal")

// lineReader reads a line typed or pasted by the user, returning ctx.Err()
// promptly once ctx is done
type lineReader func(ctx context.Context) (string, error)

// terminalPrompt returns the prompt for a pasted callback URL, or nil if the
// command isn't in the foreground of a terminal. Standard input is then left
// alone, as it may be meant for something else, such as the list a shell loop
// is reading, and reading it in the background would suspend the command.
func terminalPrompt() auth.CallbackPrompt {
	if !interactive(os.Stdin) || !interactive(os.Stderr) {
		return nil
	}

	// standard output is left for the logs, which may be JSON
	return callbackPrompt(terminalReader(os.Stdin), os.Stderr)
}

// callbackPrompt returns a prompt that writes to w and reads callback URLs
// with readLine
func callbackPrompt(readLine lineReader, w io.Writer) auth.CallbackPrompt {
	return func(ctx context.Context, login auth.PromptedLogin, submit func(string) error) error {
		showLogin(w, login)

		for {
			_, _ = fmt.Fprint(w, "Callback URL: ")

			line, err := readLine(ctx)
			if errors.Is(err, errLineTooLong) {
				_, _ = fmt.Fprint(w, "\nThe terminal cut off that URL as it is too long to paste. Use SSH port\n"+
					"forwarding for "+login.ListenAddr+" instead, so the browser can connect.\n\n")
				continue
			}
			if err != nil {
				// end the line the prompt is on
				_, _ = fmt.Fprintln(w)
				if ctx.Err() != nil {
					return nil
				}

				return err
			}

			var rejected *auth.RejectedCallbackError
			if err := submit(strings.TrimSpace(line)); !errors.As(err, &rejected) {
				// the login has ended, and reports any error itself
				return nil
			}
			_, _ = fmt.Fprintf(w, "\n%s\n\n", rejected.Reason)
		}
	}
}

// showLogin writes how to complete login to w
func showLogin(w io.Writer, login auth.PromptedLogin) {
	paste := "If the browser can't connect after you sign in, copy the full address from\n" +
		"its address bar and paste it here."

	_, _ = fmt.Fprintln(w)
	if login.ListenErr != nil {
		_, _ = fmt.Fprintf(w, "Could not listen on %s (%v), so the login\n"+
			"can only be completed by pasting the callback URL.\n\n", login.ListenAddr, listenReason(login.ListenErr))
		paste = "The browser won't be able to complete the login after you sign in. Copy the\n" +
			"full address from its address bar and paste it here."
	}

	_, _ = fmt.Fprintf(w, "To log in, open this link in a browser on any device:\n\n  %s\n\n%s Login times out in %s.\n\n",
		login.URL, paste, humanDuration(login.Timeout))
}

// listenReason returns the cause of err without the address, which is shown
// separately
func listenReason(err error) error {
	var sysErr *os.SyscallError
	if errors.As(err, &sysErr) {
		return sysErr.Err
	}

	return err
}

func humanDuration(d time.Duration) string {
	if d >= time.Minute && d%time.Minute == 0 {
		if d == time.Minute {
			return "1 minute"
		}
		return fmt.Sprintf("%d minutes", d/time.Minute)
	}

	return d.String()
}
