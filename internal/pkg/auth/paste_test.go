package auth

import (
	"bytes"
	"context"
	"errors"
	"io"
	"log/slog"
	"net"
	"net/http"
	"net/url"
	"strings"
	"testing"
	"time"
)

// occupyPort has h listen, and be redirected to, an address that is already in
// use
func occupyPort(t *testing.T, h *OidcHandler) {
	t.Helper()

	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("could not listen: %v", err)
	}
	t.Cleanup(func() { _ = ln.Close() })

	h.listenAddr = ln.Addr().String()
	h.oauth2Config.RedirectURL = "http://" + h.listenAddr + "/auth/callback"
}

// idpCallback has the IdP answer the login at loginURL, returning the callback
// URL that it redirects the browser to
func idpCallback(t *testing.T, idp *fakeIdP, loginURL string) *url.URL {
	t.Helper()

	u, err := url.Parse(loginURL)
	if err != nil {
		t.Errorf("login URL could not be parsed: %v", err)
		return &url.URL{}
	}
	q := u.Query()

	cb, err := url.Parse(q.Get("redirect_uri"))
	if err != nil {
		t.Errorf("redirect_uri could not be parsed: %v", err)
		return &url.URL{}
	}
	cb.RawQuery = url.Values{
		"code":  {idp.issueCode(q.Get("code_challenge"))},
		"state": {q.Get("state")},
	}.Encode()

	return cb
}

// withQuery returns u with the query parameter key set to value, or removed if
// value is empty
func withQuery(u *url.URL, key, value string) string {
	c := *u
	q := c.Query()
	q.Del(key)
	if value != "" {
		q.Set(key, value)
	}
	c.RawQuery = q.Encode()

	return c.String()
}

func TestOidcHandler_CallbackPrompt(t *testing.T) {
	for _, portInUse := range []bool{false, true} {
		name := "listening"
		if portInUse {
			name = "port in use"
		}
		t.Run(name, func(t *testing.T) {
			idp := newFakeIdP(t)
			idp.code.refreshToken = "refresh-1"

			var logs bytes.Buffer
			var code string
			prompt := func(ctx context.Context, login PromptedLogin, submit func(string) error) error {
				if got := login.ListenErr != nil; got != portInUse {
					t.Errorf("ListenErr = %v, want an error: %v", login.ListenErr, portInUse)
				}
				cb := idpCallback(t, idp, login.URL)
				code = cb.Query().Get("code")

				return submit(cb.String())
			}
			h := newHandler(t, idp, WithCallbackPrompt(prompt),
				WithLogger(slog.New(slog.NewTextHandler(&logs, &slog.HandlerOptions{Level: slog.LevelDebug}))))
			if portInUse {
				occupyPort(t, h)
			}

			opened := false
			stubOpenURL(t, func(string) error {
				opened = true
				return nil
			})

			tokens, err := h.GetTokensContext(t.Context())
			if err != nil {
				t.Fatalf("GetTokensContext() error = %v", err)
			}
			if want := idp.lastIssued(); *tokens != want {
				t.Errorf("GetTokensContext() = %+v, want %+v", *tokens, want)
			}
			if h.refreshToken != "refresh-1" {
				t.Errorf("refreshToken = %q, want %q", h.refreshToken, "refresh-1")
			}
			if h.loginPending() || h.prompted != nil {
				t.Errorf("login still pending after GetTokensContext()")
			}

			// whoever is using the port must not be sent the browser
			if opened == portInUse {
				t.Errorf("browser opened = %v, want %v", opened, !portInUse)
			}
			if code == "" || strings.Contains(logs.String(), code) {
				t.Errorf("logs contain the authorization code:\n%s", logs.String())
			}
		})
	}
}

func TestOidcHandler_CallbackPrompt_Rejected(t *testing.T) {
	tests := []struct {
		name  string
		paste func(cb *url.URL) string
	}{
		{"blank", func(*url.URL) string { return "" }},
		{"bare code", func(cb *url.URL) string { return cb.Query().Get("code") }},
		{"invalid URL", func(cb *url.URL) string { return cb.String() + "\x7f" }},
		{"other host", func(cb *url.URL) string {
			return strings.Replace(cb.String(), "127.0.0.1", "example.com", 1)
		}},
		{"other port", func(cb *url.URL) string { return strings.Replace(cb.String(), ":0/", ":1/", 1) }},
		{"other path", func(cb *url.URL) string { return strings.Replace(cb.String(), "/auth/callback", "/auth/login", 1) }},
		{"https", func(cb *url.URL) string { return strings.Replace(cb.String(), "http:", "https:", 1) }},
		{"no state", func(cb *url.URL) string { return withQuery(cb, "state", "") }},
		{"wrong state", func(cb *url.URL) string { return withQuery(cb, "state", "wrong") }},
		{"no code", func(cb *url.URL) string { return withQuery(cb, "code", "") }},
		{"error with wrong state", func(cb *url.URL) string {
			return "http://127.0.0.1:0/auth/callback?error=access_denied&state=wrong"
		}},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			idp := newFakeIdP(t)
			stubOpenURL(t, func(string) error { return nil })

			h := newHandler(t, idp, WithCallbackPrompt(func(ctx context.Context, login PromptedLogin, submit func(string) error) error {
				cb := idpCallback(t, idp, login.URL)

				err := submit(tt.paste(cb))
				var rejected *RejectedCallbackError
				if !errors.As(err, &rejected) {
					t.Errorf("submit() error = %v, want a RejectedCallbackError", err)
				}
				if err != nil && strings.Contains(err.Error(), cb.Query().Get("code")) {
					t.Errorf("submit() error %q contains the code", err)
				}

				// the login is still in progress
				return submit(cb.String())
			}))

			if _, err := h.GetTokensContext(t.Context()); err != nil {
				t.Fatalf("GetTokensContext() error = %v", err)
			}
			if idp.tokenRequests != 1 {
				t.Errorf("token endpoint called %d times, want 1", idp.tokenRequests)
			}
		})
	}
}

func TestOidcHandler_CallbackPrompt_Failure(t *testing.T) {
	tests := []struct {
		name  string
		paste func(cb *url.URL) string
		want  string
	}{
		{"identity provider error", func(cb *url.URL) string {
			u, _ := url.Parse(withQuery(cb, "code", ""))
			return withQuery(u, "error", "access_denied")
		}, "access_denied"},
		{"code not issued", func(cb *url.URL) string { return withQuery(cb, "code", "not-issued") }, "Token exchange failed"},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			idp := newFakeIdP(t)
			stubOpenURL(t, func(string) error { return nil })

			h := newHandler(t, idp, WithCallbackPrompt(func(ctx context.Context, login PromptedLogin, submit func(string) error) error {
				err := submit(tt.paste(idpCallback(t, idp, login.URL)))
				if !errors.Is(err, ErrLoginFailed) {
					t.Errorf("submit() error = %v, want %v", err, ErrLoginFailed)
				}
				return nil
			}))

			_, err := h.GetTokensContext(t.Context())
			if !errors.Is(err, ErrLoginFailed) || !strings.Contains(err.Error(), tt.want) {
				t.Errorf("GetTokensContext() error = %v, want %v containing %q", err, ErrLoginFailed, tt.want)
			}
		})
	}
}

// TestOidcHandler_CallbackPrompt_Browser checks that the login server completes
// a login while the prompt waits, for both the browser it opened and one that
// opened the prompted URL, which has no session cookie
func TestOidcHandler_CallbackPrompt_Browser(t *testing.T) {
	waitForDone := func(ctx context.Context) error {
		<-ctx.Done()
		return nil
	}

	t.Run("opened browser", func(t *testing.T) {
		idp := newFakeIdP(t)
		h := newHandler(t, idp, WithCallbackPrompt(func(ctx context.Context, _ PromptedLogin, _ func(string) error) error {
			return waitForDone(ctx)
		}))
		callbacks := stubBrowser(t, idp, browser{}, nil)

		if _, err := h.GetTokensContext(t.Context()); err != nil {
			t.Fatalf("GetTokensContext() error = %v", err)
		}
		if res := awaitBrowser(t, callbacks); res.Code != http.StatusOK {
			t.Errorf("callback status = %d, want %d", res.Code, http.StatusOK)
		}
	})

	t.Run("prompted URL", func(t *testing.T) {
		idp := newFakeIdP(t)
		served := make(chan string, 1)
		stubOpenURL(t, func(loginURL string) error {
			served <- loginURL
			return nil
		})

		h := newHandler(t, idp, WithCallbackPrompt(func(ctx context.Context, login PromptedLogin, submit func(string) error) error {
			// port 0 is listened on in tests, so use the port chosen
			u, _ := url.Parse(<-served)
			cb := idpCallback(t, idp, login.URL)
			pasted := cb.String()
			cb.Host = u.Host

			res, err := http.Get(cb.String())
			if err != nil {
				t.Errorf("callback request failed: %v", err)
				return nil
			}
			defer func() { _ = res.Body.Close() }()
			if res.StatusCode != http.StatusOK {
				t.Errorf("callback status = %d, want %d", res.StatusCode, http.StatusOK)
			}

			// the same callback can't also be pasted
			var rejected *RejectedCallbackError
			if err := submit(pasted); !errors.As(err, &rejected) {
				t.Errorf("submit() error = %v, want a RejectedCallbackError", err)
			}

			return waitForDone(ctx)
		}))

		if _, err := h.GetTokensContext(t.Context()); err != nil {
			t.Fatalf("GetTokensContext() error = %v", err)
		}
		if idp.tokenRequests != 1 {
			t.Errorf("token endpoint called %d times, want 1", idp.tokenRequests)
		}
	})
}

func TestOidcHandler_CallbackPrompt_Unreadable(t *testing.T) {
	prompt := func(context.Context, PromptedLogin, func(string) error) error { return io.EOF }

	t.Run("listening", func(t *testing.T) {
		idp := newFakeIdP(t)
		h := newHandler(t, idp, WithCallbackPrompt(prompt))
		callbacks := stubBrowser(t, idp, browser{}, nil)

		if _, err := h.GetTokensContext(t.Context()); err != nil {
			t.Errorf("GetTokensContext() error = %v", err)
		}
		awaitBrowser(t, callbacks)
	})

	t.Run("port in use", func(t *testing.T) {
		h := newHandler(t, newFakeIdP(t), WithCallbackPrompt(prompt))
		occupyPort(t, h)

		_, err := h.GetTokensContext(t.Context())
		if !errors.Is(err, io.EOF) || !errors.Is(err, ErrLoginFailed) {
			t.Errorf("GetTokensContext() error = %v, want %v wrapping %v", err, ErrLoginFailed, io.EOF)
		}
	})
}

func TestOidcHandler_CallbackPrompt_Timeout(t *testing.T) {
	returned := false
	h := newHandler(t, newFakeIdP(t), WithLoginTimeout(50*time.Millisecond),
		WithCallbackPrompt(func(ctx context.Context, _ PromptedLogin, _ func(string) error) error {
			<-ctx.Done()
			returned = true
			return nil
		}))
	occupyPort(t, h)

	_, err := h.GetTokensContext(t.Context())
	if !errors.Is(err, context.DeadlineExceeded) || !errors.Is(err, ErrLoginFailed) {
		t.Errorf("GetTokensContext() error = %v, want %v wrapping %v", err, ErrLoginFailed, context.DeadlineExceeded)
	}
	if !returned {
		t.Errorf("GetTokensContext() returned before the prompt")
	}
}
