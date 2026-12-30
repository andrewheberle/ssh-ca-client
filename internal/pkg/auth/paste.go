package auth

import (
	"context"
	"errors"
	"fmt"
	"net/url"
	"time"

	"golang.org/x/oauth2"
)

// CallbackPrompt shows login to the user and reads the callback URL they
// paste, passing it to submit. It is called once for each interactive login,
// while the login server (if there is one) also waits for the callback.
//
// If submit returns a [*RejectedCallbackError] the login is still in progress,
// so the prompt should explain why and ask again. Any other result, including
// success, ends the login and the prompt should return nil.
//
// The prompt must return promptly once ctx is done, which is when the login
// completed another way, timed out or was cancelled. An error means that no
// callback URL can be read, which only ends the login if there is no login
// server.
type CallbackPrompt func(ctx context.Context, login PromptedLogin, submit func(callbackURL string) error) error

// PromptedLogin describes the interactive login shown by a [CallbackPrompt]
type PromptedLogin struct {
	// URL is the address at the IdP to log in at. It can be opened in a
	// browser on any machine.
	URL string

	// Timeout is how long the login has to complete
	Timeout time.Duration

	// ListenAddr is the address the login server listens on, or would have
	ListenAddr string

	// ListenErr is why there is no login server, so the login can only be
	// completed with the prompt. It is nil if there is one.
	ListenErr error
}

// RejectedCallbackError is returned for a pasted callback URL that does not
// belong to the login in progress, which keeps waiting
type RejectedCallbackError struct {
	// Reason can be shown to the user. It never includes any of the URL.
	Reason string
}

func (e *RejectedCallbackError) Error() string {
	return e.Reason
}

// promptedLogin holds what is needed to complete a login at the URL shown by a
// [CallbackPrompt]. As that URL may be opened in any browser there is no
// session cookie to keep these in.
type promptedLogin struct {
	state    string
	verifier string
}

// WithCallbackPrompt has every interactive login also accept a callback URL
// read by prompt, so the login can be completed when the browser can't reach
// the login server. A login then continues even if the login server can't be
// started. A nil prompt is ignored.
func WithCallbackPrompt(prompt CallbackPrompt) OidcHandlerOption {
	return func(h *OidcHandler) {
		h.prompt = prompt
	}
}

// authCodeURL returns the address at the IdP that starts the auth flow
func (h *OidcHandler) authCodeURL(state, codeChallenge string) string {
	return h.oauth2Config.AuthCodeURL(
		state,
		oauth2.SetAuthURLParam("code_challenge", codeChallenge),
		oauth2.SetAuthURLParam("code_challenge_method", "S256"),
	)
}

// takePrompted returns the PKCE code verifier of the prompted login if state
// belongs to it. This succeeds only once, as a code can only be exchanged
// once, so a callback that is both received and pasted is not used twice.
func (h *OidcHandler) takePrompted(state string) (string, bool) {
	h.flowMu.Lock()
	defer h.flowMu.Unlock()

	if h.prompted == nil || h.prompted.state != state {
		return "", false
	}
	verifier := h.prompted.verifier
	h.prompted = nil

	return verifier, true
}

// submitCallback completes the login in progress with a callback URL that was
// pasted by the user. No error includes any of the URL, as it holds the
// authorization code.
func (h *OidcHandler) submitCallback(ctx context.Context, callbackURL string) error {
	u, err := url.Parse(callbackURL)
	if err != nil || u.Scheme == "" || u.Host == "" {
		return &RejectedCallbackError{"That is not a full URL."}
	}

	if addr, err := listenAddress(u); err != nil || addr != h.listenAddr || u.Path != h.callbackPath {
		return &RejectedCallbackError{fmt.Sprintf("The callback URL must start with %s", h.oauth2Config.RedirectURL)}
	}

	q := u.Query()
	if q.Get("state") == "" || (q.Get("code") == "" && q.Get("error") == "") {
		return &RejectedCallbackError{"The callback URL is incomplete. Copy the full address."}
	}

	verifier, ok := h.takePrompted(q.Get("state"))
	if !ok {
		return &RejectedCallbackError{"That callback URL does not belong to this login. Use the link shown above."}
	}

	res, failure := h.redeem(ctx, q, verifier)
	if failure != nil {
		res = loginResult{err: failure}
	}
	h.deliver(res)

	return res.err
}

// redeem exchanges the code of a callback for tokens. The caller must have
// checked that the state in q belongs to the login in progress.
func (h *OidcHandler) redeem(ctx context.Context, q url.Values, codeVerifier string) (loginResult, *callbackFailure) {
	// the IdP redirects with an error, and no code, when the login fails
	// there, such as when the user cancels it
	if idpErr := q.Get("error"); idpErr != "" {
		if desc := q.Get("error_description"); desc != "" {
			idpErr += ": " + desc
		}
		return loginResult{}, &callbackFailure{msg: "The identity provider returned an error", err: errors.New(idpErr)}
	}

	if codeVerifier == "" {
		return loginResult{}, &callbackFailure{msg: "Missing code_verifier in session"}
	}

	// handle token exchange
	token, err := h.oauth2Config.Exchange(
		ctx,
		q.Get("code"),
		oauth2.SetAuthURLParam("code_verifier", codeVerifier),
	)
	if err != nil {
		return loginResult{}, &callbackFailure{msg: "Token exchange failed", err: err, internal: true}
	}

	rawIDToken, expiry, err := h.verifyToken(ctx, token)
	if err != nil {
		return loginResult{}, &callbackFailure{msg: "Failed to verify ID Token", err: err, internal: true}
	}

	return loginResult{
		tokens:       &Tokens{Access: token.AccessToken, Identity: rawIDToken},
		expiry:       expiry,
		refreshToken: token.RefreshToken,
	}, nil
}

// callbackFailure is why a callback that belongs to the login in progress
// failed. It wraps [ErrLoginFailed].
type callbackFailure struct {
	msg string // shown in the browser, so has no details from the IdP
	err error  // may be nil

	// internal is set if the callback itself was valid
	internal bool
}

func (f *callbackFailure) Error() string {
	if f.err == nil {
		return fmt.Sprintf("%v: %s", ErrLoginFailed, f.msg)
	}

	return fmt.Sprintf("%v: %s: %v", ErrLoginFailed, f.msg, f.err)
}

func (f *callbackFailure) Unwrap() []error {
	if f.err == nil {
		return []error{ErrLoginFailed}
	}

	return []error{ErrLoginFailed, f.err}
}
