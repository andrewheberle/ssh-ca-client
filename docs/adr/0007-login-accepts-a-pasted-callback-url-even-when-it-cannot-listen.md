# Login accepts a pasted callback URL, even when it cannot listen

A login completes when the browser reaches the client's listener on `localhost`, which a browser on another machine can't do, such as when `host` is run on a server over SSH. So every CLI login in the foreground of a terminal also shows a link to the identity provider and accepts the callback URL pasted from the browser's address bar, whichever comes first. The `state` and PKCE verifier for that link are held in memory rather than in the session cookie of the `/auth/login` page, as the link may be opened in any browser.

If the redirect address can't be listened on, the login continues with only the prompt, where it used to fail. Another local user may be holding the port to receive the login (#238), but the link carries this client's PKCE challenge, so a code sent to that user can't be redeemed without the verifier, which never leaves the client. The browser is not opened in this case, as the page it loads would be the other user's, and could start a login of their own. The listener still binds every address of the redirect host or none.

## Considered Options

- **A flag, such as `--manual`**: predictable, but a user on a headless server has to know about it, usually after a login has already failed.
- **Detecting a headless system**: unreliable, as `xdg-open` can start and then fail without the client seeing it.
- **OAuth device flow**: nothing to paste, but the identity provider must support it and may need it enabled for the client, and some organisations block it because of phishing.
- **Accepting a bare code**: shorter to paste, but without the `state` the client can't tell that it belongs to this login.

## Consequences

Without a terminal there is no prompt, so standard input is left for whatever it was meant for, and a login that can't listen still fails. The GUI has no prompt, so it still fails too. Another user holding the port can still disrupt a login, or show a page of their own after the user signs in. Linux terminals drop anything after 4095 characters of a line, so a longer callback URL can't be pasted and needs SSH port forwarding.
