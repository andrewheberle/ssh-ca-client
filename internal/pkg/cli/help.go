package cli

// Long descriptions and examples for each command. These are shown by --help
// and are used to generate the markdown documentation in docs/, so are kept
// here to be shared between the snap and non-snap command lists.
//
// Long descriptions are written as plain text that also renders as markdown.

const (
	rootLong = `Interacts with the Serverless SSH CA to generate SSH private keys and request,
renew and show user and host SSH certificates.

The --config option sets the location of the configuration that defines
global/system config such as the CA URL, OIDC IdP configuration and CA trust.
On Linux/BSD/Darwin this is the path to a YAML configuration file. On Windows
this is the registry hive to load the configuration from, either HKLM
(HKEY_LOCAL_MACHINE) or HKCU (HKEY_CURRENT_USER), and the default is HKLM. Any
configuration set via Group Policy is applied over this.

The issuer, client_id, ca_url and trusted_ca options are required, and scopes
and redirect_url are optional. The optional ones are shown with their defaults:

    # Required
    # The issuer and client_id must match your OIDC IdP
    issuer: https://idp.example.com/
    client_id: OIDC Client ID
    # The CA URL must match the route the Worker CA is deployed to
    ca_url: https://ca.example.com/
    # The SSH public key of the CA, used to validate issued certificates are from the expected CA
    trusted_ca: ecdsa-sha2-nistp256 AAAAE2VjZHNhLXNoYTItbmlzdHAyNTYAAAAIbmlzdHAyNTYAAABBBMgJTsYW+tHl0lz/rnO8djbwq0B3uZ5sGugXU6Ha5S2rTdzMDgit2DO+hoivdT4I07rMrRtmFI179wUY06gIf00=
    # Optional, shown with their defaults
    # The scopes and redirect_url must be allowed by your OIDC IdP
    scopes: ["openid", "email", "profile"]
    # The redirect_url must use http as the client listens on this address during login
    redirect_url: http://localhost:3000/auth/callback

Add offline_access to scopes if your IdP issues refresh tokens for it, as most
do. Without a refresh token, the GUI can't refresh certificates in the
background, and each new certificate needs a login.

Keys must be spelt exactly as shown (registry value names on Windows are case
insensitive), and an unknown key is an error. ca_url and issuer must use https
unless the host is localhost or a loopback address, and trusted_ca holds
exactly one key.

The users SSH private key, certificate and OIDC refresh token (if available)
are stored in the operating system keyring (Windows Credential Manager, macOS
Keychain or a Secret Service provider such as gnome-keyring on Linux/BSD).

The --user and --keyfile options from previous versions have been removed, as
user data is no longer stored in a user configuration file.`

	generateLong = `Generate a private key or overwrite an existing private key and store the
resulting key in the users keyring. Overwriting a private key also removes any
existing certificate, as it is not valid for the new key.

With --dry-run nothing is changed, but the command fails in the same way as
without it, such as when a private key exists and --force is not given.`

	generateExample = `# Generate a new private key overwriting any existing key
ssh-ca-client-cli generate --force

# Show any changes that would be made
ssh-ca-client-cli generate --force --dry-run`

	hostLong = `Issues or renews one or more host SSH certificates with the initial request
requiring an OIDC authentication process against the configured IdP and
subsequent renewals being possible using the current (unexpired) certificate.

When renewing using an existing certificate the principals of the certificate
cannot be changed and the requested lifetime cannot be longer than the current
certificate or the configured maximum of the CA.

When an initial request requires an interactive login, a local web server is
started on the host and port of the redirect_url from the configuration for
the duration of the login. A single login is used for all requested keys, and
if it fails no certificates are requested for the remaining keys.

In a terminal, a link that can be opened in a browser on any device is also
shown. If that browser can't connect to this host after signing in, copy the
full callback URL from its address bar and paste it at the prompt. If the host
and port can't be listened on, this is the only way to complete the login. The
login must complete within 5 minutes.

ECDSA, Ed25519 and RSA (2048 bits or larger) host keys are supported. The --key
and --principals options accept a comma separated list or may be provided more
than once. It is recommended to request the hostname and IP address(es) of the
host as principals so the client can properly verify the host when connecting
via SSH. The default principal is the hostname of the system.

With --renew, a key given with --key must already have a certificate. Without
--key, the default keys that have no certificate are skipped, as a host may
only have certificates for some of them, but the renewal fails if none of them
has one.

As this command writes certificates issued for host SSH keys it needs write
access to the directory holding the SSH host keys, which by default is /etc/ssh,
so this command should be run as root.

A renewal revokes the certificate it replaces. From OpenSSH 9.8 sshd only reads
host certificates when it starts or is reloaded, so until then it keeps
presenting the previous, revoked certificate. The --reload-command option sets
a command, run with /bin/sh -c, that reloads sshd. It is run once, after all
keys have been processed, if any host certificate was written, even if another
key failed or the command was interrupted. A failing reload command makes this
command fail, but the certificates that were written are kept. Without
--reload-command a reminder to reload sshd is logged instead.

This command is not available on Windows or when installed as a snap.

The --addr option from previous versions has been removed as the listen address
is now taken from the redirect_url, which must use http.`

	hostExample = `# Request a certificate with three principals
ssh-ca-client-cli host --principals foo,foo.example.com,192.168.1.10

# Request a certificate with a short lifespan period
ssh-ca-client-cli host --life 168h

# Request a certificate for an Ed25519 and ECDSA host key
ssh-ca-client-cli host --key /etc/ssh/ssh_host_ed25519_key --key /etc/ssh/ssh_host_ecdsa_key

# Renew existing certificates
ssh-ca-client-cli host --renew

# Renew existing certificates and reload sshd if any were renewed
ssh-ca-client-cli host --renew --reload-command "systemctl try-reload-or-restart ssh.service"`

	krlLong = `Download a key revocation list (KRL) in order to allow ssh or sshd to reject
revoked host or user certificates respectively.

The downloaded KRL is verified against its SSHSIG signature using the trusted_ca
public key from the configuration, and must only revoke certificates issued by
that CA. The CA signs the certificate type (user or host) into the KRL, so a
KRL for the other type is refused. A KRL that fails verification is not
written.

When --out is an existing KRL, the downloaded KRL is only written if it is not
older than the existing one, comparing the KRL version and then the time it was
generated. This prevents an older KRL being used to un-revoke certificates. If
the existing KRL is newer, for example because it was generated while the CA
clock was wrong, remove the file to replace it. If the existing KRL is the same
as the downloaded one, the file is left as it is rather than rewritten.

The existing KRL must also be for the same certificate type. CA 1.0.2 and
earlier don't sign the type, so their KRLs are accepted until a KRL that names
its type has been written to --out. After that, a KRL that doesn't name its type
is refused, as it comes from a CA that was downgraded or is an old KRL
replayed, possibly the other type's. If the CA was downgraded on purpose,
remove the file to replace it.

To have sshd reject users that present a revoked certificate, write the user KRL
to a file and add the following to /etc/ssh/sshd_config:

    RevokedKeys /etc/ssh/revocation_list

To have ssh reject connections to a server with a revoked host certificate,
write the host KRL to a file and add the following to ~/.ssh/config:

    RevokedHostKeys /home/example/.ssh/revocation_list

This command is not available when installed as a snap.`

	krlExample = `# Retrieve the host KRL and verify the signature
ssh-ca-client-cli krl --host

# Write the user KRL to a file for use by sshd
ssh-ca-client-cli krl --out /etc/ssh/revocation_list

# Write the host KRL to a file for use by ssh
ssh-ca-client-cli krl --host --out /home/example/.ssh/revocation_list`

	loginLong = `Issues a users SSH certificate using an interactive OIDC authentication
flow, with the principals added to the certificate based on the claims returned
from the OIDC IdP.

A new certificate is only requested once half of the current certificate's
lifetime has passed, unless --force is set. If the IdP issued a refresh token
at an earlier login, the new certificate is obtained with that token and no
interactive login is needed (a refresh). Any issued certificate is added to the
local SSH Agent unless --skip-agent is set.

When an interactive login is required, a local web server is started on the
host and port of the redirect_url from the configuration for the duration of
the login and the users browser is opened at its login page. The login must
complete within 5 minutes and may be cancelled with CTRL-C.

In a terminal, a link that can be opened in a browser on any device is also
shown. If that browser can't connect to the client after signing in, such as
when the client is run on a server over SSH, copy the full callback URL from its
address bar and paste it at the prompt. If the host and port can't be listened
on, this is the only way to complete the login. When not run in the foreground
of a terminal there is no prompt, and the URL of the login page is logged.

The --addr option from previous versions has been removed as the listen address
is now taken from the redirect_url, which must use http.`

	loginExample = `# Request a certificate, or a new one if the current one is due
ssh-ca-client-cli login

# Request a new certificate even if the current one is not yet due
ssh-ca-client-cli login --force

# Request a certificate with a shorter than default validity period
ssh-ca-client-cli login --life 1h`

	revokeLong = `Revoke a user or host certificate at the CA so it is added to the key
revocation list (KRL). Revocation cannot be undone.

By default the current user certificate is revoked. With --host the current
certificates for the host keys set by --key are revoked instead, which needs
read access to the host private keys so should be run as root. Revoking host
certificates is not available on Windows or when installed as a snap.

Revocation uses a proof of possession of the private key the certificate was
issued for, so no login is needed. Once revoked, the certificate is deleted so
a new certificate can be requested with login or host. A user certificate is
also removed from the SSH agent, while host certificates are not held in an
SSH agent so it is not contacted with --host.

The --serial option revokes the certificates with those serial numbers instead
of the current certificate. They must have been issued for the same private key,
so for example a previous certificate that has not yet expired can be revoked.
With --host only a single --key may be given with --serial. Revoking the
current certificate does not revoke any previous certificates for the same key,
so if a private key may have been compromised generate a new key (or new host
keys) as well as revoking its certificates.

The certificates to be revoked are shown and confirmation is asked for unless
--yes is given. Without a terminal, --yes is required.

A certificate is only rejected by ssh or sshd once they use a KRL that
includes it, see the krl command.

A revoked host certificate is deleted, but sshd keeps presenting it until it is
reloaded (OpenSSH 9.8 and later). With --host, the --reload-command option sets
a command, run with /bin/sh -c, that reloads sshd once any host certificate
was deleted. A failing reload command makes this command fail.

Revocation is only available from the command line, not from the system tray
application.`

	revokeExample = `# Revoke the current user certificate
ssh-ca-client-cli revoke

# Revoke a previous user certificate that has not yet expired
ssh-ca-client-cli revoke --serial 12345678901234567890

# Revoke the current host certificates without asking for confirmation
ssh-ca-client-cli revoke --host --yes

# Revoke the current host certificates and reload sshd
ssh-ca-client-cli revoke --host --reload-command "systemctl try-reload-or-restart ssh.service"

# Revoke a previous certificate for the Ed25519 host key
ssh-ca-client-cli revoke --host --key /etc/ssh/ssh_host_ed25519_key --serial 12345678901234567890`

	showLong = `Display the existing public key or certificate in OpenSSH format from the
users keyring.

The --git option outputs the current certificate in a format suitable for use
via gpg.ssh.defaultKeyCommand to provide a SSH public key for signing git
commits, and implies --certificate:

    [gpg "ssh"]
      defaultKeyCommand = ssh-ca-client-cli show --git

The --private option, which displays the private key, is deprecated and will
be removed in a future release, as it makes copying the private key trivial.

The --status and --json options from previous versions have been removed.`

	showExample = `# Display the current certificate in OpenSSH format
ssh-ca-client-cli show --certificate

# Display the current public key
ssh-ca-client-cli show --public`

	versionLong = `Display the version of the ssh-ca-client-cli.`

	versionExample = `# Show version
ssh-ca-client-cli version

# Show version as JSON
ssh-ca-client-cli version --json`
)
