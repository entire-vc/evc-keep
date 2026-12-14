# Console sign-in with OpenID Connect

Keep acts as a public OpenID Connect client with PKCE S256. It uses an
organization's issuer and client ID, with no client secret. Discovery and
provider endpoints require HTTPS. Keep verifies the ID token before looking
up an existing active user; it never creates a user or matches an email.

Configure the provider with the host CLI:

```sh
keep-server console-oidc --org <organization-uuid> \
  --issuer https://idp.example.test --client-id keep-console \
  --subject-scheme oidc --enabled on --token-login off
```

The subject scheme defaults to `oidc`, OIDC defaults to enabled, and token
sign-in defaults to allowed. At least one sign-in method must remain enabled.
The command updates configuration and records the policy change in the audit
journal atomically. It does not print the issuer or client ID. To disable OIDC,
repeat the command with the configured issuer, client ID and subject scheme,
`--enabled off --token-login on`.

Register this exact redirect URI for each organization at the provider:

```text
https://keep.example.test/console/login/oidc/callback?org=<organization-uuid>
```

Use the installation's actual public URL instead of the example domain. The
organization-specific redirect and, when supported, the authorization response
`iss` parameter bind the authorization code to the provider selected at start.
Keep rechecks the organization's current provider before exchanging the code.

Users open `/console/login?org=<organization-uuid>` and choose their identity
provider. When token sign-in is disabled, this page hides the token form and
the server refuses token-form submissions, including submissions made directly.
The generic sign-in page accepts an organization UUID to start OIDC.

## Existing user binding

The verified issuer must equal the configured issuer exactly. A single
`users.external_ref` is computed and looked up within that organization:

| Subject scheme | Reference |
| --- | --- |
| `oidc` | `oidc:<issuer>#<sub>` |
| `mesh` | `mesh:<issuer-without-trailing-slashes>:<sub>` |

An issuer cannot contain a query or fragment, including empty delimiters.
The `oidc` scheme preserves the issuer exactly. The `mesh` scheme requires a
canonical lowercase UUID subject and preserves references created by Mesh
federation. Configuring `mesh` also requires an existing Mesh installation in
the same organization whose URL matches the issuer after removing trailing
slashes. No bare-subject, alternate-scheme or email fallback is attempted.
Changing the issuer does not rewrite user references.

## Sessions and the second factor

A verified login opens an AAL1 user session through the existing console
second-factor flow. Organizations requiring a second factor send the user to
the authenticator/recovery step before console access. Successful verification
rotates the session handle and CSRF token, raises AAL to 2 and retains the
original expiry. OIDC does not mint a reusable Keep bearer token.

State and nonce expire after ten minutes and a callback consumes the pending
login even when verification fails. The browser binding cookie is HttpOnly,
Secure on HTTPS, SameSite=Lax, and scoped to the callback. The console session
uses the existing SameSite=Strict cookie. Pending logins live in the server
process: a restart loses them, and start and callback must reach the same
process. Users can start again from the sign-in page.

OIDC sessions stop resolving when OIDC is disabled, the issuer/client ID/subject
scheme changes, or the user's reference or active status changes. Disabling
token sign-in is checked when a session opens: console sessions already opened
with a token keep working until they expire (at most the console session
lifetime). Sign out such sessions if they must end at once. Login material
is excluded from response errors, request logs and audit records; redirects
carry only the protocol parameters needed by the provider.
