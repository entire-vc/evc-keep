# Public runner ingress

Publish TCP port 8443 for runners that connect from NAT gateways or networks
with changing public addresses. Runners initiate all connections. Let them
reach the listener from any source address. Keep the runner listener's TLS
session end to end between `keep-runner` and `keep-server`.

## Dedicated TLS listener

Point `runners.example.com` at the ingress and forward TCP port 8443 to
`keep-server` on port 8443. A server with a public address can serve the port
directly. A TCP load balancer can use source-preserving forwarding so the
enrollment limiter sees the address of the runner's NAT gateway. If a
passthrough relay opens a new upstream socket, clients behind that relay share
its enrollment IP budget. The listener uses the socket peer's address for
that budget and ignores forwarded HTTP headers.

Set these variables on `keep-server` along with its usual database and root key
configuration. The certificate must cover the public DNS name.

```text
KEEP_RUNNER_ADDR=:8443
KEEP_HTTP_ADDR=127.0.0.1:8080
KEEP_SERVER_TLS_CERT_FILE=/etc/keep/tls/fullchain.pem
KEEP_SERVER_TLS_KEY_FILE=/etc/keep/tls/private-key.pem
```

For SNI-based TCP routing, route `runners.example.com` at the TLS ClientHello
and pass the TLS bytes through. Configure an idle timeout of at least 60 seconds
to allow the 25-second job poll to return. Use a TCP health check or a separate
internal health endpoint. The runner listener also serves the Keep API, which
enforces its own authentication. `KEEP_BEHIND_TLS_PROXY=1` requires a loopback HTTP
listener. Enrollment, renewal and runner jobs require native TLS at
`keep-server`.

For multiple Keep backends, use the same registry database and organization
PKI. Each backend must have loaded the organization's authenticated CA before
it serves that organization's runners. Enrollment budgets are in memory on
each backend, with an IP bucket and an independent token bucket. If the
enrollment budget must be shared across all requests, send enrollment traffic
to one backend by exposing that backend's TLS listener to the runners.

## Enrollment and renewal

Use the [runner registration procedure](../README.md#runner-registration) with
`https://runners.example.com:8443`. The runner verifies the server's DNS name
and certificate using system roots or the CA supplied with `--server-ca`.
Enroll with a token bound to the host and policy file. A single listener
allows enrollment before a client certificate exists. On runner-only routes
Keep requires an Ed25519 client certificate, verifies its client-auth chain
against the organization CA named in the leaf, and matches its runner ID,
host, and serial against the current registry entry on every request.

Enrollment allows a burst of 10 requests per peer IPv4 address or IPv6 /64
with a refill of 20 per minute. Each supplied token also has a burst of 3
requests with a refill of 6 per minute. Throttled requests receive `429` and
`Retry-After`. Validly formed enrollment requests with refused credentials
share the same `401` response.

Client certificates expire 30 days after issuance. During the final seven
days, `keep-runner run` sends `POST /runners/renew` over the existing mTLS
identity before its next operation. It verifies and saves the replacement
certificate, retaining the pinned organization CA, signing key and delivery
key. The previous serial is immediately superseded. After
`keep runner revoke`, new requests with the revoked certificate receive
`401`, including on a previously established TLS connection. If the runner
has been offline through expiry or loses the renewal response after the server
commits, enroll it again with a fresh token.

## Verification

With the migrated disposable PostgreSQL instance used by the
[integration tests](../CONTRIBUTING.md#local-mutation-checks-with-postgresql),
run the round trip from the repository root.

```sh
go test -count=1 ./cmd/keep-runner -run '^TestRunnerEnrollmentLiveRoundTrip$' -v
```

The test enrolls through the real TLS listener, then runs the CLI through
a TCP passthrough with a different source address. It checks long polling,
renewal and the immediate refusal of a revoked certificate on the same
connection.
