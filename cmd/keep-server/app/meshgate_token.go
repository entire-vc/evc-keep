package app

import (
	"context"
	"errors"
	"net/url"
	"strings"

	"github.com/google/uuid"
)

// GateTokenSource is what a plugin gets of the Mesh actor token when the gate
// names its installation (KEEP_MESH_WORKSPACE_ID): the token Mesh handed over
// at install, sealed in Keep's vault. Token unseals it anew on every call, so a
// rotation or a new install is used by the next card without a restart. The
// caller must not keep, log or format the text.
type GateTokenSource interface {
	Token(ctx context.Context) (string, error)
}

// ErrGateToken is every failure of the vault source: no extension installation
// of the workspace, its record or vault unavailable, a KEEP_MESH_URL that is not the
// Mesh the workspace was installed from, or no token sealed. It names
// neither the workspace nor the vault path, and carries no text of the cause.
var ErrGateToken = errors.New("mesh gate token unavailable")

// installations is the installation record: which organisation a workspace is
// connected to as an extension, and the Mesh address recorded at install. A
// store-only installation has no actor token to hand out. *meshext.Repo is the
// implementation.
type installations interface {
	ExtensionInstallation(ctx context.Context, workspace uuid.UUID) (org uuid.UUID, meshURL string, found bool, err error)
}

// gateVault is the sealed side. *builtin.MeshVault is the implementation.
type gateVault interface {
	ExtensionToken(ctx context.Context, org, workspace string) (string, error)
}

// vaultGateToken reads the actor token of one installation. The organisation
// comes from the installation record on each call, never from configuration,
// and the token is handed out only for meshURL (KEEP_MESH_URL, where the
// plugin sends it) of the same origin as the Mesh recorded at install: the
// token Mesh gave Keep never goes to another host because of one variable.
type vaultGateToken struct {
	installs  installations
	vault     gateVault
	workspace uuid.UUID
	meshURL   string
}

var _ GateTokenSource = vaultGateToken{}

// Token implements GateTokenSource.
func (s vaultGateToken) Token(ctx context.Context) (string, error) {
	org, installedFrom, ok, err := s.installs.ExtensionInstallation(ctx, s.workspace)
	if err != nil || !ok {
		return "", ErrGateToken
	}
	if !sameOrigin(s.meshURL, installedFrom) {
		return "", ErrGateToken
	}
	tok, err := s.vault.ExtensionToken(ctx, org.String(), s.workspace.String())
	if err != nil || tok == "" {
		return "", ErrGateToken
	}
	return tok, nil
}

// sameOrigin reports whether a and b are absolute URLs with the same scheme
// and host (port included), compared after ASCII case folding (A-Z only). A host with a
// byte outside ASCII is never the same origin: net/http dials it after IDNA
// mapping, where hosts equal under Unicode case folding (straße and straẞe,
// βόλος and βόλοσ, K and k) are different names. url.Parse has already decoded
// percent-encoding in the host, so an escaped byte is caught too. An IDN
// installation is written in punycode (xn--…), which is ASCII. A scoped IPv6
// host is never the same origin either (see originHost).
func sameOrigin(a, b string) bool {
	ua, err := url.Parse(a)
	if err != nil || !originHost(ua.Host) {
		return false
	}
	ub, err := url.Parse(b)
	if err != nil || !originHost(ub.Host) {
		return false
	}
	return asciiEqualFold(ua.Scheme, ub.Scheme) && asciiEqualFold(ua.Host, ub.Host)
}

// originHost reports whether h, a url.URL Host, can be compared as an origin:
// not empty, plain ASCII and without '%'. After url.Parse a '%' in the host is
// either the zone of a scoped IPv6 address ([fe80::1%en0]) or a decoded %25 in
// a name. A zone is an interface name, which can be case-sensitive, so an ASCII
// fold would equate two interfaces; a name with '%' is no DNS name to compare.
func originHost(h string) bool {
	return h != "" && plainASCII(h) && strings.IndexByte(h, '%') < 0
}

// asciiEqualFold reports whether a and b are equal after folding A-Z to a-z,
// byte by byte. Unlike strings.EqualFold it never applies Unicode folding.
func asciiEqualFold(a, b string) bool {
	if len(a) != len(b) {
		return false
	}
	for i := 0; i < len(a); i++ {
		if asciiLower(a[i]) != asciiLower(b[i]) {
			return false
		}
	}
	return true
}

func asciiLower(c byte) byte {
	if 'A' <= c && c <= 'Z' {
		return c + ('a' - 'A')
	}
	return c
}

// plainASCII reports whether s has no byte at or above 0x80.
func plainASCII(s string) bool {
	for i := 0; i < len(s); i++ {
		if s[i] >= 0x80 {
			return false
		}
	}
	return true
}

// RotatorTokenSource is what a plugin gets of the sealed Mesh service token for
// agent-key rotation: the token self-rotation keeps current in the
// organisation's store. Token unseals it anew on every call, so the token a
// self-rotation activated is used by the next call without a restart. The
// caller must not keep, log or format the text.
type RotatorTokenSource interface {
	Token(ctx context.Context) (string, error)
}
