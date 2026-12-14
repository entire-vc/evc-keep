package identity

import (
	"errors"
	"net/url"
	"strings"
	"unicode"
	"unicode/utf8"

	"github.com/google/uuid"
)

const (
	SubjectSchemeOIDC = "oidc"
	SubjectSchemeMesh = "mesh"
)

var ErrInvalidSubjectRef = errors.New("identity: invalid subject reference")

// SubjectRef binds a verified subject to its issuer. OIDC issuers have no
// query or fragment, making '#' an unambiguous separator. The Mesh scheme
// preserves references already written by federation; its canonical UUID
// subject prevents ambiguity with an issuer's port. No issuer is normalized
// in the OIDC scheme.
func SubjectRef(scheme, issuer, sub string) (string, error) {
	u, err := url.Parse(issuer)
	if err != nil || u.Host == "" || u.User != nil || u.Opaque != "" || strings.ContainsAny(issuer, "?#") ||
		(u.Scheme != "https" && (scheme != SubjectSchemeMesh || u.Scheme != "http")) {
		return "", ErrInvalidSubjectRef
	}
	if sub == "" || len(sub) > 255 || !utf8.ValidString(sub) || strings.ContainsFunc(sub, unicode.IsControl) {
		return "", ErrInvalidSubjectRef
	}
	switch scheme {
	case SubjectSchemeOIDC:
		return "oidc:" + issuer + "#" + sub, nil
	case SubjectSchemeMesh:
		// Existing federation references can name a local HTTP installation.
		// RP configuration separately requires HTTPS for every OIDC issuer.
		id, err := uuid.Parse(sub)
		if err != nil || id.String() != sub {
			return "", ErrInvalidSubjectRef
		}
		return "mesh:" + strings.TrimRight(issuer, "/") + ":" + sub, nil
	default:
		return "", ErrInvalidSubjectRef
	}
}

// validMemberRef accepts canonical references from either supported issuer
// scheme, including references provisioned before OIDC is enabled.
func validMemberRef(ref string) bool {
	if ref == "" {
		return true
	}
	if len(ref) > 2320 {
		return false
	}
	scheme, body, ok := strings.Cut(ref, ":")
	if !ok {
		return false
	}
	var issuer, sub string
	switch scheme {
	case SubjectSchemeOIDC:
		issuer, sub, ok = strings.Cut(body, "#")
	case SubjectSchemeMesh:
		i := strings.LastIndexByte(body, ':')
		if i < 0 {
			return false
		}
		issuer, sub = body[:i], body[i+1:]
	default:
		return false
	}
	if !ok || len(issuer) > 2048 {
		return false
	}
	canonical, err := SubjectRef(scheme, issuer, sub)
	return err == nil && canonical == ref
}
