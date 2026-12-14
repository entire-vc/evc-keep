package oidc

// Error is a login refusal. Its text is fixed per class and never carries
// anything the IdP, the browser or the token sent: no code, no token, no
// state, no response body. Class is what a caller logs as error_class.
type Error struct{ class string }

func (e *Error) Error() string { return "oidc: " + e.class }

// Class is the stable name of the refusal, for an error_class log key.
func (e *Error) Class() string { return e.class }

// The refusals. Each one is its own value so a caller (and a test) can tell
// them apart with errors.Is; the browser is shown one answer for all of them.
var (
	ErrConfig          = &Error{"invalid_provider_config"}
	ErrNotConfigured   = &Error{"oidc_not_configured"}
	ErrMixUp           = &Error{"wrong_callback"}
	ErrProviderChanged = &Error{"provider_changed"}
	ErrDenied          = &Error{"provider_refused"}
	ErrInsecure        = &Error{"insecure_endpoint"}
	ErrDiscovery       = &Error{"discovery_failed"}
	ErrState           = &Error{"invalid_state"}
	ErrBusy            = &Error{"too_many_pending_logins"}
	ErrExchange        = &Error{"token_exchange_failed"}
	ErrJWKS            = &Error{"jwks_failed"}
	ErrMalformed       = &Error{"malformed_id_token"}
	ErrAlgorithm       = &Error{"unsupported_algorithm"}
	ErrUnknownKey      = &Error{"unknown_signing_key"}
	ErrSignature       = &Error{"invalid_signature"}
	ErrIssuer          = &Error{"wrong_issuer"}
	ErrAudience        = &Error{"wrong_audience"}
	ErrExpired         = &Error{"expired"}
	ErrIssuedAt        = &Error{"bad_issued_at"}
	ErrNonce           = &Error{"wrong_nonce"}
	ErrSubject         = &Error{"bad_subject"}
	ErrUnknownSubject  = &Error{"unknown_subject"}
	ErrLookup          = &Error{"user_lookup_failed"}
)
