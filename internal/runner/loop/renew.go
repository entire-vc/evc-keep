package loop

import (
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"encoding/json"
	"fmt"
	"net/http"
	"slices"
	"sync"
	"time"

	"github.com/entire-vc/evc-keep/internal/runner"
)

const renewBefore = 7 * 24 * time.Hour

type certificateRenewal struct {
	mu       sync.Mutex
	dir      string
	key      ed25519.PrivateKey
	orgCA    *x509.CertPool
	serverCA *x509.CertPool
	current  *x509.Certificate
	pending  *x509.Certificate
}

// NewRenewingHTTPTransport renews the enrolled client certificate before
// sending a runner request in the last week of its validity.
func NewRenewingHTTPTransport(server string, cred runner.Credential, serverCA *x509.CertPool, dir string) (*HTTPTransport, error) {
	t, err := NewHTTPTransport(server, cred, serverCA)
	if err != nil {
		return nil, err
	}
	leaf, err := x509.ParseCertificate(cred.CertDER)
	if err != nil {
		return nil, ErrTransport
	}
	orgCA, err := x509.ParseCertificate(cred.CACertDER)
	if err != nil {
		return nil, ErrTransport
	}
	roots := x509.NewCertPool()
	roots.AddCert(orgCA)
	t.renewal = &certificateRenewal{dir: dir, key: cred.Key, orgCA: roots, serverCA: serverCA, current: leaf}
	return t, nil
}

func (t *HTTPTransport) clientForRequest(ctx context.Context) (*http.Client, error) {
	renewal := t.renewal
	if renewal == nil {
		return t.client, nil
	}
	renewal.mu.Lock()
	defer renewal.mu.Unlock()
	if renewal.pending == nil {
		if time.Until(renewal.current.NotAfter) > renewBefore {
			return t.client, nil
		}
		cert, err := t.renewCertificate(ctx, renewal)
		if err != nil {
			return nil, err
		}
		renewal.pending = cert
	}
	// The server has already superseded the old serial. If saving fails,
	// retry the write before attempting any request with either certificate.
	cert := renewal.pending
	if err := runner.SaveRenewedCertificate(renewal.dir, cert); err != nil {
		return nil, fmt.Errorf("%w: could not save renewed certificate", ErrTransport)
	}
	t.client.CloseIdleConnections()
	t.client = runnerHTTPClient(tls.Certificate{
		Certificate: [][]byte{cert.Raw}, PrivateKey: renewal.key, Leaf: cert,
	}, renewal.serverCA)
	renewal.current = cert
	renewal.pending = nil
	return t.client, nil
}

func (t *HTTPTransport) renewCertificate(ctx context.Context, renewal *certificateRenewal) (*x509.Certificate, error) {
	// The server sets identity from the mTLS certificate. Only the public
	// key and proof of possession are needed in the CSR.
	csr, err := x509.CreateCertificateRequest(rand.Reader, &x509.CertificateRequest{}, renewal.key)
	if err != nil {
		return nil, ErrTransport
	}
	body, err := json.Marshal(struct {
		CSR []byte `json:"csr"`
	}{CSR: csr})
	if err != nil {
		return nil, ErrTransport
	}
	resp, cancel, err := t.request(ctx, t.client, requestTimeout, http.MethodPost, "/runners/renew", body)
	if err != nil {
		return nil, err
	}
	defer cancel()
	defer func() { _ = resp.Body.Close() }()
	if resp.StatusCode != http.StatusOK {
		return nil, fmt.Errorf("%w: renewal status %d", ErrTransport, resp.StatusCode)
	}
	var result struct {
		RunnerID      string    `json:"runner_id"`
		Certificate   []byte    `json:"certificate"`
		CACertificate []byte    `json:"ca_certificate"`
		SignKeyID     string    `json:"sign_key_id"`
		SignPubKey    []byte    `json:"sign_pub_key"`
		NotAfter      time.Time `json:"not_after"`
	}
	if err := decodeClosed(resp.Body, maxJobBody, &result); err != nil {
		return nil, err
	}
	leaf, err := x509.ParseCertificate(result.Certificate)
	if err != nil {
		return nil, ErrTransport
	}
	current := renewal.current
	key, ok := leaf.PublicKey.(ed25519.PublicKey)
	if !ok || !key.Equal(renewal.key.Public()) ||
		result.RunnerID != current.Subject.CommonName || leaf.Subject.CommonName != current.Subject.CommonName ||
		!slices.Equal(leaf.Subject.Organization, current.Subject.Organization) ||
		!slices.Equal(leaf.DNSNames, current.DNSNames) ||
		leaf.SerialNumber.Cmp(current.SerialNumber) == 0 || !leaf.NotAfter.After(current.NotAfter) ||
		time.Until(leaf.NotAfter) <= renewBefore {
		return nil, ErrTransport
	}
	if _, err := leaf.Verify(x509.VerifyOptions{
		Roots: renewal.orgCA, KeyUsages: []x509.ExtKeyUsage{x509.ExtKeyUsageClientAuth},
	}); err != nil {
		return nil, ErrTransport
	}
	return leaf, nil
}
