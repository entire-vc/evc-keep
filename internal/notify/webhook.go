package notify

import (
	"bytes"
	"context"
	"errors"
	"io"
	"net"
	"net/http"
	"net/netip"
	"net/url"
	"strings"
	"syscall"
	"time"
)

const attemptTimeout = 2 * time.Second

var errWebhookURL = errors.New("webhook URL must use HTTPS and a public host")

// ValidateWebhookURL rejects unsafe URL shapes and non-public IP literals. The
// transport checks every resolved dial address independently of this check.
func ValidateWebhookURL(raw string) error {
	u, err := url.Parse(raw)
	if err != nil || u.Scheme != "https" || u.Hostname() == "" || u.User != nil || u.Fragment != "" {
		return errWebhookURL
	}
	host := u.Hostname()
	label := strings.ToLower(strings.TrimSuffix(host, "."))
	if label == "localhost" || strings.HasSuffix(label, ".localhost") || strings.Contains(host, "%") {
		return errWebhookURL
	}
	if ip, err := netip.ParseAddr(host); err == nil && !publicIP(ip) {
		return errWebhookURL
	}
	return nil
}

// IsGlobalUnicast alone also accepts some special-purpose IPv4 blocks and
// IPv6 transition addresses. IPv6 sockets are limited to global unicast space.
var nonPublic = []netip.Prefix{
	netip.MustParsePrefix("0.0.0.0/8"),
	netip.MustParsePrefix("100.64.0.0/10"),
	netip.MustParsePrefix("192.0.0.0/24"),
	netip.MustParsePrefix("192.0.2.0/24"),
	netip.MustParsePrefix("192.88.99.0/24"),
	netip.MustParsePrefix("198.18.0.0/15"),
	netip.MustParsePrefix("198.51.100.0/24"),
	netip.MustParsePrefix("203.0.113.0/24"),
	netip.MustParsePrefix("240.0.0.0/4"),
	netip.MustParsePrefix("2001::/23"),
	netip.MustParsePrefix("2001:db8::/32"),
	netip.MustParsePrefix("2002::/16"),
	netip.MustParsePrefix("3fff::/20"),
}

var globalIPv6 = netip.MustParsePrefix("2000::/3")

func publicIP(ip netip.Addr) bool {
	ip = ip.Unmap()
	if !ip.IsGlobalUnicast() || ip.IsPrivate() || ip.Is6() && !globalIPv6.Contains(ip) {
		return false
	}
	for _, reserved := range nonPublic {
		if reserved.Contains(ip) {
			return false
		}
	}
	return true
}

func publicDialControl(_, address string, _ syscall.RawConn) error {
	host, _, err := net.SplitHostPort(address)
	if err != nil {
		return errWebhookURL
	}
	ip, err := netip.ParseAddr(host)
	if err != nil || !publicIP(ip) {
		return errWebhookURL
	}
	return nil
}

// Per-organization destinations use the actual socket address, no redirects,
// and no proxy (including environment proxies).
var publicWebhookClient = &http.Client{
	Timeout: attemptTimeout,
	Transport: &http.Transport{
		DialContext:         (&net.Dialer{Timeout: attemptTimeout, Control: publicDialControl}).DialContext,
		TLSHandshakeTimeout: attemptTimeout,
		IdleConnTimeout:     30 * time.Second,
		MaxIdleConns:        16,
	},
	CheckRedirect: noRedirect,
}

func noRedirect(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }

// SendWebhook sends a fixed application payload to a tenant-supplied receiver.
// Destination and credential never appear in returned errors.
func SendWebhook(ctx context.Context, endpoint, bearer string, body []byte) error {
	if ValidateWebhookURL(endpoint) != nil {
		return ErrSend
	}
	return PostIncident(ctx, publicWebhookClient, endpoint, bearer, body)
}

// PostIncident is shared by incident delivery transports. The supplied client
// owns the destination policy. Each attempt recreates the POST body.
func PostIncident(ctx context.Context, client *http.Client, endpoint, bearer string, body []byte) error {
	delay := 150 * time.Millisecond
	for attempt := 0; attempt < 3; attempt++ {
		ok, retry := postIncidentOnce(ctx, client, endpoint, bearer, body)
		if ok {
			return nil
		}
		if !retry || attempt == 2 {
			break
		}
		timer := time.NewTimer(delay)
		select {
		case <-ctx.Done():
			timer.Stop()
			return ErrSend
		case <-timer.C:
		}
		delay *= 2
	}
	return ErrSend
}

func postIncidentOnce(ctx context.Context, client *http.Client, endpoint, bearer string, body []byte) (ok, retry bool) {
	attempt, cancel := context.WithTimeout(ctx, attemptTimeout)
	defer cancel()
	req, err := http.NewRequestWithContext(attempt, http.MethodPost, endpoint, bytes.NewReader(body))
	if err != nil {
		return false, false
	}
	req.Header.Set("Content-Type", "application/json")
	if bearer != "" {
		req.Header.Set("Authorization", "Bearer "+bearer)
	}
	resp, err := client.Do(req)
	if err != nil {
		var timeout net.Error
		return false, ctx.Err() == nil && errors.As(err, &timeout) && timeout.Timeout()
	}
	defer func() { _ = resp.Body.Close() }()
	_, _ = io.Copy(io.Discard, io.LimitReader(resp.Body, 4096))
	return resp.StatusCode/100 == 2, resp.StatusCode/100 == 5
}
