package client

import (
	"bytes"
	"crypto/tls"
	"fmt"
	"io"
	"net/http"
	"net/url"

	"github.com/miekg/dns"
)

const dohContentType = "application/dns-message"

// DoHTransport sends DNS queries over HTTPS (RFC 8484).
type DoHTransport struct {
	url    string
	client *http.Client
}

// NewDoHTransport returns a Transport that uses DoH POST to the given URL.
// insecure skips TLS certificate verification.
func NewDoHTransport(dohURL string, insecure bool) *DoHTransport {
	tr := &http.Transport{}
	if insecure {
		tr.TLSClientConfig = &tls.Config{InsecureSkipVerify: true}
	}
	return &DoHTransport{
		url: dohURL,
		client: &http.Client{
			Transport: tr,
		},
	}
}

// Exchange sends m and returns the response or an error.
func (d *DoHTransport) Exchange(m *dns.Msg) (*dns.Msg, error) {
	packed, err := m.Pack()
	if err != nil {
		return nil, err
	}
	req, err := http.NewRequest(http.MethodPost, d.url, bytes.NewReader(packed))
	if err != nil {
		return nil, err
	}
	req.Header.Set("Content-Type", dohContentType)
	req.Header.Set("Accept", dohContentType)

	resp, err := d.client.Do(req)
	if err != nil {
		return nil, err
	}
	defer resp.Body.Close()

	if resp.StatusCode != http.StatusOK {
		return nil, fmt.Errorf("doh: HTTP %d", resp.StatusCode)
	}
	if resp.Header.Get("Content-Type") != dohContentType {
		return nil, fmt.Errorf("doh: unexpected content-type %s", resp.Header.Get("Content-Type"))
	}

	body, err := io.ReadAll(resp.Body)
	if err != nil {
		return nil, err
	}
	r := new(dns.Msg)
	if err := r.Unpack(body); err != nil {
		return nil, err
	}
	return r, nil
}

func newDoHTransport(cfg Config) (Transport, error) {
	dohURL := cfg.DOHURL
	if dohURL == "" {
		dohURL = cfg.DNSServer
	}
	if dohURL == "" {
		return nil, fmt.Errorf("doh transport requires --doh-url or --dns-server as URL (e.g. https://host/dns-query)")
	}
	u, err := url.Parse(dohURL)
	if err != nil {
		return nil, fmt.Errorf("doh url: %w", err)
	}
	if u.Scheme != "https" && u.Scheme != "http" {
		return nil, fmt.Errorf("doh url must be https or http")
	}
	return NewDoHTransport(dohURL, cfg.InsecureTLS), nil
}
