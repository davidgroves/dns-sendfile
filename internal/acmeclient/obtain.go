package acmeclient

import (
	"context"
	"crypto"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/pem"
	"fmt"
	"os"

	"github.com/dns-sendfile/dns-sendfile/internal/logging"
	"golang.org/x/crypto/acme"
)

// ObtainConfig holds options for obtaining a certificate via ACME.
type ObtainConfig struct {
	Domains          []string // domain(s) for the certificate
	ACMEDirectoryURL string   // default Let's Encrypt production
	AccountKeyPath   string   // path to account key PEM; created if missing
	CertOutputPath   string   // where to write issued cert (PEM with chain)
	KeyOutputPath    string   // where to write cert private key (PEM)
	HTTPPort         int      // port for HTTP-01 (default 80)
}

// Obtain runs the ACME flow to obtain a certificate and writes cert+key to files.
func Obtain(ctx context.Context, cfg ObtainConfig) error {
	if len(cfg.Domains) == 0 {
		return fmt.Errorf("acme: at least one domain required")
	}
	if cfg.CertOutputPath == "" || cfg.KeyOutputPath == "" {
		return fmt.Errorf("acme: cert and key output paths required")
	}
	dirURL := cfg.ACMEDirectoryURL
	if dirURL == "" {
		dirURL = acme.LetsEncryptURL
	}

	// 1. Load or generate account key
	accountKey, err := loadOrCreateAccountKey(cfg.AccountKeyPath)
	if err != nil {
		return fmt.Errorf("acme account key: %w", err)
	}

	client := &acme.Client{
		Key:          accountKey,
		DirectoryURL: dirURL,
	}

	// 2. Discover and register
	if _, err := client.Discover(ctx); err != nil {
		return fmt.Errorf("acme discover: %w", err)
	}
	_, err = client.Register(ctx, &acme.Account{}, acme.AcceptTOS)
	if err != nil && err != acme.ErrAccountAlreadyExists {
		return fmt.Errorf("acme register: %w", err)
	}
	logging.Infof("ACME order created for %v", cfg.Domains)

	// 3. Start HTTP-01 challenge server
	responder := NewChallengeResponder()
	_, ln, err := StartHTTP01Server(responder, cfg.HTTPPort)
	if err != nil {
		return fmt.Errorf("acme http-01 server: %w", err)
	}
	defer ln.Close()

	// 4. Authorize order
	order, err := client.AuthorizeOrder(ctx, acme.DomainIDs(cfg.Domains...))
	if err != nil {
		return fmt.Errorf("acme authorize order: %w", err)
	}

	// 5. Fulfill HTTP-01 for each pending authz
	for _, authzURL := range order.AuthzURLs {
		authz, err := client.GetAuthorization(ctx, authzURL)
		if err != nil {
			return fmt.Errorf("acme get authorization: %w", err)
		}
		if authz.Status == acme.StatusValid {
			continue
		}
		if authz.Status != acme.StatusPending {
			return fmt.Errorf("acme authorization %s status %s", authz.URI, authz.Status)
		}
		var chal *acme.Challenge
		for _, c := range authz.Challenges {
			if c.Type == "http-01" {
				chal = c
				break
			}
		}
		if chal == nil {
			return fmt.Errorf("acme: no http-01 challenge for %s", authz.URI)
		}
		response, err := client.HTTP01ChallengeResponse(chal.Token)
		if err != nil {
			return fmt.Errorf("acme challenge response: %w", err)
		}
		responder.Set(chal.Token, response)
		if _, err := client.Accept(ctx, chal); err != nil {
			return fmt.Errorf("acme accept challenge: %w", err)
		}
		logging.Infof("ACME HTTP-01 challenge accepted for %s", authz.Identifier.Value)
		authz, err = client.WaitAuthorization(ctx, authz.URI)
		if err != nil {
			return fmt.Errorf("acme wait authorization: %w", err)
		}
		if authz.Status != acme.StatusValid {
			return fmt.Errorf("acme authorization failed: status %s", authz.Status)
		}
	}

	// 6. Wait for order ready
	order, err = client.WaitOrder(ctx, order.URI)
	if err != nil {
		if d, ok := acme.RateLimit(err); ok {
			return fmt.Errorf("acme rate limited: retry after %v: %w", d, err)
		}
		return fmt.Errorf("acme wait order: %w", err)
	}
	if order.Status != acme.StatusReady && order.Status != acme.StatusValid {
		return fmt.Errorf("acme order status %s", order.Status)
	}

	// 7. Generate cert key and CSR
	certKey, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		return fmt.Errorf("acme generate cert key: %w", err)
	}
	csrDER, err := x509.CreateCertificateRequest(rand.Reader, &x509.CertificateRequest{
		Subject:  pkixName(cfg.Domains[0]),
		DNSNames: cfg.Domains,
	}, certKey)
	if err != nil {
		return fmt.Errorf("acme create CSR: %w", err)
	}

	// 8. Finalize and fetch cert
	der, _, err := client.CreateOrderCert(ctx, order.FinalizeURL, csrDER, true)
	if err != nil {
		return fmt.Errorf("acme create order cert: %w", err)
	}

	// 9. Write cert and key to files
	if err := writeCertPEM(cfg.CertOutputPath, der); err != nil {
		return fmt.Errorf("acme write cert: %w", err)
	}
	if err := writeKeyPEM(cfg.KeyOutputPath, certKey); err != nil {
		return fmt.Errorf("acme write key: %w", err)
	}
	logging.Infof("Certificate written to %s and %s", cfg.CertOutputPath, cfg.KeyOutputPath)
	return nil
}

func loadOrCreateAccountKey(path string) (crypto.Signer, error) {
	if path == "" {
		key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
		if err != nil {
			return nil, err
		}
		return key, nil
	}
	data, err := os.ReadFile(path)
	if err == nil {
		block, _ := pem.Decode(data)
		if block == nil {
			return nil, fmt.Errorf("no PEM block in account key file")
		}
		key, err := x509.ParseECPrivateKey(block.Bytes)
		if err != nil {
			keyRSA, errRSA := x509.ParsePKCS1PrivateKey(block.Bytes)
			if errRSA != nil {
				return nil, fmt.Errorf("parse account key: %w", err)
			}
			return keyRSA, nil
		}
		return key, nil
	}
	if !os.IsNotExist(err) {
		return nil, err
	}
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		return nil, err
	}
	if err := writeKeyPEM(path, key); err != nil {
		return nil, err
	}
	logging.Infof("Created new ACME account key at %s", path)
	return key, nil
}

func pkixName(commonName string) pkix.Name {
	return pkix.Name{CommonName: commonName}
}

func writeCertPEM(path string, der [][]byte) error {
	f, err := os.OpenFile(path, os.O_WRONLY|os.O_CREATE|os.O_TRUNC, 0600)
	if err != nil {
		return err
	}
	defer f.Close()
	for _, b := range der {
		if err := pem.Encode(f, &pem.Block{Type: "CERTIFICATE", Bytes: b}); err != nil {
			return err
		}
	}
	return nil
}

func writeKeyPEM(path string, key interface{}) error {
	der, err := x509.MarshalPKCS8PrivateKey(key)
	if err != nil {
		return err
	}
	return os.WriteFile(path, pem.EncodeToMemory(&pem.Block{Type: "PRIVATE KEY", Bytes: der}), 0600)
}
