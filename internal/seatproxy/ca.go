// Package seatproxy implements the zero-secret credential-injecting proxy for
// isolated Haligward seats (Mode A BASE_URL reverse proxy + Mode B selective
// HTTPS forward MITM proxy with ephemeral local CA).
package seatproxy

import (
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/pem"
	"fmt"
	"math/big"
	"net"
	"os"
	"path/filepath"
	"sync"
	"time"
)

// EphemeralCA holds an in-memory per-run ECDSA P-256 root CA and mints leaf
// certificates strictly for explicitly allowlisted provider hostnames.
// The CA private key NEVER touches disk.
type EphemeralCA struct {
	cert    *x509.Certificate
	key     *ecdsa.PrivateKey
	certPEM []byte

	mu    sync.RWMutex
	cache map[string]*tls.Certificate
}

// NewEphemeralCA generates a fresh ephemeral ECDSA P-256 root CA valid for
// 24 hours strictly in host RAM.
func NewEphemeralCA() (*EphemeralCA, error) {
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		return nil, fmt.Errorf("seatproxy: generating CA key: %w", err)
	}
	serial, err := randomSerial()
	if err != nil {
		return nil, err
	}
	now := time.Now().UTC()
	tmpl := &x509.Certificate{
		SerialNumber: serial,
		Subject: pkix.Name{
			CommonName:   "Haligward Ephemeral Seat Proxy CA",
			Organization: []string{"Haligward Local Broker"},
		},
		NotBefore:             now.Add(-5 * time.Minute),
		NotAfter:              now.Add(24 * time.Hour),
		KeyUsage:              x509.KeyUsageCertSign | x509.KeyUsageCRLSign,
		BasicConstraintsValid: true,
		IsCA:                  true,
		MaxPathLenZero:        true,
	}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, tmpl, &key.PublicKey, key)
	if err != nil {
		return nil, fmt.Errorf("seatproxy: creating CA cert: %w", err)
	}
	cert, err := x509.ParseCertificate(der)
	if err != nil {
		return nil, fmt.Errorf("seatproxy: parsing CA cert: %w", err)
	}
	pemBytes := pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der})
	return &EphemeralCA{
		cert:    cert,
		key:     key,
		certPEM: pemBytes,
		cache:   make(map[string]*tls.Certificate),
	}, nil
}

// CertPEM returns the public PEM-encoded root CA certificate (safe to expose
// to the seat via SSL_CERT_FILE / NODE_EXTRA_CA_CERTS; contains zero secrets).
func (ca *EphemeralCA) CertPEM() []byte {
	out := make([]byte, len(ca.certPEM))
	copy(out, ca.certPEM)
	return out
}

// WriteCombinedCABundle writes a PEM bundle containing the host system root
// CAs (when available) plus this ephemeral CA certificate. Using a combined
// bundle for SSL_CERT_FILE / REQUESTS_CA_BUNDLE ensures both allowlisted MITM
// hosts and non-allowlisted pure-passthrough HTTPS hosts verify cleanly.
func (ca *EphemeralCA) WriteCombinedCABundle(dstPath string) error {
	if err := os.MkdirAll(filepath.Dir(dstPath), 0o755); err != nil {
		return err
	}
	var combined []byte
	for _, sysBundle := range []string{
		"/etc/ssl/cert.pem",
		"/etc/ssl/certs/ca-certificates.crt",
		"/etc/pki/tls/certs/ca-bundle.crt",
	} {
		if raw, err := os.ReadFile(sysBundle); err == nil && len(raw) > 0 {
			combined = append(combined, raw...)
			if combined[len(combined)-1] != '\n' {
				combined = append(combined, '\n')
			}
			break
		}
	}
	combined = append(combined, ca.certPEM...)
	return os.WriteFile(dstPath, combined, 0o644)
}

// LeafCert returns a cached or freshly minted leaf TLS certificate signed by
// this ephemeral CA for host.
func (ca *EphemeralCA) LeafCert(host string) (*tls.Certificate, error) {
	ca.mu.RLock()
	if cached, ok := ca.cache[host]; ok {
		ca.mu.RUnlock()
		return cached, nil
	}
	ca.mu.RUnlock()

	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		return nil, err
	}
	serial, err := randomSerial()
	if err != nil {
		return nil, err
	}
	now := time.Now().UTC()
	tmpl := &x509.Certificate{
		SerialNumber: serial,
		Subject:      pkix.Name{CommonName: host},
		NotBefore:    now.Add(-5 * time.Minute),
		NotAfter:     now.Add(24 * time.Hour),
		KeyUsage:     x509.KeyUsageDigitalSignature,
		ExtKeyUsage:  []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth},
	}
	if ip := net.ParseIP(host); ip != nil {
		tmpl.IPAddresses = []net.IP{ip}
	} else {
		tmpl.DNSNames = []string{host}
	}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, ca.cert, &key.PublicKey, ca.key)
	if err != nil {
		return nil, err
	}
	leaf := &tls.Certificate{
		Certificate: [][]byte{der, ca.cert.Raw},
		PrivateKey:  key,
	}
	ca.mu.Lock()
	ca.cache[host] = leaf
	ca.mu.Unlock()
	return leaf, nil
}

func randomSerial() (*big.Int, error) {
	limit := new(big.Int).Lsh(big.NewInt(1), 128)
	n, err := rand.Int(rand.Reader, limit)
	if err != nil {
		return nil, err
	}
	if n.Sign() <= 0 {
		n = big.NewInt(1)
	}
	return n, nil
}
