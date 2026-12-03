//go:build unit

// This file is only built when the "unit" tag is set

// Package testpki issues certificate chains for tests that exercise TLS with specific key algorithms
package testpki

import (
	"crypto"
	"crypto/mldsa"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/pem"
	"math/big"
	"net"
	"testing"
	"time"

	"github.com/stretchr/testify/require"
)

// CA is a certificate authority that issues leaf certificates for tests
type CA struct {
	// Certificate of the CA
	Cert *x509.Certificate
	// PEM-encoded certificate of the CA, to use as a trust anchor
	CertPEM []byte

	key crypto.Signer
}

// Leaf is a certificate issued by a CA, with its private key
type Leaf struct {
	// Parsed leaf certificate
	Cert *x509.Certificate
	// PEM-encoded leaf certificate
	CertPEM []byte
	// PEM-encoded PKCS#8 private key
	KeyPEM []byte
	// Certificate and key, ready to use in a tls.Config
	TLSCertificate tls.Certificate
}

// NewMLDSAKey generates an ML-DSA private key with the given parameter set
func NewMLDSAKey(t testing.TB, params mldsa.Parameters) *mldsa.PrivateKey {
	t.Helper()

	key, err := mldsa.GenerateKey(params)
	require.NoError(t, err)
	return key
}

// NewCA creates a self-signed CA whose certificate is signed with key
func NewCA(t testing.TB, key crypto.Signer) *CA {
	t.Helper()

	tpl := &x509.Certificate{
		SerialNumber:          newSerial(t),
		Subject:               pkix.Name{CommonName: "Test CA"},
		NotBefore:             time.Now().Add(-time.Hour),
		NotAfter:              time.Now().Add(time.Hour),
		KeyUsage:              x509.KeyUsageCertSign | x509.KeyUsageDigitalSignature,
		BasicConstraintsValid: true,
		IsCA:                  true,
	}
	der, err := x509.CreateCertificate(rand.Reader, tpl, tpl, key.Public(), key)
	require.NoError(t, err)
	cert, err := x509.ParseCertificate(der)
	require.NoError(t, err)

	return &CA{
		Cert:    cert,
		CertPEM: pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der}),
		key:     key,
	}
}

// IssueServer issues a server certificate for the given DNS names and IP addresses, with key as the leaf's key
func (ca *CA) IssueServer(t testing.TB, key crypto.Signer, hosts ...string) Leaf {
	t.Helper()

	tpl := &x509.Certificate{
		SerialNumber: newSerial(t),
		Subject:      pkix.Name{CommonName: "Test server"},
		NotBefore:    time.Now().Add(-time.Hour),
		NotAfter:     time.Now().Add(time.Hour),
		KeyUsage:     x509.KeyUsageDigitalSignature,
		ExtKeyUsage:  []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth},
	}
	for _, h := range hosts {
		ip := net.ParseIP(h)
		if ip != nil {
			tpl.IPAddresses = append(tpl.IPAddresses, ip)
		} else {
			tpl.DNSNames = append(tpl.DNSNames, h)
		}
	}

	return ca.issue(t, tpl, key)
}

// IssueClient issues a client certificate with the given common name, with key as the leaf's key
func (ca *CA) IssueClient(t testing.TB, key crypto.Signer, commonName string) Leaf {
	t.Helper()

	tpl := &x509.Certificate{
		SerialNumber: newSerial(t),
		Subject:      pkix.Name{CommonName: commonName},
		NotBefore:    time.Now().Add(-time.Hour),
		NotAfter:     time.Now().Add(time.Hour),
		KeyUsage:     x509.KeyUsageDigitalSignature,
		ExtKeyUsage:  []x509.ExtKeyUsage{x509.ExtKeyUsageClientAuth},
	}

	return ca.issue(t, tpl, key)
}

func (ca *CA) issue(t testing.TB, tpl *x509.Certificate, key crypto.Signer) Leaf {
	t.Helper()

	der, err := x509.CreateCertificate(rand.Reader, tpl, ca.Cert, key.Public(), ca.key)
	require.NoError(t, err)
	cert, err := x509.ParseCertificate(der)
	require.NoError(t, err)

	keyDER, err := x509.MarshalPKCS8PrivateKey(key)
	require.NoError(t, err)

	certPEM := pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der})
	keyPEM := pem.EncodeToMemory(&pem.Block{Type: "PRIVATE KEY", Bytes: keyDER})

	// Load the pair the same way the server does, so a key the TLS stack can't parse fails here
	tlsCert, err := tls.X509KeyPair(certPEM, keyPEM)
	require.NoError(t, err)

	return Leaf{
		Cert:           cert,
		CertPEM:        certPEM,
		KeyPEM:         keyPEM,
		TLSCertificate: tlsCert,
	}
}

func newSerial(t testing.TB) *big.Int {
	t.Helper()

	serial, err := rand.Int(rand.Reader, new(big.Int).Lsh(big.NewInt(1), 127))
	require.NoError(t, err)
	return serial
}
