package main

import (
	"crypto"
	"crypto/rand"
	"crypto/rsa"
	"crypto/x509"
	"crypto/x509/pkix"
	"net"
	"strings"
	"testing"
	"time"
)

// makeCert builds a localhost leaf certificate with the given key, signed by
// parent. When parent is nil, the certificate is self-signed.
func makeCert(t *testing.T, key crypto.Signer, parent *x509.Certificate, parentKey crypto.Signer, sigAlg x509.SignatureAlgorithm) *x509.Certificate {
	t.Helper()
	now := time.Now()
	tmpl := &x509.Certificate{
		SerialNumber:       nextSerial(),
		Subject:            pkix.Name{CommonName: "localhost"},
		NotBefore:          now.Add(-time.Hour),
		NotAfter:           now.Add(90 * 24 * time.Hour),
		KeyUsage:           x509.KeyUsageDigitalSignature,
		ExtKeyUsage:        []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth},
		DNSNames:           []string{"localhost"},
		IPAddresses:        []net.IP{net.ParseIP("127.0.0.1")},
		SignatureAlgorithm: sigAlg,
	}
	parentCert := parent
	if parentCert == nil {
		parentCert = tmpl
		parentKey = key
	}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, parentCert, key.Public(), parentKey)
	if err != nil {
		t.Fatal(err)
	}
	cert, err := x509.ParseCertificate(der)
	if err != nil {
		t.Fatal(err)
	}
	return cert
}

func TestWeakRSAKey(t *testing.T) {
	key, err := rsa.GenerateKey(rand.Reader, 1024)
	if err != nil {
		t.Fatal(err)
	}
	leaf := makeCert(t, key, nil, nil, 0)
	host, port, addr := startServerWithKey(t, key, leaf)

	c := newChecker(2*time.Second, 30, false)
	r := c.check(host, port, addr)
	if r.Status != statusWeak {
		t.Fatalf("status = %q, want %q (error: %q)", r.Status, statusWeak, r.Error)
	}
	if len(r.Weak) != 1 || !strings.Contains(r.Weak[0], "1024 bits") {
		t.Fatalf("weak = %q, want one finding about 1024 bits", r.Weak)
	}
}

func TestWeakSHA1Signature(t *testing.T) {
	caKey, err := rsa.GenerateKey(rand.Reader, 2048)
	if err != nil {
		t.Fatal(err)
	}
	ca := makeCert(t, caKey, nil, nil, 0)
	ca.IsCA = true
	ca.BasicConstraintsValid = true

	leafKey, err := rsa.GenerateKey(rand.Reader, 2048)
	if err != nil {
		t.Fatal(err)
	}
	leaf := makeCert(t, leafKey, ca, caKey, x509.SHA1WithRSA)
	if leaf.SignatureAlgorithm != x509.SHA1WithRSA {
		t.Fatalf("test setup: signature algorithm = %v, want SHA1WithRSA", leaf.SignatureAlgorithm)
	}
	host, port, addr := startServerWithKey(t, leafKey, leaf)

	c := newChecker(2*time.Second, 30, false)
	r := c.check(host, port, addr)
	if r.Status != statusWeak {
		t.Fatalf("status = %q, want %q (error: %q)", r.Status, statusWeak, r.Error)
	}
	if len(r.Weak) != 1 || !strings.Contains(r.Weak[0], "SHA-1") {
		t.Fatalf("weak = %q, want one finding about SHA-1", r.Weak)
	}
}

func TestStrongRSAKeyIsOK(t *testing.T) {
	key, err := rsa.GenerateKey(rand.Reader, 2048)
	if err != nil {
		t.Fatal(err)
	}
	leaf := makeCert(t, key, nil, nil, 0)
	host, port, addr := startServerWithKey(t, key, leaf)

	c := newChecker(2*time.Second, 30, false)
	r := c.check(host, port, addr)
	if r.Status != statusOK {
		t.Fatalf("status = %q, want %q (error: %q, weak: %q)", r.Status, statusOK, r.Error, r.Weak)
	}
	if len(r.Weak) != 0 {
		t.Fatalf("weak = %q, want none", r.Weak)
	}
}
