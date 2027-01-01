package main

import (
	"context"
	"crypto"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"errors"
	"fmt"
	"io"
	"math/big"
	"net"
	"sync/atomic"
	"syscall"
	"testing"
	"time"
)

var testSerial int64

func nextSerial() *big.Int {
	return big.NewInt(atomic.AddInt64(&testSerial, 1))
}

func newKey(t *testing.T) *ecdsa.PrivateKey {
	t.Helper()
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	return key
}

func newCA(t *testing.T, notAfter time.Time) (*x509.Certificate, *ecdsa.PrivateKey) {
	t.Helper()
	key := newKey(t)
	tmpl := &x509.Certificate{
		SerialNumber:          nextSerial(),
		Subject:               pkix.Name{CommonName: "certcheck test CA"},
		NotBefore:             notAfter.Add(-24 * time.Hour),
		NotAfter:              notAfter,
		KeyUsage:              x509.KeyUsageCertSign,
		BasicConstraintsValid: true,
		IsCA:                  true,
	}
	if tmpl.NotBefore.After(time.Now()) {
		tmpl.NotBefore = time.Now().Add(-time.Hour)
	}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, tmpl, &key.PublicKey, key)
	if err != nil {
		t.Fatal(err)
	}
	cert, err := x509.ParseCertificate(der)
	if err != nil {
		t.Fatal(err)
	}
	return cert, key
}

func newIntermediate(t *testing.T, notAfter time.Time, parent *x509.Certificate, parentKey *ecdsa.PrivateKey) (*x509.Certificate, *ecdsa.PrivateKey) {
	t.Helper()
	key := newKey(t)
	tmpl := &x509.Certificate{
		SerialNumber:          nextSerial(),
		Subject:               pkix.Name{CommonName: "certcheck test intermediate"},
		NotBefore:             time.Now().Add(-time.Hour),
		NotAfter:              notAfter,
		KeyUsage:              x509.KeyUsageCertSign,
		BasicConstraintsValid: true,
		IsCA:                  true,
	}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, parent, &key.PublicKey, parentKey)
	if err != nil {
		t.Fatal(err)
	}
	cert, err := x509.ParseCertificate(der)
	if err != nil {
		t.Fatal(err)
	}
	return cert, key
}

func newLeaf(t *testing.T, notAfter time.Time, parent *x509.Certificate, parentKey *ecdsa.PrivateKey) (*x509.Certificate, *ecdsa.PrivateKey) {
	t.Helper()
	return newLeafFrom(t, time.Now().Add(-time.Hour), notAfter, parent, parentKey)
}

func newLeafFrom(t *testing.T, notBefore, notAfter time.Time, parent *x509.Certificate, parentKey *ecdsa.PrivateKey) (*x509.Certificate, *ecdsa.PrivateKey) {
	t.Helper()
	key := newKey(t)
	tmpl := &x509.Certificate{
		SerialNumber: nextSerial(),
		Subject:      pkix.Name{CommonName: "localhost"},
		NotBefore:    notBefore,
		NotAfter:     notAfter,
		KeyUsage:     x509.KeyUsageDigitalSignature,
		ExtKeyUsage:  []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth},
		DNSNames:     []string{"localhost"},
		IPAddresses:  []net.IP{net.ParseIP("127.0.0.1")},
	}
	if parent == nil {
		parent, parentKey = tmpl, key
	}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, parent, &key.PublicKey, parentKey)
	if err != nil {
		t.Fatal(err)
	}
	cert, err := x509.ParseCertificate(der)
	if err != nil {
		t.Fatal(err)
	}
	return cert, key
}

// startServerWithKey serves the given chain on a local TLS listener and
// returns the dial address plus its host and port parts.
func startServerWithKey(t *testing.T, key crypto.Signer, certs ...*x509.Certificate) (host, port, addr string) {
	t.Helper()
	chain := tls.Certificate{PrivateKey: key}
	for _, cert := range certs {
		chain.Certificate = append(chain.Certificate, cert.Raw)
	}
	ln, err := tls.Listen("tcp", "127.0.0.1:0", &tls.Config{Certificates: []tls.Certificate{chain}})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { ln.Close() })
	go func() {
		for {
			conn, err := ln.Accept()
			if err != nil {
				return
			}
			go func(c net.Conn) {
				tc := c.(*tls.Conn)
				_ = tc.Handshake()
				tc.Close()
			}(conn)
		}
	}()
	addr = ln.Addr().String()
	host, port, err = net.SplitHostPort(addr)
	if err != nil {
		t.Fatal(err)
	}
	return host, port, addr
}

func TestCheckStatuses(t *testing.T) {
	now := time.Now()
	cases := []struct {
		name       string
		notAfter   time.Time
		wantStatus string
	}{
		{"ok", now.Add(90*24*time.Hour + time.Hour), statusOK},
		{"warn", now.Add(5*24*time.Hour + time.Hour), statusWarn},
		{"expired", now.Add(-48 * time.Hour), statusExpired},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			leaf, key := newLeaf(t, tc.notAfter, nil, nil)
			host, port, addr := startServerWithKey(t, key, leaf)
			c := newChecker(2*time.Second, 30, false)

			r := c.check(host, port, addr)
			if r.Status != tc.wantStatus {
				t.Fatalf("status = %q, want %q (error: %q)", r.Status, tc.wantStatus, r.Error)
			}
			if r.DaysLeft == nil {
				t.Fatal("days_left is nil")
			}
			if len(r.Chain) != 1 || !r.Chain[0].IsLeaf {
				t.Fatalf("chain = %+v, want one leaf", r.Chain)
			}
		})
	}
}

func TestCheckNotYetValid(t *testing.T) {
	now := time.Now()
	leaf, key := newLeafFrom(t, now.Add(48*time.Hour), now.Add(90*24*time.Hour), nil, nil)
	host, port, addr := startServerWithKey(t, key, leaf)
	c := newChecker(2*time.Second, 30, false)

	r := c.check(host, port, addr)
	if r.Status != statusNotYet {
		t.Fatalf("status = %q, want %q (error: %q)", r.Status, statusNotYet, r.Error)
	}
	if r.DaysLeft == nil {
		t.Fatal("days_left should still be set")
	}
	if len(r.Chain) != 1 || r.Chain[0].NotBefore == "" {
		t.Fatalf("chain = %+v, want not_before of the leaf", r.Chain)
	}
}

func TestCheckChainUsesEarliestCertificate(t *testing.T) {
	now := time.Now()
	inter, interKey := newCA(t, now.Add(10*24*time.Hour+time.Hour))
	leaf, leafKey := newLeaf(t, now.Add(90*24*time.Hour+time.Hour), inter, interKey)

	host, port, addr := startServerWithKey(t, leafKey, leaf, inter)
	c := newChecker(2*time.Second, 30, false)

	r := c.check(host, port, addr)
	if r.Status != statusWarn {
		t.Fatalf("status = %q, want %q (error: %q)", r.Status, statusWarn, r.Error)
	}
	if r.DaysLeft == nil || *r.DaysLeft < 9 || *r.DaysLeft > 10 {
		t.Fatalf("days_left = %v, want 10 for the intermediate", r.DaysLeft)
	}
	if len(r.Chain) != 2 {
		t.Fatalf("chain len = %d, want 2", len(r.Chain))
	}
	if !r.Chain[0].IsLeaf || r.Chain[1].IsLeaf {
		t.Fatalf("chain leaf marks = %v, %v", r.Chain[0].IsLeaf, r.Chain[1].IsLeaf)
	}
}

func TestCheckVerifyRejectsUntrusted(t *testing.T) {
	now := time.Now()
	leaf, key := newLeaf(t, now.Add(90*24*time.Hour+time.Hour), nil, nil)
	host, port, addr := startServerWithKey(t, key, leaf)

	c := newChecker(2*time.Second, 30, true)
	c.roots = x509.NewCertPool()

	r := c.check(host, port, addr)
	if r.Status != statusInvalid {
		t.Fatalf("status = %q, want %q", r.Status, statusInvalid)
	}
	if r.ErrorKind != string(kindVerify) {
		t.Fatalf("error_kind = %q, want %q", r.ErrorKind, kindVerify)
	}
	if r.DaysLeft == nil {
		t.Fatal("days_left should still be set")
	}
}

func TestCheckVerifyAcceptsTrusted(t *testing.T) {
	now := time.Now()
	root, rootKey := newCA(t, now.Add(1000*24*time.Hour))
	leaf, leafKey := newLeaf(t, now.Add(90*24*time.Hour+time.Hour), root, rootKey)
	host, port, addr := startServerWithKey(t, leafKey, leaf)

	c := newChecker(2*time.Second, 30, true)
	c.roots = x509.NewCertPool()
	c.roots.AddCert(root)

	r := c.check(host, port, addr)
	if r.Status != statusOK {
		t.Fatalf("status = %q, want %q (error: %q)", r.Status, statusOK, r.Error)
	}
}

func TestCheckConnectionRefused(t *testing.T) {
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	addr := ln.Addr().String()
	ln.Close()
	host, port, err := net.SplitHostPort(addr)
	if err != nil {
		t.Fatal(err)
	}

	c := newChecker(2*time.Second, 30, false)
	r := c.check(host, port, addr)
	if r.Status != statusError {
		t.Fatalf("status = %q, want %q", r.Status, statusError)
	}
	if r.ErrorKind != string(kindRefused) {
		t.Fatalf("error_kind = %q, want %q (error: %q)", r.ErrorKind, kindRefused, r.Error)
	}
	if r.DaysLeft != nil {
		t.Fatalf("days_left = %v, want nil", *r.DaysLeft)
	}
}

func TestClassifyError(t *testing.T) {
	cases := []struct {
		name string
		err  error
		want errorKind
	}{
		{"dns", &net.DNSError{Err: "no such host", IsNotFound: true}, kindDNS},
		{"dns timeout", &net.DNSError{Err: "timeout", IsTimeout: true}, kindTimeout},
		{"deadline", context.DeadlineExceeded, kindTimeout},
		{"refused", fmt.Errorf("dial tcp: %w", syscall.ECONNREFUSED), kindRefused},
		{"tls record", tls.RecordHeaderError{Msg: "first record does not look like a TLS handshake"}, kindTLS},
		{"eof", fmt.Errorf("handshake: %w", io.EOF), kindTLS},
		{"other", errors.New("boom"), kindOther},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			if got := classifyError(tc.err); got != tc.want {
				t.Errorf("classifyError(%v) = %q, want %q", tc.err, got, tc.want)
			}
		})
	}
}
