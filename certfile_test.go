package main

import (
	"crypto/x509"
	"encoding/pem"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

func writePEM(t *testing.T, certs ...*x509.Certificate) string {
	t.Helper()
	var b strings.Builder
	for _, cert := range certs {
		if err := pem.Encode(&b, &pem.Block{Type: "CERTIFICATE", Bytes: cert.Raw}); err != nil {
			t.Fatal(err)
		}
	}
	path := filepath.Join(t.TempDir(), "cert.pem")
	if err := os.WriteFile(path, []byte(b.String()), 0o600); err != nil {
		t.Fatal(err)
	}
	return path
}

func TestCheckFileStatusAndHost(t *testing.T) {
	now := time.Now()
	leaf, _ := newLeaf(t, now.Add(5*24*time.Hour+time.Hour), nil, nil)
	path := writePEM(t, leaf)

	c := newChecker(2*time.Second, 30, false)
	results, err := checkFile(c, path, nil)
	if err != nil {
		t.Fatalf("checkFile error: %v", err)
	}
	if len(results) != 1 {
		t.Fatalf("results = %d; want 1", len(results))
	}
	r := results[0]
	if r.Host != "localhost" {
		t.Errorf("host = %q; want localhost", r.Host)
	}
	if r.Status != statusWarn {
		t.Errorf("status = %q; want %q", r.Status, statusWarn)
	}
	if r.DaysLeft == nil || *r.DaysLeft < 4 || *r.DaysLeft > 5 {
		t.Errorf("days_left = %v; want about 5", r.DaysLeft)
	}
}

func TestCheckFileChain(t *testing.T) {
	now := time.Now()
	inter, interKey := newCA(t, now.Add(10*24*time.Hour+time.Hour))
	leaf, _ := newLeaf(t, now.Add(90*24*time.Hour+time.Hour), inter, interKey)
	path := writePEM(t, leaf, inter)

	c := newChecker(2*time.Second, 30, false)
	results, err := checkFile(c, path, nil)
	if err != nil {
		t.Fatalf("checkFile error: %v", err)
	}
	r := results[0]
	if r.Status != statusWarn {
		t.Errorf("status = %q; want %q", r.Status, statusWarn)
	}
	if len(r.Chain) != 2 {
		t.Errorf("chain len = %d; want 2", len(r.Chain))
	}
	if r.DaysLeft == nil || *r.DaysLeft < 9 || *r.DaysLeft > 10 {
		t.Errorf("days_left = %v; want about 10", r.DaysLeft)
	}
}

func TestCheckFileNotYetValid(t *testing.T) {
	now := time.Now()
	leaf, _ := newLeafFrom(t, now.Add(48*time.Hour), now.Add(90*24*time.Hour), nil, nil)
	path := writePEM(t, leaf)

	c := newChecker(2*time.Second, 30, false)
	results, err := checkFile(c, path, nil)
	if err != nil {
		t.Fatalf("checkFile error: %v", err)
	}
	if results[0].Status != statusNotYet {
		t.Errorf("status = %q; want %q", results[0].Status, statusNotYet)
	}
}

func TestCheckFileVerifyWithHost(t *testing.T) {
	now := time.Now()
	root, rootKey := newCA(t, now.Add(1000*24*time.Hour))
	leaf, _ := newLeaf(t, now.Add(90*24*time.Hour+time.Hour), root, rootKey)
	path := writePEM(t, leaf)

	c := newChecker(2*time.Second, 30, true)
	c.roots = x509.NewCertPool()
	c.roots.AddCert(root)

	results, err := checkFile(c, path, []string{"localhost"})
	if err != nil {
		t.Fatalf("checkFile error: %v", err)
	}
	if len(results) != 1 || results[0].Status != statusOK {
		t.Fatalf("results = %+v; want one OK result", results)
	}

	bad, err := checkFile(c, path, []string{"other.example"})
	if err != nil {
		t.Fatalf("checkFile error: %v", err)
	}
	if bad[0].Status != statusInvalid {
		t.Errorf("status = %q; want %q", bad[0].Status, statusInvalid)
	}
}

func TestCheckFileRealChainVerify(t *testing.T) {
	now := time.Now()
	root, rootKey := newCA(t, now.Add(1000*24*time.Hour))
	inter, interKey := newIntermediate(t, now.Add(500*24*time.Hour), root, rootKey)
	leaf, _ := newLeaf(t, now.Add(90*24*time.Hour+time.Hour), inter, interKey)
	// Like a real fullchain.pem: leaf first, then the intermediate, no root.
	path := writePEM(t, leaf, inter)

	pool := x509.NewCertPool()
	pool.AddCert(root)
	c := newChecker(2*time.Second, 30, true)
	c.roots = pool

	good, err := checkFile(c, path, []string{"localhost"})
	if err != nil {
		t.Fatalf("checkFile error: %v", err)
	}
	if len(good) != 1 || good[0].Status != statusOK {
		t.Fatalf("matching host: results = %+v; want one OK result", good)
	}

	bad, err := checkFile(c, path, []string{"wrong.example"})
	if err != nil {
		t.Fatalf("checkFile error: %v", err)
	}
	if len(bad) != 1 || bad[0].Status != statusInvalid {
		t.Fatalf("wrong host: results = %+v; want one INVALID result", bad)
	}
	if bad[0].ErrorKind != string(kindVerify) {
		t.Errorf("error_kind = %q; want %q", bad[0].ErrorKind, kindVerify)
	}
	if !strings.Contains(bad[0].Error, "wrong.example") {
		t.Errorf("error = %q; want host name mismatch", bad[0].Error)
	}
}

func TestCheckFileVerifyUsesSystemRoots(t *testing.T) {
	now := time.Now()
	root, rootKey := newCA(t, now.Add(1000*24*time.Hour))
	inter, interKey := newIntermediate(t, now.Add(500*24*time.Hour), root, rootKey)
	leaf, _ := newLeaf(t, now.Add(90*24*time.Hour+time.Hour), inter, interKey)
	path := writePEM(t, leaf, inter)

	// roots is nil, so certcheck uses the system roots. The test CA is not
	// trusted there, so the chain must be rejected.
	c := newChecker(2*time.Second, 30, true)
	results, err := checkFile(c, path, []string{"localhost"})
	if err != nil {
		t.Fatalf("checkFile error: %v", err)
	}
	if results[0].Status != statusInvalid {
		t.Fatalf("status = %q; want %q", results[0].Status, statusInvalid)
	}
	if !strings.Contains(results[0].Error, "certificate signed by unknown authority") {
		t.Errorf("error = %q; want unknown authority", results[0].Error)
	}
}

func TestCheckFileBadInput(t *testing.T) {
	dir := t.TempDir()
	garbage := filepath.Join(dir, "garbage.pem")
	if err := os.WriteFile(garbage, []byte("not a certificate\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	c := newChecker(2*time.Second, 30, false)

	for _, tc := range []struct {
		name string
		path string
	}{
		{"missing", filepath.Join(dir, "missing.pem")},
		{"no cert", garbage},
	} {
		t.Run(tc.name, func(t *testing.T) {
			if _, err := checkFile(c, tc.path, nil); err == nil {
				t.Error("want error, got nil")
			}
		})
	}
}
