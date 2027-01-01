package main

import (
	"crypto/x509"
	"encoding/pem"
	"fmt"
	"os"
)

// readCerts reads every CERTIFICATE block in a PEM file. The first
// certificate is the leaf. The others are the chain.
func readCerts(path string) ([]*x509.Certificate, error) {
	data, err := os.ReadFile(path)
	if err != nil {
		return nil, err
	}
	var certs []*x509.Certificate
	for rest := data; ; {
		var block *pem.Block
		block, rest = pem.Decode(rest)
		if block == nil {
			break
		}
		if block.Type != "CERTIFICATE" {
			continue
		}
		cert, err := x509.ParseCertificate(block.Bytes)
		if err != nil {
			return nil, fmt.Errorf("%s: %w", path, err)
		}
		certs = append(certs, cert)
	}
	if len(certs) == 0 {
		return nil, fmt.Errorf("%s: no certificate found", path)
	}
	return certs, nil
}

// checkFile checks the certificates in path without a network connection.
// When hosts is empty, the leaf host name is used. When hosts is not empty,
// each host is a name to check the leaf against.
func checkFile(c *checker, path string, hosts []string) ([]result, error) {
	certs, err := readCerts(path)
	if err != nil {
		return nil, err
	}
	if len(hosts) > 0 {
		results := make([]result, 0, len(hosts))
		for _, h := range hosts {
			results = append(results, c.evaluate(result{Host: h}, certs, h))
		}
		return results, nil
	}
	name, verifyHost := leafNames(certs[0])
	if name == "" {
		name = path
	}
	return []result{c.evaluate(result{Host: name}, certs, verifyHost)}, nil
}

// leafNames returns the name to show and the name to check the leaf against.
func leafNames(cert *x509.Certificate) (name, verifyHost string) {
	if len(cert.DNSNames) > 0 {
		return cert.DNSNames[0], cert.DNSNames[0]
	}
	if cert.Subject.CommonName != "" {
		return cert.Subject.CommonName, cert.Subject.CommonName
	}
	return "", ""
}
