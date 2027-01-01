package main

import (
	"crypto/rsa"
	"crypto/x509"
	"fmt"
)

const minRSABits = 2048

// weakFindings lists weak keys and signature hashes in the chain. An empty
// slice means the chain uses only strong settings.
func weakFindings(certs []*x509.Certificate) []string {
	var out []string
	for i, cert := range certs {
		who := "certificate"
		if i == 0 {
			who = "leaf"
		} else {
			who = fmt.Sprintf("chain certificate %d", i)
		}
		if pub, ok := cert.PublicKey.(*rsa.PublicKey); ok {
			if bits := pub.N.BitLen(); bits < minRSABits {
				out = append(out, fmt.Sprintf("%s: RSA key is %d bits (less than %d)", who, bits, minRSABits))
			}
		}
		if name := weakSignature(cert.SignatureAlgorithm); name != "" {
			out = append(out, fmt.Sprintf("%s: weak signature hash %s", who, name))
		}
	}
	return out
}

// weakSignature returns the name of a weak signature hash, or "" when the
// algorithm is strong.
func weakSignature(alg x509.SignatureAlgorithm) string {
	switch alg {
	case x509.MD2WithRSA:
		return "MD2"
	case x509.MD5WithRSA:
		return "MD5"
	case x509.SHA1WithRSA, x509.ECDSAWithSHA1, x509.DSAWithSHA1:
		return "SHA-1"
	}
	return ""
}
