package main

import (
	"context"
	"crypto/tls"
	"crypto/x509"
	"errors"
	"fmt"
	"io"
	"math"
	"net"
	"os"
	"strings"
	"syscall"
	"time"
)

const (
	statusOK      = "OK"
	statusWarn    = "WARN"
	statusExpired = "EXPIRED"
	statusNotYet  = "NOT_YET_VALID"
	statusWeak    = "WEAK"
	statusInvalid = "INVALID"
	statusError   = "ERROR"
)

// errorKind groups errors so scripts and people can tell them apart.
type errorKind string

const (
	kindInput   errorKind = "input"
	kindDNS     errorKind = "dns"
	kindTimeout errorKind = "timeout"
	kindRefused errorKind = "refused"
	kindTLS     errorKind = "tls"
	kindVerify  errorKind = "verify"
	kindOther   errorKind = "other"
)

// certInfo describes one certificate in the chain sent by the server.
type certInfo struct {
	Subject   string `json:"subject"`
	NotBefore string `json:"not_before"`
	NotAfter  string `json:"not_after"`
	DaysLeft  int    `json:"days_left"`
	IsLeaf    bool   `json:"is_leaf"`
}

type result struct {
	Host      string     `json:"host"`
	Port      string     `json:"port,omitempty"`
	DaysLeft  *int       `json:"days_left,omitempty"`
	NotAfter  string     `json:"not_after,omitempty"`
	Status    string     `json:"status"`
	ErrorKind string     `json:"error_kind,omitempty"`
	Error     string     `json:"error,omitempty"`
	Weak      []string   `json:"weak,omitempty"`
	Chain     []certInfo `json:"chain,omitempty"`
}

// checker holds the settings for one run. Tests replace now and roots to make
// results repeatable.
type checker struct {
	timeout  time.Duration
	warnDays int
	verify   bool
	roots    *x509.CertPool // nil means the system roots
	now      func() time.Time
}

func newChecker(timeout time.Duration, warnDays int, verify bool) *checker {
	return &checker{timeout: timeout, warnDays: warnDays, verify: verify, now: time.Now}
}

func (c *checker) nowTime() time.Time {
	if c.now != nil {
		return c.now()
	}
	return time.Now()
}

// check connects to addr and reports the expiry of the certificate in the
// chain that expires first.
func (c *checker) check(host, port, addr string) result {
	r := result{Host: host, Port: port}

	// The handshake accepts any certificate so that the expiry date can be
	// read even when the certificate is expired or not trusted. Trust and
	// hostname are checked separately when -verify is set.
	//nolint:gosec
	cfg := &tls.Config{ServerName: host, InsecureSkipVerify: true}
	dialer := &net.Dialer{Timeout: c.timeout}
	conn, err := tls.DialWithDialer(dialer, "tcp", addr, cfg)
	if err != nil {
		r.Status = statusError
		r.ErrorKind = string(classifyError(err))
		r.Error = err.Error()
		return r
	}
	defer conn.Close()

	certs := conn.ConnectionState().PeerCertificates
	if len(certs) == 0 {
		r.Status = statusError
		r.ErrorKind = string(kindTLS)
		r.Error = "server sent no certificate"
		return r
	}

	return c.evaluate(r, certs, host)
}

// evaluate fills in dates, status and optional trust checks for a certificate
// chain. The first certificate is the leaf. When -verify is set, verifyHost
// is the name to check the leaf against; an empty verifyHost skips the
// hostname check.
func (c *checker) evaluate(r result, certs []*x509.Certificate, verifyHost string) result {
	now := c.nowTime()
	worst := 0
	notYetValid := false
	for i, cert := range certs {
		if cert.NotBefore.After(now) {
			notYetValid = true
		}
		days := daysLeft(cert.NotAfter, now)
		r.Chain = append(r.Chain, certInfo{
			Subject:   cert.Subject.String(),
			NotBefore: cert.NotBefore.UTC().Format(time.RFC3339),
			NotAfter:  cert.NotAfter.UTC().Format(time.RFC3339),
			DaysLeft:  days,
			IsLeaf:    i == 0,
		})
		if i == 0 || days < worst {
			worst = days
			r.NotAfter = cert.NotAfter.UTC().Format(time.RFC3339)
		}
	}
	r.DaysLeft = &worst
	r.Weak = weakFindings(certs)

	switch {
	case worst <= 0:
		r.Status = statusExpired
		return r
	case notYetValid:
		r.Status = statusNotYet
		return r
	case len(r.Weak) > 0:
		r.Status = statusWeak
		return r
	case worst <= c.warnDays:
		r.Status = statusWarn
	default:
		r.Status = statusOK
	}

	if c.verify && verifyHost != "" {
		if err := c.verifyLeaf(certs, verifyHost, now); err != nil {
			r.Status = statusInvalid
			r.ErrorKind = string(kindVerify)
			r.Error = err.Error()
		}
	}
	return r
}

// verifyLeaf checks that the chain ends in a trusted root and that the leaf
// matches the host.
func (c *checker) verifyLeaf(certs []*x509.Certificate, host string, now time.Time) error {
	roots := c.roots
	if roots == nil {
		pool, err := x509.SystemCertPool()
		if err != nil {
			return fmt.Errorf("load system roots: %w", err)
		}
		roots = pool
	}
	intermediates := x509.NewCertPool()
	for _, cert := range certs[1:] {
		intermediates.AddCert(cert)
	}
	_, err := certs[0].Verify(x509.VerifyOptions{
		Roots:         roots,
		Intermediates: intermediates,
		DNSName:       host,
		CurrentTime:   now,
	})
	return err
}

func daysLeft(notAfter, now time.Time) int {
	return int(math.Floor(notAfter.Sub(now).Hours() / 24))
}

// classifyError maps a connection error to a short kind.
func classifyError(err error) errorKind {
	var dnsErr *net.DNSError
	if errors.As(err, &dnsErr) {
		if dnsErr.IsTimeout {
			return kindTimeout
		}
		return kindDNS
	}
	if errors.Is(err, context.DeadlineExceeded) || errors.Is(err, os.ErrDeadlineExceeded) {
		return kindTimeout
	}
	var netErr net.Error
	if errors.As(err, &netErr) && netErr.Timeout() {
		return kindTimeout
	}
	if errors.Is(err, syscall.ECONNREFUSED) {
		return kindRefused
	}
	var recordErr tls.RecordHeaderError
	if errors.As(err, &recordErr) {
		return kindTLS
	}
	if strings.Contains(err.Error(), "tls:") || errors.Is(err, io.EOF) || errors.Is(err, io.ErrUnexpectedEOF) {
		return kindTLS
	}
	return kindOther
}
