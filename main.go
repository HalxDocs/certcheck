// certcheck checks when TLS certificates expire.
//
// It connects to each host, reads the certificate expiry date, and reports
// how many days are left. Exit code is 1 if any certificate is expired, is
// below the -days limit, or could not be checked.
package main

import (
	"bufio"
	"crypto/tls"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"math"
	"net"
	"os"
	"strconv"
	"strings"
	"sync"
	"text/tabwriter"
	"time"
)

const version = "1.0.0"

type result struct {
	Host     string `json:"host"`
	Port     string `json:"port,omitempty"`
	DaysLeft *int   `json:"days_left,omitempty"`
	NotAfter string `json:"not_after,omitempty"`
	Status   string `json:"status"`
	Error    string `json:"error,omitempty"`
}

type job struct {
	index            int
	host, port, addr string
}

func main() {
	defaultPort := flag.String("port", "443", "port to use when the host has none")
	warnDays := flag.Int("days", 30, "warn when a certificate has this many days left or fewer")
	timeout := flag.Duration("timeout", 10*time.Second, "dial timeout per host")
	workers := flag.Int("workers", 8, "number of hosts to check at the same time")
	asJSON := flag.Bool("json", false, "print results as JSON")
	showVersion := flag.Bool("version", false, "print version and exit")
	flag.Usage = usage
	flag.Parse()

	if *showVersion {
		fmt.Println("certcheck", version)
		return
	}

	targets := flag.Args()
	if len(targets) == 0 {
		targets = readStdin()
	}
	if len(targets) == 0 {
		usage()
		os.Exit(2)
	}

	results := checkAll(targets, *defaultPort, *timeout, *workers, *warnDays)

	if *asJSON {
		enc := json.NewEncoder(os.Stdout)
		enc.SetIndent("", "  ")
		if err := enc.Encode(results); err != nil {
			fmt.Fprintln(os.Stderr, "certcheck:", err)
			os.Exit(2)
		}
	} else {
		printTable(results)
	}

	for _, r := range results {
		if r.Status != "OK" {
			os.Exit(1)
		}
	}
}

func usage() {
	fmt.Fprintf(os.Stderr, `certcheck %s - check TLS certificate expiry

Usage:
  certcheck [flags] host[:port] ...

Examples:
  certcheck example.com
  certcheck -days 14 example.com:8443 github.com
  printf 'example.com\ngithub.com\n' | certcheck -json
  certcheck -days 0 expired.example

Flags:
`, version)
	flag.PrintDefaults()
}

func readStdin() []string {
	fi, err := os.Stdin.Stat()
	if err != nil || fi.Mode()&os.ModeCharDevice != 0 {
		return nil
	}
	var targets []string
	sc := bufio.NewScanner(os.Stdin)
	for sc.Scan() {
		line := strings.TrimSpace(sc.Text())
		if line == "" || strings.HasPrefix(line, "#") {
			continue
		}
		targets = append(targets, line)
	}
	return targets
}

func checkAll(targets []string, defaultPort string, timeout time.Duration, workers, warnDays int) []result {
	results := make([]result, len(targets))
	if workers < 1 {
		workers = 1
	}
	if workers > len(targets) {
		workers = len(targets)
	}

	jobs := make(chan job)
	var wg sync.WaitGroup
	for i := 0; i < workers; i++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			for j := range jobs {
				results[j.index] = checkHost(j.host, j.port, j.addr, timeout, warnDays)
			}
		}()
	}

	for i, raw := range targets {
		host, port, addr, err := normalize(raw, defaultPort)
		if err != nil {
			results[i] = result{Host: raw, Status: "ERROR", Error: err.Error()}
			continue
		}
		jobs <- job{index: i, host: host, port: port, addr: addr}
	}
	close(jobs)
	wg.Wait()
	return results
}

func checkHost(host, port, addr string, timeout time.Duration, warnDays int) result {
	r := result{Host: host, Port: port}

	// Only the expiry date is checked, not trust or hostname. Therefore we
	// accept any certificate and read its NotAfter field.
	//nolint:gosec
	cfg := &tls.Config{ServerName: host, InsecureSkipVerify: true}
	dialer := &net.Dialer{Timeout: timeout}
	conn, err := tls.DialWithDialer(dialer, "tcp", addr, cfg)
	if err != nil {
		r.Status = "ERROR"
		r.Error = err.Error()
		return r
	}
	defer conn.Close()

	certs := conn.ConnectionState().PeerCertificates
	if len(certs) == 0 {
		r.Status = "ERROR"
		r.Error = "server sent no certificate"
		return r
	}
	notAfter := certs[0].NotAfter
	days := daysLeft(notAfter, time.Now())
	r.DaysLeft = &days
	r.NotAfter = notAfter.UTC().Format(time.RFC3339)

	switch {
	case days <= 0:
		r.Status = "EXPIRED"
	case days <= warnDays:
		r.Status = "WARN"
	default:
		r.Status = "OK"
	}
	return r
}

func daysLeft(notAfter, now time.Time) int {
	return int(math.Floor(notAfter.Sub(now).Hours() / 24))
}

// normalize turns user input like "https://example.com/path", "example.com:8443"
// or "::1" into a host, a port and a dial address.
func normalize(raw, defaultPort string) (host, port, addr string, err error) {
	s := strings.TrimSpace(raw)
	if s == "" {
		return "", "", "", errors.New("empty host")
	}
	if i := strings.Index(s, "://"); i >= 0 {
		s = s[i+3:]
	}
	if i := strings.IndexAny(s, "/?#"); i >= 0 {
		s = s[:i]
	}
	if s == "" {
		return "", "", "", fmt.Errorf("missing host in %q", raw)
	}

	if h, p, splitErr := net.SplitHostPort(s); splitErr == nil {
		if h == "" {
			return "", "", "", fmt.Errorf("missing host in %q", raw)
		}
		if p == "" {
			p = defaultPort
		}
		return h, p, net.JoinHostPort(h, p), nil
	}

	// No port. This also covers a bare IPv6 address such as "::1".
	return s, defaultPort, net.JoinHostPort(s, defaultPort), nil
}

func printTable(results []result) {
	w := tabwriter.NewWriter(os.Stdout, 0, 4, 2, ' ', 0)
	fmt.Fprintln(w, "HOST\tDAYS\tEXPIRES\tSTATUS")
	for _, r := range results {
		name := r.Host
		if r.Port != "" {
			name = net.JoinHostPort(r.Host, r.Port)
		}
		days := "-"
		if r.DaysLeft != nil {
			days = strconv.Itoa(*r.DaysLeft)
		}
		expires := "-"
		if r.NotAfter != "" {
			expires = r.NotAfter
		}
		status := r.Status
		if r.Error != "" {
			status += ": " + r.Error
		}
		fmt.Fprintf(w, "%s\t%s\t%s\t%s\n", name, days, expires, status)
	}
	w.Flush()
}
