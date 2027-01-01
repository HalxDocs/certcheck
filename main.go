// certcheck checks when TLS certificates expire.
//
// It connects to each host, reads the certificate chain, and reports how many
// days are left on the certificate that expires first. Exit code is 1 if any
// certificate is expired, is not valid yet, is below the -days limit, is not
// valid, or could not be checked.
package main

import (
	"bufio"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"io"
	"net"
	"os"
	"strconv"
	"strings"
	"sync"
	"text/tabwriter"
	"time"
)

const version = "1.1.0"

type job struct {
	index            int
	host, port, addr string
}

func main() {
	defaultPort := flag.String("port", "443", "port to use when the host has none")
	warnDays := flag.Int("days", 30, "warn when a certificate has this many days left or fewer")
	timeout := flag.Duration("timeout", 10*time.Second, "dial timeout per host")
	workers := flag.Int("workers", 8, "number of hosts to check at the same time")
	verify := flag.Bool("verify", false, "also check that the certificate is trusted and matches the host")
	file := flag.String("file", "", "read hosts from this file, one per line")
	certFile := flag.String("cert", "", "check certificates in this PEM file, without a network connection")
	asJSON := flag.Bool("json", false, "print results as JSON")
	webhook := flag.String("webhook", "", "POST an alert to this URL when a host is WARN, EXPIRED, NOT_YET_VALID, WEAK or INVALID")
	showVersion := flag.Bool("version", false, "print version and exit")
	flag.Usage = usage
	flag.Parse()

	if *showVersion {
		fmt.Println("certcheck", version)
		return
	}

	var c *checker
	var results []result
	if *certFile != "" {
		if *file != "" {
			fmt.Fprintln(os.Stderr, "certcheck: -cert cannot be used with -file")
			os.Exit(2)
		}
		c = newChecker(*timeout, *warnDays, *verify)
		var err error
		results, err = checkFile(c, *certFile, flag.Args())
		if err != nil {
			fmt.Fprintln(os.Stderr, "certcheck:", err)
			os.Exit(2)
		}
	} else {
		targets := flag.Args()
		if *file != "" {
			fromFile, err := readFile(*file)
			if err != nil {
				fmt.Fprintln(os.Stderr, "certcheck:", err)
				os.Exit(2)
			}
			targets = append(targets, fromFile...)
		}
		if len(targets) == 0 {
			targets = readStdin()
		}
		if len(targets) == 0 {
			usage()
			os.Exit(2)
		}

		c = newChecker(*timeout, *warnDays, *verify)
		results = checkAll(targets, c, *defaultPort, *workers)
	}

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

	if *webhook != "" && needsAlert(results) {
		if err := sendWebhook(*webhook, results, nil); err != nil {
			fmt.Fprintln(os.Stderr, "certcheck: webhook:", err)
			os.Exit(2)
		}
	}

	for _, r := range results {
		if r.Status != statusOK {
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
  certcheck -verify example.com
  certcheck -file hosts.txt
  certcheck -cert server.pem
  certcheck -cert server.pem -verify example.com
  certcheck -file hosts.txt -webhook https://hooks.example.com/certcheck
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
	targets, _ := parseHosts(os.Stdin)
	return targets
}

func readFile(path string) ([]string, error) {
	f, err := os.Open(path)
	if err != nil {
		return nil, err
	}
	defer f.Close()
	targets, err := parseHosts(f)
	if err != nil {
		return nil, fmt.Errorf("read %s: %w", path, err)
	}
	return targets, nil
}

// parseHosts reads one host per line. Blank lines and lines that start with
// # are ignored.
func parseHosts(r io.Reader) ([]string, error) {
	var targets []string
	sc := bufio.NewScanner(r)
	for sc.Scan() {
		line := strings.TrimSpace(sc.Text())
		if line == "" || strings.HasPrefix(line, "#") {
			continue
		}
		targets = append(targets, line)
	}
	return targets, sc.Err()
}

func checkAll(targets []string, c *checker, defaultPort string, workers int) []result {
	results := make([]result, len(targets))
	if len(targets) == 0 {
		return results
	}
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
				results[j.index] = c.check(j.host, j.port, j.addr)
			}
		}()
	}

	for i, raw := range targets {
		host, port, addr, err := normalize(raw, defaultPort)
		if err != nil {
			results[i] = result{
				Host:      raw,
				Status:    statusError,
				ErrorKind: string(kindInput),
				Error:     err.Error(),
			}
			continue
		}
		jobs <- job{index: i, host: host, port: port, addr: addr}
	}
	close(jobs)
	wg.Wait()
	return results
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
		if len(r.Weak) > 0 {
			status += ": " + strings.Join(r.Weak, "; ")
		}
		fmt.Fprintf(w, "%s\t%s\t%s\t%s\n", name, days, expires, status)
	}
	w.Flush()
}
