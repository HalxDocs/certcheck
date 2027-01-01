package main

import (
	"os"
	"path/filepath"
	"reflect"
	"strings"
	"testing"
	"time"
)

func TestNormalize(t *testing.T) {
	cases := []struct {
		in, def          string
		host, port, addr string
		wantErr          bool
	}{
		{"example.com", "443", "example.com", "443", "example.com:443", false},
		{"https://example.com/path?x=1", "443", "example.com", "443", "example.com:443", false},
		{"example.com:8443", "443", "example.com", "8443", "example.com:8443", false},
		{"example.com:", "443", "example.com", "443", "example.com:443", false},
		{"  http://example.com/  ", "443", "example.com", "443", "example.com:443", false},
		{"::1", "443", "::1", "443", "[::1]:443", false},
		{"[::1]:8443", "443", "::1", "8443", "[::1]:8443", false},
		{"", "443", "", "", "", true},
		{"   ", "443", "", "", "", true},
		{"/path", "443", "", "", "", true},
		{"https://", "443", "", "", "", true},
	}
	for _, c := range cases {
		host, port, addr, err := normalize(c.in, c.def)
		if c.wantErr {
			if err == nil {
				t.Errorf("normalize(%q) = %q, %q, %q; want error", c.in, host, port, addr)
			}
			continue
		}
		if err != nil {
			t.Errorf("normalize(%q) error: %v", c.in, err)
			continue
		}
		if host != c.host || port != c.port || addr != c.addr {
			t.Errorf("normalize(%q) = %q, %q, %q; want %q, %q, %q",
				c.in, host, port, addr, c.host, c.port, c.addr)
		}
	}
}

func TestParseHosts(t *testing.T) {
	in := "# comment\nexample.com\n\n  github.com:8443  \n# another\n\t\nexample.com:443\n"
	got, err := parseHosts(strings.NewReader(in))
	if err != nil {
		t.Fatalf("parseHosts error: %v", err)
	}
	want := []string{"example.com", "github.com:8443", "example.com:443"}
	if !reflect.DeepEqual(got, want) {
		t.Errorf("parseHosts = %q; want %q", got, want)
	}
}

func TestReadFile(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, "hosts.txt")
	if err := os.WriteFile(path, []byte("example.com\n# skip\ngithub.com:443\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	got, err := readFile(path)
	if err != nil {
		t.Fatalf("readFile error: %v", err)
	}
	want := []string{"example.com", "github.com:443"}
	if !reflect.DeepEqual(got, want) {
		t.Errorf("readFile = %q; want %q", got, want)
	}
}

func TestReadFileMissing(t *testing.T) {
	_, err := readFile(filepath.Join(t.TempDir(), "missing.txt"))
	if err == nil {
		t.Error("readFile on a missing file; want error")
	}
}

func TestDaysLeft(t *testing.T) {
	now := time.Date(2027, 1, 1, 0, 0, 0, 0, time.UTC)
	cases := []struct {
		notAfter time.Time
		want     int
	}{
		{now.Add(48 * time.Hour), 2},
		{now.Add(23 * time.Hour), 0},
		{now.Add(-1 * time.Hour), -1},
		{now.Add(-48 * time.Hour), -2},
	}
	for _, c := range cases {
		if got := daysLeft(c.notAfter, now); got != c.want {
			t.Errorf("daysLeft(%v) = %d; want %d", c.notAfter, got, c.want)
		}
	}
}
