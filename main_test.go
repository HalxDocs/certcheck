package main

import (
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
