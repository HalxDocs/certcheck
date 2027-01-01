package main

import (
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
)

func TestNeedsAlert(t *testing.T) {
	cases := []struct {
		status string
		want   bool
	}{
		{statusOK, false},
		{statusError, false},
		{statusWarn, true},
		{statusExpired, true},
		{statusNotYet, true},
		{statusWeak, true},
		{statusInvalid, true},
	}
	for _, tc := range cases {
		got := needsAlert([]result{{Host: "example.com", Status: tc.status}})
		if got != tc.want {
			t.Errorf("needsAlert(%q) = %v; want %v", tc.status, got, tc.want)
		}
	}
}

func TestAlertText(t *testing.T) {
	days := 12
	results := []result{
		{Host: "example.com", Port: "443", DaysLeft: &days, Status: statusWarn},
		{Host: "github.com", Port: "443", Status: statusOK},
		{Host: "old.example.com", Port: "443", Status: statusExpired},
	}
	got := alertText(results)
	if !strings.Contains(got, "2 host(s) need attention") {
		t.Errorf("alertText = %q; want count of 2", got)
	}
	if !strings.Contains(got, "WARN example.com:443 (12 days left)") {
		t.Errorf("alertText = %q; want WARN line", got)
	}
	if !strings.Contains(got, "EXPIRED old.example.com:443") {
		t.Errorf("alertText = %q; want EXPIRED line", got)
	}
	if strings.Contains(got, "github.com") {
		t.Errorf("alertText = %q; want no OK host", got)
	}
}

func TestSendWebhook(t *testing.T) {
	var gotMethod, gotType string
	var gotBody webhookPayload
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		gotMethod = r.Method
		gotType = r.Header.Get("Content-Type")
		if err := json.NewDecoder(r.Body).Decode(&gotBody); err != nil {
			t.Errorf("decode body: %v", err)
		}
		w.WriteHeader(http.StatusNoContent)
	}))
	defer srv.Close()

	days := 5
	results := []result{{Host: "example.com", Port: "443", DaysLeft: &days, Status: statusWarn}}
	if err := sendWebhook(srv.URL, results, srv.Client()); err != nil {
		t.Fatalf("sendWebhook error: %v", err)
	}
	if gotMethod != http.MethodPost {
		t.Errorf("method = %q; want POST", gotMethod)
	}
	if gotType != "application/json" {
		t.Errorf("Content-Type = %q; want application/json", gotType)
	}
	if !strings.Contains(gotBody.Text, "WARN example.com:443") {
		t.Errorf("text = %q; want WARN line", gotBody.Text)
	}
	if len(gotBody.Results) != 1 || gotBody.Results[0].Status != statusWarn {
		t.Errorf("results = %+v; want one WARN result", gotBody.Results)
	}
}

func TestSendWebhookErrorStatus(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(http.StatusInternalServerError)
	}))
	defer srv.Close()

	err := sendWebhook(srv.URL, []result{{Host: "example.com", Status: statusExpired}}, srv.Client())
	if err == nil {
		t.Fatal("sendWebhook on 500; want error")
	}
	if !strings.Contains(err.Error(), "500") {
		t.Errorf("error = %q; want status 500", err)
	}
}
