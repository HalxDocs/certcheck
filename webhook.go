package main

import (
	"bytes"
	"encoding/json"
	"fmt"
	"io"
	"net"
	"net/http"
	"strings"
	"time"
)

// webhookPayload is the JSON body sent to the -webhook URL. The text field is
// a short plain message. Results holds the full results for scripts.
type webhookPayload struct {
	Text    string   `json:"text"`
	Results []result `json:"results"`
}

// needsAlert reports whether any result should trigger a webhook alert.
func needsAlert(results []result) bool {
	for _, r := range results {
		switch r.Status {
		case statusWarn, statusExpired, statusNotYet, statusWeak, statusInvalid:
			return true
		}
	}
	return false
}

func alertText(results []result) string {
	var b strings.Builder
	count := 0
	var lines []string
	for _, r := range results {
		switch r.Status {
		case statusWarn, statusExpired, statusNotYet, statusWeak, statusInvalid:
		default:
			continue
		}
		count++
		name := r.Host
		if r.Port != "" {
			name = net.JoinHostPort(r.Host, r.Port)
		}
		line := fmt.Sprintf("%s %s", r.Status, name)
		if r.DaysLeft != nil {
			line += fmt.Sprintf(" (%d days left)", *r.DaysLeft)
		}
		if r.Error != "" {
			line += ": " + r.Error
		}
		lines = append(lines, line)
	}
	fmt.Fprintf(&b, "certcheck: %d host(s) need attention", count)
	for _, line := range lines {
		b.WriteString("\n" + line)
	}
	return b.String()
}

// sendWebhook sends the alert to url with an HTTP POST and a JSON body.
func sendWebhook(url string, results []result, client *http.Client) error {
	if client == nil {
		client = &http.Client{Timeout: 10 * time.Second}
	}
	body, err := json.Marshal(webhookPayload{Text: alertText(results), Results: results})
	if err != nil {
		return err
	}
	req, err := http.NewRequest(http.MethodPost, url, bytes.NewReader(body))
	if err != nil {
		return err
	}
	req.Header.Set("Content-Type", "application/json")
	resp, err := client.Do(req)
	if err != nil {
		return err
	}
	defer resp.Body.Close()
	_, _ = io.Copy(io.Discard, io.LimitReader(resp.Body, 4096))
	if resp.StatusCode < 200 || resp.StatusCode >= 300 {
		return fmt.Errorf("webhook returned %s", resp.Status)
	}
	return nil
}
