package httpx

import (
	"bytes"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"os"
	"testing"

	"github.com/FelipeGaher/devlake-go/accesslog"
)

func TestRemoteIP(t *testing.T) {
	for remote, want := range map[string]string{
		"192.0.2.7:443":     "192.0.2.7",
		"[2001:db8::1]:443": "2001:db8::1",
		"192.0.2.7":         "192.0.2.7",
		"2001:db8::1":       "2001:db8::1",
	} {
		r := httptest.NewRequest(http.MethodGet, "/", nil)
		r.RemoteAddr = remote
		if got := RemoteIP(r); got != want {
			t.Errorf("RemoteIP(%q) = %q, want %q", remote, got, want)
		}
	}
}

func TestTrustedRealIP(t *testing.T) {
	mw, err := TrustedRealIP([]string{"10.0.0.0/8"})
	if err != nil {
		t.Fatal(err)
	}
	tests := []struct {
		name, remote, xff, want string
	}{
		{"direct client can't spoof", "203.0.113.9:5000", "198.51.100.7", "203.0.113.9:5000"},
		{"direct client can't claim a trusted hop", "203.0.113.9:5000", "198.51.100.7, 10.0.0.2", "203.0.113.9:5000"},
		{"trusted proxy names the client", "10.0.0.1:5000", "6.6.6.6, 198.51.100.7", "198.51.100.7"},
		{"trusted proxy, no header keeps peer", "10.0.0.1:5000", "", "10.0.0.1:5000"},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			var got string
			h := mw(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) { got = r.RemoteAddr }))
			r := httptest.NewRequest(http.MethodGet, "/", nil)
			r.RemoteAddr = tt.remote
			if tt.xff != "" {
				r.Header.Set("X-Forwarded-For", tt.xff)
			}
			h.ServeHTTP(httptest.NewRecorder(), r)
			if got != tt.want {
				t.Errorf("RemoteAddr = %q, want %q", got, tt.want)
			}
			if r.RemoteAddr != tt.remote {
				t.Errorf("caller's request was mutated: %q", r.RemoteAddr)
			}
		})
	}
	if _, err := TrustedRealIP([]string{"not-a-cidr"}); err == nil {
		t.Error("invalid CIDR: want error")
	}
}

func TestIPv6Prefix64(t *testing.T) {
	key := IPv6Prefix64(RemoteIP)
	for remote, want := range map[string]string{
		"192.0.2.7:443":                 "192.0.2.7",
		"[::ffff:192.0.2.7]:443":        "192.0.2.7",
		"[2001:db8:1:2:aaaa::1]:443":    "2001:db8:1:2::/64",
		"[2001:db8:1:2:ffff:ffff::9]:1": "2001:db8:1:2::/64",
		"[fe80::1%eth0]:443":            "fe80::/64",
		"garbage":                       "garbage",
	} {
		r := httptest.NewRequest(http.MethodGet, "/", nil)
		r.RemoteAddr = remote
		if got := key(r); got != want {
			t.Errorf("IPv6Prefix64(%q) = %q, want %q", remote, got, want)
		}
	}
}

func TestAccessLogWith(t *testing.T) {
	var buf bytes.Buffer
	accesslog.SetOutput(&buf)
	defer accesslog.SetOutput(os.Stdout)

	realIP, err := TrustedRealIP([]string{"10.0.0.0/8"})
	if err != nil {
		t.Fatal(err)
	}
	h := realIP(AccessLogWith(RemoteIP)(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {})))
	r := httptest.NewRequest(http.MethodGet, "/x", nil)
	r.RemoteAddr = "203.0.113.9:5000" // direct, untrusted
	r.Header.Set("X-Forwarded-For", "198.51.100.7")
	h.ServeHTTP(httptest.NewRecorder(), r)

	var e accesslog.Entry
	if err := json.Unmarshal(buf.Bytes(), &e); err != nil {
		t.Fatalf("decode %q: %v", buf.String(), err)
	}
	if e.ClientIP != "203.0.113.9" {
		t.Errorf("client_ip = %q, want the direct peer 203.0.113.9", e.ClientIP)
	}
}
