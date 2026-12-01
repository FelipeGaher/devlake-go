package webpush

import (
	"context"
	"crypto/ecdh"
	"crypto/rand"
	"encoding/base64"
	"io"
	"net/http"
	"os"
	"strings"
	"sync"
	"testing"

	wp "github.com/SherClockHolmes/webpush-go"

	"github.com/FelipeGaher/devlake-go/accesslog"
)

func TestEndpointHost(t *testing.T) {
	tests := []struct {
		name     string
		endpoint string
		want     string
	}{
		{
			name:     "fcm-style endpoint",
			endpoint: "https://fcm.googleapis.com/fcm/send/abc123devicetoken",
			want:     "fcm.googleapis.com",
		},
		{
			name:     "mozilla autopush-style endpoint",
			endpoint: "https://updates.push.services.mozilla.com/wpush/v2/xyz789subscriptionid",
			want:     "updates.push.services.mozilla.com",
		},
		{
			name:     "invalid url",
			endpoint: "://not a url",
			want:     "",
		},
		{
			name:     "empty string",
			endpoint: "",
			want:     "",
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			if got := EndpointHost(tt.endpoint); got != tt.want {
				t.Errorf("EndpointHost(%q) = %q, want %q", tt.endpoint, got, tt.want)
			}
		})
	}
}

func TestIsGone(t *testing.T) {
	for status, want := range map[int]bool{201: false, 400: false, 404: true, 410: true, 429: false} {
		if got := IsGone(status); got != want {
			t.Errorf("IsGone(%d) = %v, want %v", status, got, want)
		}
	}
}

func TestVAPIDConfigEnabled(t *testing.T) {
	if (VAPIDConfig{PublicKey: "a", PrivateKey: "b"}).Enabled() {
		t.Error("missing subject should be disabled")
	}
	if !(VAPIDConfig{PublicKey: "a", PrivateKey: "b", Subject: "mailto:x@y.z"}).Enabled() {
		t.Error("complete config should be enabled")
	}
}

func TestAllowedEndpoint(t *testing.T) {
	tests := []struct {
		endpoint string
		want     bool
	}{
		{"https://fcm.googleapis.com/fcm/send/abc123", true},
		{"https://FCM.googleapis.com/fcm/send/abc123", true},
		{"https://fcm.googleapis.com:443/fcm/send/abc123", true},
		{"https://updates.push.services.mozilla.com/wpush/v2/xyz", true},
		{"https://web.push.apple.com/QGx1", true},
		{"https://wns2-par02p.notify.windows.com/w/?token=x", true},

		{"http://fcm.googleapis.com/fcm/send/abc123", false},        // not https
		{"https://fcm.googleapis.com:8443/fcm/send/abc", false},     // non-default port
		{"https://user:pw@fcm.googleapis.com/fcm/send/a", false},    // credentials
		{"https://fcm.googleapis.com.evil.example/fcm/send", false}, // look-alike
		{"https://evilfcm.googleapis.com/fcm/send", false},          // not exact
		{"https://storage.googleapis.com/bucket/x", false},          // other Google API
		{"https://push.apple.com/x", false},                         // bare suffix
		{"https://evil.example/push.apple.com", false},
		{"https://169.254.169.254/latest/meta-data/", false},
		{"https://127.0.0.1/x", false},
		{"https://[::1]/x", false},
		{"https://localhost/x", false},
		{"https://keycloak:8443/admin", false},
		{"https:fcm.googleapis.com", false}, // opaque
		{"", false},
		{"not a url", false},
	}
	for _, tt := range tests {
		if got := AllowedEndpoint(tt.endpoint); got != tt.want {
			t.Errorf("AllowedEndpoint(%q) = %v, want %v", tt.endpoint, got, tt.want)
		}
	}
}

// fakeClient records every request instead of sending it.
type fakeClient struct {
	mu   sync.Mutex
	urls []string
}

func (f *fakeClient) Do(r *http.Request) (*http.Response, error) {
	f.mu.Lock()
	f.urls = append(f.urls, r.URL.String())
	f.mu.Unlock()
	return &http.Response{StatusCode: http.StatusCreated, Body: io.NopCloser(strings.NewReader(""))}, nil
}

func testSubscription(t *testing.T, endpoint string) Subscription {
	t.Helper()
	key, err := ecdh.P256().GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	auth := make([]byte, 16)
	_, _ = rand.Read(auth)
	enc := base64.RawURLEncoding
	return Subscription{Endpoint: endpoint, P256dh: enc.EncodeToString(key.PublicKey().Bytes()), Auth: enc.EncodeToString(auth)}
}

func TestSendSkipsDisallowedEndpoints(t *testing.T) {
	fake := &fakeClient{}
	orig := httpClient
	httpClient = fake
	t.Cleanup(func() { httpClient = orig })
	accesslog.SetOutput(io.Discard)
	t.Cleanup(func() { accesslog.SetOutput(os.Stdout) })

	priv, pub, err := wp.GenerateVAPIDKeys()
	if err != nil {
		t.Fatal(err)
	}
	vapid := VAPIDConfig{PublicKey: pub, PrivateKey: priv, Subject: "mailto:ops@example.com"}

	good := "https://fcm.googleapis.com/fcm/send/abc123"
	subs := []Subscription{
		testSubscription(t, "http://169.254.169.254/latest/meta-data/"),
		testSubscription(t, good),
		testSubscription(t, "https://internal-service:8080/hook"),
	}
	gone := 0
	Send(context.Background(), vapid, 7, subs, []byte(`{"title":"hi"}`), func(context.Context, string) error {
		gone++
		return nil
	})

	if len(fake.urls) != 1 || fake.urls[0] != good {
		t.Fatalf("contacted %v, want only %s", fake.urls, good)
	}
	if gone != 0 {
		t.Errorf("onGone called %d times, want 0", gone)
	}
}

func TestHTTPClientDoesNotFollowRedirects(t *testing.T) {
	c, ok := httpClient.(*http.Client)
	if !ok {
		t.Fatalf("httpClient is %T, want *http.Client", httpClient)
	}
	if c.Timeout != SendTimeout {
		t.Errorf("Timeout = %v, want %v", c.Timeout, SendTimeout)
	}
	if c.CheckRedirect == nil || c.CheckRedirect(nil, nil) != http.ErrUseLastResponse {
		t.Error("CheckRedirect must return http.ErrUseLastResponse")
	}
}
