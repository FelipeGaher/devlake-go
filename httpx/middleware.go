package httpx

import (
	"context"
	"net"
	"net/http"
	"strings"
	"time"

	chimw "github.com/go-chi/chi/v5/middleware"

	"github.com/FelipeGaher/devlake-go/accesslog"
	"github.com/FelipeGaher/devlake-go/ratelimit"
)

// ClientIP returns the caller's IP, trusting X-Forwarded-For from any peer:
// it takes the rightmost value, which is the address that connected to a
// reverse proxy that appends to the header (e.g. nginx's
// $proxy_add_x_forwarded_for); leading values are client-controlled and
// ignored. Falls back to X-Real-IP, then RemoteAddr.
//
// Only safe when the backend is reachable solely through that proxy: a
// client connecting directly can send any X-Forwarded-For it likes.
//
// Deprecated: a client that reaches the backend directly can pick this
// value. Use TrustedProxyClientIP, or mount TrustedRealIP and read RemoteIP.
func ClientIP(r *http.Request) string {
	if xff := r.Header.Get("X-Forwarded-For"); xff != "" {
		parts := strings.Split(xff, ",")
		if ip := strings.TrimSpace(parts[len(parts)-1]); ip != "" {
			return ip
		}
	}
	if xri := strings.TrimSpace(r.Header.Get("X-Real-IP")); xri != "" {
		return xri
	}
	host, _, err := net.SplitHostPort(r.RemoteAddr)
	if err != nil {
		return r.RemoteAddr
	}
	return host
}

// KeyedRateLimit limits requests by keyFn(r) using store. An empty key is not
// limited (e.g. an unauthenticated request reaching a per-user limiter).
// Responds 429 with Retry-After: 1.
func KeyedRateLimit(store *ratelimit.Store, keyFn func(*http.Request) string, ew ErrorWriter) func(http.Handler) http.Handler {
	ew = ew.OrDefault()
	return func(next http.Handler) http.Handler {
		return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			if key := keyFn(r); key != "" && !store.Allow(key) {
				w.Header().Set("Retry-After", "1")
				ew(w, http.StatusTooManyRequests, CodeRateLimited, "rate limit exceeded")
				return
			}
			next.ServeHTTP(w, r)
		})
	}
}

// IPRateLimit limits requests per ClientIP. Apply before authentication.
//
// Deprecated: ClientIP trusts X-Forwarded-For from any peer, so a client
// that reaches the backend directly can pick a fresh bucket per request. Use
// KeyedRateLimit with a trusted client IP, keyed per IPv6 /64:
//
//	ipOf, err := httpx.TrustedProxyClientIP(cfg.TrustedProxies)
//	r.Use(httpx.KeyedRateLimit(ratelimit.NewStore(50, 100), httpx.IPv6Prefix64(ipOf), nil))
func IPRateLimit(rps float64, burst int, ew ErrorWriter) func(http.Handler) http.Handler {
	return KeyedRateLimit(ratelimit.NewStore(rps, burst), ClientIP, ew)
}

// SecurityHeaders sets a safe-by-default header set for a JSON API.
func SecurityHeaders(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		h := w.Header()
		h.Set("X-Content-Type-Options", "nosniff")
		h.Set("X-Frame-Options", "DENY")
		h.Set("Referrer-Policy", "no-referrer")
		next.ServeHTTP(w, r)
	})
}

// DefaultCompressLevel is gzip level 5: most of the size reduction of the
// maximum level for a fraction of the CPU cost per response.
const DefaultCompressLevel = 5

// Compress gzip/deflate-encodes responses whose Content-Type is
// application/json (plus any extraTypes, e.g. "text/plain") when the client
// sends a matching Accept-Encoding; parameters such as "; charset=utf-8" are
// ignored when matching. Every other content type — file downloads, CSV,
// ZIP, images — passes through untouched, and so does any client that
// doesn't accept an encoding.
//
// JSON compresses well (often 5-10x on list endpoints), which matters most
// to mobile clients. Mount it inside AccessLog so the logged bytes_sent is
// the compressed size:
//
//	r.Use(httpx.AccessLog)
//	r.Use(httpx.Compress(httpx.DefaultCompressLevel))
func Compress(level int, extraTypes ...string) func(http.Handler) http.Handler {
	types := append([]string{"application/json"}, extraTypes...)
	return chimw.Compress(level, types...)
}

// DefaultMaxBodyBytes is a sensible request body cap for a JSON API.
const DefaultMaxBodyBytes = 1 << 20 // 1 MiB

// MaxBytes caps every request body at n bytes (reads past it fail).
func MaxBytes(n int64) func(http.Handler) http.Handler {
	return func(next http.Handler) http.Handler {
		return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			r.Body = http.MaxBytesReader(w, r.Body, n)
			next.ServeHTTP(w, r)
		})
	}
}

type logSlotKey struct{}

// SetLogUserID records the authenticated user id for the AccessLog line of
// the current request. Auth middleware calls it (authmw does so when
// configured with a LogUserID func). It is a no-op outside AccessLog.
//
// A slot is needed because AccessLog only holds the *outer* request: auth
// middleware mounted after it attaches the user to a derived request
// (r.WithContext), which AccessLog never sees.
func SetLogUserID(ctx context.Context, id int64) {
	if slot, ok := ctx.Value(logSlotKey{}).(*int64); ok {
		*slot = id
	}
}

// AccessLog writes one accesslog.Entry (type "incoming") per request, taking
// the client IP from ClientIP, which a client reaching the backend directly
// can choose. Prefer AccessLogWith(RemoteIP) behind TrustedRealIP.
func AccessLog(next http.Handler) http.Handler {
	return AccessLogWith(ClientIP)(next)
}

// AccessLogWith is AccessLog with the client IP taken from clientIP, e.g.
// RemoteIP after TrustedRealIP, or a func from TrustedProxyClientIP. Mount it
// early, right after chi's RequestID and TrustedRealIP, so it wraps every
// other layer; the user id comes from SetLogUserID.
func AccessLogWith(clientIP ClientIPFunc) func(http.Handler) http.Handler {
	return func(next http.Handler) http.Handler {
		return accessLog(next, clientIP)
	}
}

func accessLog(next http.Handler, clientIP ClientIPFunc) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		start := time.Now()
		var uid int64
		r = r.WithContext(context.WithValue(r.Context(), logSlotKey{}, &uid))
		ww := chimw.NewWrapResponseWriter(w, r.ProtoMajor)
		next.ServeHTTP(ww, r)
		accesslog.Write(accesslog.Entry{
			Type:       accesslog.TypeIncoming,
			Timestamp:  start.UTC().Format(accesslog.TimeFormat),
			ClientIP:   clientIP(r),
			HTTPMethod: r.Method,
			RequestURI: r.URL.RequestURI(),
			StatusCode: ww.Status(),
			BytesSent:  ww.BytesWritten(),
			DurationMs: float64(time.Since(start).Microseconds()) / 1000.0,
			UserID:     uid,
			UserAgent:  r.Header.Get("User-Agent"),
		})
	})
}
