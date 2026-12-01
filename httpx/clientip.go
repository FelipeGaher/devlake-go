package httpx

import (
	"fmt"
	"net"
	"net/http"
	"net/netip"
	"strings"
)

// ClientIPFunc extracts the caller's IP address from a request.
type ClientIPFunc func(*http.Request) string

// TrustedProxyClientIP returns a ClientIPFunc that only believes
// X-Forwarded-For when the direct peer (r.RemoteAddr) is one of the given
// trusted proxy networks (CIDRs such as "127.0.0.1/32" or "10.0.0.0/8"; a
// bare IP is treated as a single-host network). It then walks
// X-Forwarded-For right to left and returns the first address that is not
// itself a trusted proxy. A request that reaches the backend directly, not
// through a trusted proxy, is identified by RemoteAddr alone, so a client
// can't pick its own rate-limit bucket by sending a forged header.
//
// With no trusted proxies, the result is always RemoteAddr. Behind a
// reverse proxy that means every request shares the proxy's address, so
// configure the proxy's address here in any proxied deployment.
func TrustedProxyClientIP(trustedCIDRs []string) (ClientIPFunc, error) {
	var nets []netip.Prefix
	for _, raw := range trustedCIDRs {
		s := strings.TrimSpace(raw)
		if s == "" {
			continue
		}
		p, err := netip.ParsePrefix(s)
		if err != nil {
			addr, addrErr := netip.ParseAddr(s)
			if addrErr != nil {
				return nil, fmt.Errorf("httpx: invalid trusted proxy %q: %w", s, err)
			}
			p = netip.PrefixFrom(addr, addr.BitLen())
		}
		nets = append(nets, p.Masked())
	}
	trusted := func(ip string) bool {
		addr, err := netip.ParseAddr(ip)
		if err != nil {
			return false
		}
		addr = addr.Unmap()
		for _, n := range nets {
			if n.Contains(addr) {
				return true
			}
		}
		return false
	}

	return func(r *http.Request) string {
		peer, _, err := net.SplitHostPort(r.RemoteAddr)
		if err != nil {
			peer = r.RemoteAddr
		}
		if len(nets) == 0 || !trusted(peer) {
			return peer
		}
		if xff := r.Header.Get("X-Forwarded-For"); xff != "" {
			parts := strings.Split(xff, ",")
			for i := len(parts) - 1; i >= 0; i-- {
				ip := strings.TrimSpace(parts[i])
				if _, err := netip.ParseAddr(ip); err == nil && !trusted(ip) {
					return ip
				}
			}
		}
		return peer
	}, nil
}

// RemoteIP returns the IP part of r.RemoteAddr: the direct peer, or, behind
// TrustedRealIP, the client address a trusted proxy reported. Unlike
// ClientIP it never reads a request header itself, so a client can't choose
// its value.
func RemoteIP(r *http.Request) string {
	host, _, err := net.SplitHostPort(r.RemoteAddr)
	if err != nil {
		return r.RemoteAddr
	}
	return host
}

// TrustedRealIP returns middleware that sets r.RemoteAddr to the client
// address computed by TrustedProxyClientIP(trustedCIDRs): X-Forwarded-For is
// believed only when the direct peer is a trusted proxy. Mount it first, before
// AccessLogWith(RemoteIP) and any rate limiter keyed on RemoteIP, so
// everything downstream sees the real client.
//
// Unlike chi's middleware.RealIP, which believes X-Forwarded-For and
// X-Real-IP from anyone, a client connecting directly keeps its own address.
// When a proxy did name a client, RemoteAddr becomes that bare IP (no port),
// as with chi's RealIP; read it with RemoteIP.
func TrustedRealIP(trustedCIDRs []string) (func(http.Handler) http.Handler, error) {
	clientIP, err := TrustedProxyClientIP(trustedCIDRs)
	if err != nil {
		return nil, err
	}
	return func(next http.Handler) http.Handler {
		return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			// Rewrite only when a trusted proxy named someone else, keeping the
			// original host:port otherwise; work on a copy rather than mutating
			// the caller's request.
			if ip := clientIP(r); ip != RemoteIP(r) {
				r = r.WithContext(r.Context())
				r.RemoteAddr = ip
			}
			next.ServeHTTP(w, r)
		})
	}, nil
}

// IPv6Prefix64 wraps fn so that an IPv6 address becomes its /64 network
// (e.g. "2001:db8:1:2::/64"); IPv4 addresses and IPv4-mapped IPv6 addresses
// come back as plain IPv4, and anything unparseable is returned unchanged.
// Use it for rate-limit keys: a single subscriber usually controls a whole
// /64 (2^64 addresses), so keying on the full IPv6 address lets one client
// rotate through unlimited buckets.
func IPv6Prefix64(fn ClientIPFunc) ClientIPFunc {
	return func(r *http.Request) string {
		ip := fn(r)
		addr, err := netip.ParseAddr(ip)
		if err != nil {
			return ip
		}
		addr = addr.Unmap()
		if addr.Is4() {
			return addr.String()
		}
		p, err := addr.WithZone("").Prefix(64)
		if err != nil {
			return ip
		}
		return p.String()
	}
}
