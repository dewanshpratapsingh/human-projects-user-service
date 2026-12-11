package httpx

import (
	"context"
	"net"
	"net/http"
	"net/netip"
)

type clientIPKey struct{}

// WithClientIP stores the resolved client address (set by the trusted-proxy
// middleware in Stage 11).
func WithClientIP(ctx context.Context, ip netip.Addr) context.Context {
	return context.WithValue(ctx, clientIPKey{}, ip)
}

// ClientIP returns the client address resolved by middleware, falling back
// to the TCP peer. X-Forwarded-For is never read here: only the proxy
// middleware may trust it, and only from configured proxies.
func ClientIP(r *http.Request) netip.Addr {
	if ip, ok := r.Context().Value(clientIPKey{}).(netip.Addr); ok && ip.IsValid() {
		return ip
	}
	host, _, err := net.SplitHostPort(r.RemoteAddr)
	if err != nil {
		host = r.RemoteAddr
	}
	ip, err := netip.ParseAddr(host)
	if err != nil {
		return netip.Addr{}
	}
	return ip.Unmap()
}

// ClientIPFromContext returns the address stored by the client-IP
// middleware, or the zero Addr.
func ClientIPFromContext(ctx context.Context) netip.Addr {
	ip, _ := ctx.Value(clientIPKey{}).(netip.Addr)
	return ip
}
