package middleware

import (
	"fmt"
	"net"
	"net/http"
	"net/netip"
	"strings"

	"backend/internal/platform/httpx"
)

// ClientIP resolves the real client address and stores it for
// httpx.ClientIP. X-Forwarded-For is honoured only when the TCP peer is a
// configured proxy, and is walked right to left: each trusted hop vouches
// for the address to its left, and the first untrusted address is the
// client. Entries a client prepends itself are therefore never used.
// A malformed entry stops the walk at the last trusted hop.
func ClientIP(trusted []string) (func(http.Handler) http.Handler, error) {
	prefixes := make([]netip.Prefix, 0, len(trusted))
	for _, s := range trusted {
		s = strings.TrimSpace(s)
		if p, err := netip.ParsePrefix(s); err == nil {
			prefixes = append(prefixes, p.Masked())
			continue
		}
		a, err := netip.ParseAddr(s)
		if err != nil {
			return nil, fmt.Errorf("middleware: trusted proxy %q is not an IP or CIDR", s)
		}
		a = a.Unmap()
		prefixes = append(prefixes, netip.PrefixFrom(a, a.BitLen()))
	}
	isTrusted := func(a netip.Addr) bool {
		for _, p := range prefixes {
			if p.Contains(a) {
				return true
			}
		}
		return false
	}

	return func(next http.Handler) http.Handler {
		return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			ip := peerAddr(r.RemoteAddr)
			if ip.IsValid() && len(prefixes) > 0 && isTrusted(ip) {
				ip = walkForwarded(ip, r.Header.Values("X-Forwarded-For"), isTrusted)
			}
			if ip.IsValid() {
				r = r.WithContext(httpx.WithClientIP(r.Context(), ip))
			}
			next.ServeHTTP(w, r)
		})
	}, nil
}

func walkForwarded(peer netip.Addr, headers []string, isTrusted func(netip.Addr) bool) netip.Addr {
	var hops []string
	for _, h := range headers {
		hops = append(hops, strings.Split(h, ",")...)
	}
	client := peer
	for i := len(hops) - 1; i >= 0; i-- {
		a, err := netip.ParseAddr(strings.TrimSpace(hops[i]))
		if err != nil {
			return client
		}
		client = a.Unmap().WithZone("")
		if !isTrusted(client) {
			return client
		}
	}
	return client
}

func peerAddr(remote string) netip.Addr {
	host, _, err := net.SplitHostPort(remote)
	if err != nil {
		host = remote
	}
	a, err := netip.ParseAddr(host)
	if err != nil {
		return netip.Addr{}
	}
	return a.Unmap().WithZone("")
}
