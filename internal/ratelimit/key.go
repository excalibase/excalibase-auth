package ratelimit

import (
	"crypto/sha256"
	"encoding/hex"
	"fmt"
	"github.com/excalibase/auth/internal/store"
	"net"
	"net/http"
	"strconv"
	"strings"
)

// ParseCIDRs parses a comma-separated list of CIDRs (bare IPs are accepted as
// /32 or /128). An empty string yields no trusted proxies, which is the safe
// default: X-Forwarded-For is then never consulted.
func ParseCIDRs(raw string) ([]*net.IPNet, error) {
	var nets []*net.IPNet
	for _, part := range strings.Split(raw, ",") {
		part = strings.TrimSpace(part)
		if part == "" {
			continue
		}
		if !strings.Contains(part, "/") {
			part = hostCIDR(part)
		}
		_, network, err := net.ParseCIDR(part)
		if err != nil {
			return nil, fmt.Errorf("trusted proxy cidr %q: %w", part, err)
		}
		nets = append(nets, network)
	}
	return nets, nil
}

func hostCIDR(ip string) string {
	if strings.Contains(ip, ":") {
		return ip + "/128"
	}
	return ip + "/32"
}

// ClientIP returns the address to rate-limit on. RemoteAddr is authoritative
// unless it belongs to a trusted proxy, in which case X-Forwarded-For (every
// header line, in order) is walked from the right (the hop appended by our
// nearest proxy) towards the left, skipping further trusted proxies; the first
// untrusted hop is the client. Entries left of it are client-written and never
// read. An unparseable hop before that point falls back to RemoteAddr.
func ClientIP(r *http.Request, trusted []*net.IPNet) string {
	remote := remoteIP(r.RemoteAddr)
	if len(trusted) == 0 || !contains(trusted, net.ParseIP(remote)) {
		return remote
	}
	hops := forwardedHops(r.Header.Values("X-Forwarded-For"))
	var leftmost net.IP
	for i := len(hops) - 1; i >= 0; i-- {
		ip := net.ParseIP(hops[i])
		if ip == nil {
			return remote
		}
		if !contains(trusted, ip) {
			return ip.String()
		}
		leftmost = ip
	}
	if leftmost == nil {
		return remote
	}
	return leftmost.String()
}

// forwardedHops splits X-Forwarded-For header lines into trimmed entries.
func forwardedHops(lines []string) []string {
	var hops []string
	for _, line := range lines {
		for _, part := range strings.Split(line, ",") {
			if part = strings.TrimSpace(part); part != "" {
				hops = append(hops, part)
			}
		}
	}
	return hops
}

func remoteIP(remoteAddr string) string {
	host, _, err := net.SplitHostPort(remoteAddr)
	if err != nil {
		return remoteAddr
	}
	return host
}

func contains(nets []*net.IPNet, ip net.IP) bool {
	if ip == nil {
		return false
	}
	for _, network := range nets {
		if network.Contains(ip) {
			return true
		}
	}
	return false
}

// ClientKey is what a per-client limit counts: an IPv4 address, or an IPv6 /64,
// which one subscriber usually holds whole.
func ClientKey(ip string) string {
	parsed := net.ParseIP(ip)
	switch {
	case parsed == nil:
		return ip
	case parsed.To4() != nil:
		return parsed.To4().String()
	default:
		prefix := net.CIDRMask(64, 128)
		return (&net.IPNet{IP: parsed.Mask(prefix), Mask: prefix}).String()
	}
}

// IdentityKey derives a stable, non-reversible limiter key for one sign-in
// address of one project. The digest is what gets stored and what any
// diagnostic could safely reference; the raw address never leaves the request.
// Capital letters are folded as the account lookup folds them, so every
// spelling of an address shares one count. A blank address yields an empty key, which callers
// must refuse.
func IdentityKey(projectID, address string) string {
	if strings.TrimSpace(address) == "" {
		return ""
	}
	// The length keeps one pair from spelling another.
	sum := sha256.Sum256([]byte(strconv.Itoa(len(projectID)) + ":" + projectID + store.AddressKey(address)))
	return hex.EncodeToString(sum[:])
}
