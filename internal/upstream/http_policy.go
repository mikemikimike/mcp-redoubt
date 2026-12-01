package upstream

import (
	"fmt"
	"net"
	"net/netip"
	"syscall"
)

var (
	carrierGradeNAT          = netip.MustParsePrefix("100.64.0.0/10")
	globalIPv6               = netip.MustParsePrefix("2000::/3")
	reservedUpstreamNetworks = []netip.Prefix{
		netip.MustParsePrefix("0.0.0.0/8"),
		netip.MustParsePrefix("192.0.0.0/24"),
		netip.MustParsePrefix("192.0.2.0/24"),
		netip.MustParsePrefix("192.88.99.0/24"),
		netip.MustParsePrefix("198.18.0.0/15"),
		netip.MustParsePrefix("198.51.100.0/24"),
		netip.MustParsePrefix("203.0.113.0/24"),
		netip.MustParsePrefix("240.0.0.0/4"),
		netip.MustParsePrefix("2001::/23"),
		netip.MustParsePrefix("2001:db8::/32"),
		netip.MustParsePrefix("2002::/16"),
		netip.MustParsePrefix("3fff::/20"),
	}
)

type upstreamAddressPolicy struct {
	loopbackHTTP bool
	allowPrivate bool
}

// Control receives each resolved numeric socket address from net.Dialer, after
// DNS lookup and before connect. Every fallback/reconnect uses the same check.
func (p upstreamAddressPolicy) control(_ string, address string, _ syscall.RawConn) error {
	host, _, err := net.SplitHostPort(address)
	if err != nil {
		return fmt.Errorf("invalid upstream socket address: %w", err)
	}
	ip, err := netip.ParseAddr(host)
	if err != nil || ip.Zone() != "" || ip.Is4In6() {
		return fmt.Errorf("upstream socket address is not permitted: %s", address)
	}
	if p.loopbackHTTP {
		if ip.IsLoopback() {
			return nil
		}
	} else {
		private := ip.IsLoopback() || ip.IsPrivate() || carrierGradeNAT.Contains(ip)
		if private && p.allowPrivate {
			return nil
		}
		if !private && ip.IsGlobalUnicast() && !ip.IsLinkLocalUnicast() &&
			(ip.Is4() || globalIPv6.Contains(ip)) {
			reserved := false
			for _, prefix := range reservedUpstreamNetworks {
				if prefix.Contains(ip) {
					reserved = true
					break
				}
			}
			if !reserved {
				return nil
			}
		}
	}
	return fmt.Errorf("upstream socket address is not permitted: %s", address)
}
