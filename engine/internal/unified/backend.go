package unified

import (
	"context"
	"net/netip"
	"time"
)

// InterfaceInfo describes the resolved Linux L3 link, IPv4 addresses, and default nexthop.
type InterfaceInfo struct {
	Logical   string         `json:"logical"`
	Device    string         `json:"device"`
	Up        bool           `json:"up"`
	IPv4Addrs []netip.Prefix `json:"ipv4_addrs,omitempty"`
	Gateway   string         `json:"gateway,omitempty"`
}

var cgnatV4Prefix = netip.MustParsePrefix("100.64.0.0/10")

// PrimaryIPv4 returns the preferred IPv4 address for DDNS and diagnostics,
// preferring non-private global addresses when multiple exist.
func (i InterfaceInfo) PrimaryIPv4() string {
	var fallback string
	for _, p := range i.IPv4Addrs {
		a := p.Addr()
		if !a.Is4() {
			continue
		}
		if fallback == "" {
			fallback = a.String()
		}
		if a.IsGlobalUnicast() && !a.IsPrivate() && !a.IsLinkLocalUnicast() {
			return a.String()
		}
	}
	return fallback
}

// PublicIPv4 returns the first globally routable public IPv4 address, excluding
// RFC1918 private, link-local, and RFC6598 CGNAT (100.64.0.0/10) ranges.
func (i InterfaceInfo) PublicIPv4() string {
	for _, p := range i.IPv4Addrs {
		a := p.Addr()
		if !a.Is4() {
			continue
		}
		if a.IsGlobalUnicast() && !a.IsPrivate() && !a.IsLinkLocalUnicast() && !cgnatV4Prefix.Contains(a) {
			return a.String()
		}
	}
	return ""
}

// NetEvent represents a kernel link/address/route change notification.
type NetEvent struct {
	Kind string
	Dev  string
}

// NetBackend abstracts kernel nftables, iproute2, interface resolution, and active probing
// so the unified engine runs both on real Linux/OpenWrt and in deterministic unit tests.
type NetBackend interface {
	RunNFT(ctx context.Context, script string) ([]byte, error)
	ListNFTTable(ctx context.Context, table string) (exists bool, raw []byte, err error)
	DeleteNFTTable(ctx context.Context, table string) error
	RunIP(ctx context.Context, args ...string) ([]byte, error)
	ResolveInterface(ctx context.Context, logical, overrideDev string) (InterfaceInfo, error)
	ExistingDevices(ctx context.Context) (map[string]bool, error)
	SubscribeEvents(ctx context.Context) (<-chan NetEvent, error)
	ProbeICMP(ctx context.Context, dev, target string, timeout time.Duration) error
	ProbeTCP(ctx context.Context, dev, host string, port int, timeout time.Duration) error
	ProbeHTTP(ctx context.Context, dev, target string, port int, path string, timeout time.Duration) error
}
