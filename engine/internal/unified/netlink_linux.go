//go:build linux

package unified

import (
	"context"
	"encoding/json"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/netip"
	"os/exec"
	"slices"
	"strings"
	"syscall"
	"time"
)

// OSBackend executes real Linux nftables/iproute2/ubus calls, subscribes to NETLINK_ROUTE
// kernel events, and runs interface-bound active probes.
type OSBackend struct{}

// NewOSBackend returns a Linux kernel backend.
func NewOSBackend() *OSBackend {
	return &OSBackend{}
}

func (b *OSBackend) RunNFT(ctx context.Context, script string) ([]byte, error) {
	ctx, cancel := context.WithTimeout(ctx, 10*time.Second)
	defer cancel()
	cmd := exec.CommandContext(ctx, "nft", "-f", "-")
	cmd.Stdin = strings.NewReader(script)
	out, err := cmd.CombinedOutput()
	if err != nil {
		return out, fmt.Errorf("nft: %w: %s", err, strings.TrimSpace(string(out)))
	}
	return out, nil
}

func (b *OSBackend) ListNFTTable(ctx context.Context, table string) (bool, []byte, error) {
	ctx, cancel := context.WithTimeout(ctx, 5*time.Second)
	defer cancel()
	out, err := exec.CommandContext(ctx, "nft", "-j", "list", "table", "inet", table).CombinedOutput()
	if err != nil {
		msg := strings.TrimSpace(string(out))
		if strings.Contains(msg, "No such file") || strings.Contains(msg, "does not exist") {
			return false, nil, nil
		}
		return false, out, fmt.Errorf("nft list %s: %w: %s", table, err, msg)
	}
	return true, out, nil
}

func (b *OSBackend) DeleteNFTTable(ctx context.Context, table string) error {
	exists, _, err := b.ListNFTTable(ctx, table)
	if err != nil || !exists {
		return err
	}
	_, err = b.RunNFT(ctx, "delete table inet "+table+"\n")
	return err
}

func (b *OSBackend) RunIP(ctx context.Context, args ...string) ([]byte, error) {
	ctx, cancel := context.WithTimeout(ctx, 5*time.Second)
	defer cancel()
	out, err := exec.CommandContext(ctx, "ip", args...).CombinedOutput()
	if err != nil {
		return out, fmt.Errorf("ip %v: %w: %s", args, err, strings.TrimSpace(string(out)))
	}
	return out, nil
}

func (b *OSBackend) ExistingDevices(ctx context.Context) (map[string]bool, error) {
	out, err := b.RunIP(ctx, "-j", "link", "show")
	if err != nil {
		return nil, err
	}
	var links []struct {
		IfName string `json:"ifname"`
	}
	if err := json.Unmarshal(out, &links); err != nil {
		return nil, err
	}
	devs := make(map[string]bool, len(links))
	for _, l := range links {
		if l.IfName != "" {
			devs[l.IfName] = true
		}
	}
	return devs, nil
}

func (b *OSBackend) ResolveInterface(ctx context.Context, logical, overrideDev string) (InterfaceInfo, error) {
	info := InterfaceInfo{Logical: logical, Device: overrideDev}

	// On OpenWrt, prefer ubus network.interface.<logical> status when available so logical
	// interface names (e.g. wan_ct) automatically resolve to dynamic pppoe-* / VLAN devices.
	if ubusInfo, ok := b.resolveOpenWrtUbus(ctx, logical); ok {
		if overrideDev != "" {
			ubusInfo.Device = overrideDev
		}
		info = ubusInfo
		if info.Device != "" && len(info.IPv4Addrs) == 0 {
			info.IPv4Addrs, _ = b.deviceAddrs(ctx, info.Device)
		}
		return info, nil
	}

	dev := overrideDev
	if dev == "" {
		dev = logical
	}
	info.Device = dev
	up, err := b.linkUp(ctx, dev)
	if err != nil {
		return info, nil
	}
	info.Up = up
	info.IPv4Addrs, _ = b.deviceAddrs(ctx, dev)
	info.Gateway, _ = b.mainGatewayForDev(ctx, dev)
	return info, nil
}

func (b *OSBackend) resolveOpenWrtUbus(ctx context.Context, logical string) (InterfaceInfo, bool) {
	if _, err := exec.LookPath("ubus"); err != nil {
		return InterfaceInfo{}, false
	}
	ctx, cancel := context.WithTimeout(ctx, 2*time.Second)
	defer cancel()
	out, err := exec.CommandContext(ctx, "ubus", "call", "network.interface."+logical, "status").CombinedOutput()
	if err != nil {
		return InterfaceInfo{}, false
	}
	var st struct {
		Up       bool   `json:"up"`
		L3Device string `json:"l3_device"`
		Device   string `json:"device"`
		IPv4Addr []struct {
			Address string `json:"address"`
			Mask    int    `json:"mask"`
		} `json:"ipv4-address"`
		Route []struct {
			Target  string `json:"target"`
			Nexthop string `json:"nexthop"`
		} `json:"route"`
	}
	if err := json.Unmarshal(out, &st); err != nil {
		return InterfaceInfo{}, false
	}
	dev := st.L3Device
	if dev == "" {
		dev = st.Device
	}
	info := InterfaceInfo{Logical: logical, Device: dev, Up: st.Up && dev != ""}
	for _, a := range st.IPv4Addr {
		if p, err := netip.ParsePrefix(fmt.Sprintf("%s/%d", a.Address, a.Mask)); err == nil {
			info.IPv4Addrs = append(info.IPv4Addrs, p)
		}
	}
	for _, r := range st.Route {
		if r.Target == "0.0.0.0" && r.Nexthop != "" && r.Nexthop != "0.0.0.0" {
			info.Gateway = r.Nexthop
			break
		}
	}
	return info, true
}

func (b *OSBackend) linkUp(ctx context.Context, dev string) (bool, error) {
	out, err := b.RunIP(ctx, "-j", "link", "show", "dev", dev)
	if err != nil {
		return false, err
	}
	var rows []struct {
		Flags     []string `json:"flags"`
		OperState string   `json:"operstate"`
	}
	if err := json.Unmarshal(out, &rows); err != nil || len(rows) == 0 {
		return false, err
	}
	up := slices.Contains(rows[0].Flags, "UP") && rows[0].OperState != "DOWN" && rows[0].OperState != "LOWERLAYERDOWN"
	return up, nil
}

func (b *OSBackend) deviceAddrs(ctx context.Context, dev string) ([]netip.Prefix, error) {
	out, err := b.RunIP(ctx, "-j", "-4", "addr", "show", "dev", dev)
	if err != nil {
		return nil, err
	}
	var rows []struct {
		AddrInfo []struct {
			Family    string `json:"family"`
			Local     string `json:"local"`
			PrefixLen int    `json:"prefixlen"`
		} `json:"addr_info"`
	}
	if err := json.Unmarshal(out, &rows); err != nil {
		return nil, err
	}
	var addrs []netip.Prefix
	for _, row := range rows {
		for _, ai := range row.AddrInfo {
			if ai.Family == "inet" {
				if p, err := netip.ParsePrefix(fmt.Sprintf("%s/%d", ai.Local, ai.PrefixLen)); err == nil {
					addrs = append(addrs, p)
				}
			}
		}
	}
	return addrs, nil
}

func (b *OSBackend) mainGatewayForDev(ctx context.Context, dev string) (string, error) {
	out, err := b.RunIP(ctx, "-j", "-4", "route", "show", "table", "main", "dev", dev)
	if err != nil {
		return "", err
	}
	var rows []struct {
		Dst     string `json:"dst"`
		Gateway string `json:"gateway"`
	}
	if err := json.Unmarshal(out, &rows); err != nil {
		return "", err
	}
	for _, r := range rows {
		if r.Dst == "default" && r.Gateway != "" {
			return r.Gateway, nil
		}
	}
	return "", nil
}

// SubscribeEvents opens a NETLINK_ROUTE socket listening for link, IPv4 address,
// and IPv4 route changes so interface/PPPoE transitions trigger instant reconciliation.
func (b *OSBackend) SubscribeEvents(ctx context.Context) (<-chan NetEvent, error) {
	const (
		rtmgrpLink     = 1
		rtmgrpIPv4Addr = 0x10
		rtmgrpIPv4Rte  = 0x40
	)
	fd, err := syscall.Socket(syscall.AF_NETLINK, syscall.SOCK_RAW|syscall.SOCK_CLOEXEC, syscall.NETLINK_ROUTE)
	if err != nil {
		return nil, err
	}
	sa := &syscall.SockaddrNetlink{
		Family: syscall.AF_NETLINK,
		Groups: rtmgrpLink | rtmgrpIPv4Addr | rtmgrpIPv4Rte,
	}
	if err := syscall.Bind(fd, sa); err != nil {
		_ = syscall.Close(fd)
		return nil, err
	}
	ch := make(chan NetEvent, 64)
	go func() {
		<-ctx.Done()
		_ = syscall.Close(fd)
	}()
	go func() {
		defer close(ch)
		buf := make([]byte, 8192)
		for {
			n, _, err := syscall.Recvfrom(fd, buf, 0)
			if err != nil {
				return
			}
			if n <= 0 {
				continue
			}
			select {
			case ch <- NetEvent{Kind: "netlink"}:
			default:
			}
		}
	}()
	return ch, nil
}

func (b *OSBackend) ProbeICMP(ctx context.Context, dev, target string, timeout time.Duration) error {
	secs := max(1, int(timeout.Seconds()))
	ctx, cancel := context.WithTimeout(ctx, timeout+time.Second)
	defer cancel()
	pingBin := "ping"
	if _, err := exec.LookPath("/bin/busybox"); err == nil {
		out, err := exec.CommandContext(ctx, "/bin/busybox", "ping", "-4", "-q", "-c", "1", "-W", fmt.Sprint(secs), "-w", fmt.Sprint(secs+1), "-I", dev, target).CombinedOutput()
		if err == nil {
			return nil
		}
		if !strings.Contains(string(out), "unrecognized option") {
			return fmt.Errorf("busybox ping %s via %s: %w: %s", target, dev, err, strings.TrimSpace(string(out)))
		}
	}
	out, err := exec.CommandContext(ctx, pingBin, "-4", "-q", "-c", "1", "-W", fmt.Sprint(secs), "-I", dev, target).CombinedOutput()
	if err != nil {
		return fmt.Errorf("ping %s via %s: %w: %s", target, dev, err, strings.TrimSpace(string(out)))
	}
	return nil
}

func (b *OSBackend) ProbeTCP(ctx context.Context, dev, host string, port int, timeout time.Duration) error {
	d := net.Dialer{
		Timeout: timeout,
		Control: func(network, address string, c syscall.RawConn) error {
			var sockErr error
			if err := c.Control(func(fd uintptr) {
				sockErr = syscall.SetsockoptString(int(fd), syscall.SOL_SOCKET, syscall.SO_BINDTODEVICE, dev)
			}); err != nil {
				return err
			}
			return sockErr
		},
	}
	conn, err := d.DialContext(ctx, "tcp4", net.JoinHostPort(host, fmt.Sprint(port)))
	if err != nil {
		return err
	}
	_ = conn.Close()
	return nil
}

func (b *OSBackend) ProbeHTTP(ctx context.Context, dev, target string, port int, path string, timeout time.Duration) error {
	if path == "" {
		path = "/"
	}
	if !strings.HasPrefix(path, "/") {
		path = "/" + path
	}
	d := net.Dialer{
		Timeout: timeout,
		Control: func(network, address string, c syscall.RawConn) error {
			var sockErr error
			if err := c.Control(func(fd uintptr) {
				sockErr = syscall.SetsockoptString(int(fd), syscall.SOL_SOCKET, syscall.SO_BINDTODEVICE, dev)
			}); err != nil {
				return err
			}
			return sockErr
		},
	}
	tr := &http.Transport{
		DialContext:       d.DialContext,
		DisableKeepAlives: true,
	}
	defer tr.CloseIdleConnections()
	client := &http.Client{Transport: tr, Timeout: timeout}
	urlStr := fmt.Sprintf("http://%s%s", net.JoinHostPort(target, fmt.Sprint(port)), path)
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, urlStr, nil)
	if err != nil {
		return err
	}
	resp, err := client.Do(req)
	if err != nil {
		return err
	}
	_, _ = io.Copy(io.Discard, io.LimitReader(resp.Body, 4096))
	_ = resp.Body.Close()
	if resp.StatusCode >= 500 {
		return fmt.Errorf("http probe status %d", resp.StatusCode)
	}
	return nil
}
