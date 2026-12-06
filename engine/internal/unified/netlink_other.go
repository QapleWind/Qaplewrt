//go:build !linux

package unified

import (
	"context"
	"fmt"
	"time"
)

// OSBackend is unavailable on non-Linux hosts; unit tests inject a mock NetBackend.
type OSBackend struct{}

// NewOSBackend returns a stub OSBackend on non-Linux systems.
func NewOSBackend() *OSBackend {
	return &OSBackend{}
}

func (b *OSBackend) RunNFT(context.Context, string) ([]byte, error) {
	return nil, fmt.Errorf("linux kernel required for nftables")
}
func (b *OSBackend) ListNFTTable(context.Context, string) (bool, []byte, error) {
	return false, nil, fmt.Errorf("linux kernel required for nftables")
}
func (b *OSBackend) DeleteNFTTable(context.Context, string) error {
	return fmt.Errorf("linux kernel required for nftables")
}
func (b *OSBackend) RunIP(context.Context, ...string) ([]byte, error) {
	return nil, fmt.Errorf("linux kernel required for iproute2")
}
func (b *OSBackend) ResolveInterface(context.Context, string, string) (InterfaceInfo, error) {
	return InterfaceInfo{}, fmt.Errorf("linux kernel required")
}
func (b *OSBackend) ExistingDevices(context.Context) (map[string]bool, error) {
	return nil, fmt.Errorf("linux kernel required")
}
func (b *OSBackend) SubscribeEvents(context.Context) (<-chan NetEvent, error) {
	ch := make(chan NetEvent)
	close(ch)
	return ch, nil
}
func (b *OSBackend) ProbeICMP(context.Context, string, string, time.Duration) error {
	return fmt.Errorf("linux kernel required for ICMP probe")
}
func (b *OSBackend) ProbeTCP(context.Context, string, string, int, time.Duration) error {
	return fmt.Errorf("linux kernel required for TCP probe")
}
func (b *OSBackend) ProbeHTTP(context.Context, string, string, int, string, time.Duration) error {
	return fmt.Errorf("linux kernel required for HTTP probe")
}
