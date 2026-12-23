//go:build !linux

package unified

import "context"

func (t *WGFlowTracker) startPlatformLoops(ctx context.Context) {
	t.mu.Lock()
	t.mode = "memory"
	t.mu.Unlock()
	<-ctx.Done()
}

func (t *WGFlowTracker) maybeRefreshProc() {}
