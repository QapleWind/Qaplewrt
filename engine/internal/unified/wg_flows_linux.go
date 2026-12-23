//go:build linux

package unified

import (
	"context"
	"errors"
	"os"
	"sync"
	"syscall"
	"time"
)

const (
	netlinkNetfilter = 12
	solNetlink       = 270
	netlinkNoEnobufs = 5
	procConntrack    = "/proc/net/nf_conntrack"
)

func (t *WGFlowTracker) startPlatformLoops(ctx context.Context) {
	t.refreshProcNow()

	var wg sync.WaitGroup
	fd, err := t.openCTNetlink()
	if err != nil {
		t.setMode("proc")
	} else {
		t.setMode("ctnetlink+proc")
		wg.Add(1)
		go func() {
			defer wg.Done()
			t.readCTNetlinkLoop(ctx, fd)
		}()
	}

	procTick := time.NewTicker(wgProcRefreshInterval)
	persistTick := time.NewTicker(wgPersistInterval)
	defer procTick.Stop()
	defer persistTick.Stop()

	for {
		select {
		case <-ctx.Done():
			wg.Wait()
			return
		case <-procTick.C:
			t.refreshProcNow()
		case <-persistTick.C:
			t.mu.Lock()
			t.flushUsageLocked()
			t.mu.Unlock()
		}
	}
}

func (t *WGFlowTracker) setMode(mode string) {
	t.mu.Lock()
	t.mode = mode
	t.mu.Unlock()
}

func (t *WGFlowTracker) openCTNetlink() (int, error) {
	fd, err := syscall.Socket(syscall.AF_NETLINK, syscall.SOCK_RAW|syscall.SOCK_CLOEXEC, netlinkNetfilter)
	if err != nil {
		return -1, err
	}
	_ = syscall.SetsockoptInt(fd, syscall.SOL_SOCKET, syscall.SO_RCVBUF, 2<<20)
	_ = syscall.SetsockoptTimeval(fd, syscall.SOL_SOCKET, syscall.SO_RCVTIMEO, &syscall.Timeval{Usec: 200000})
	_ = syscall.SetsockoptInt(fd, solNetlink, netlinkNoEnobufs, 1)

	sa := &syscall.SockaddrNetlink{
		Family: syscall.AF_NETLINK,
		Groups: (1 << 0) | (1 << 1) | (1 << 2), // NFNLGRP_CONNTRACK_NEW | UPDATE | DESTROY
	}
	if err := syscall.Bind(fd, sa); err != nil {
		_ = syscall.Close(fd)
		return -1, err
	}
	return fd, nil
}

func (t *WGFlowTracker) readCTNetlinkLoop(ctx context.Context, fd int) {
	defer syscall.Close(fd)
	buf := make([]byte, 64*1024)
	for {
		if ctx.Err() != nil {
			return
		}
		n, _, err := syscall.Recvfrom(fd, buf, 0)
		if err != nil {
			if ctx.Err() != nil {
				return
			}
			if errors.Is(err, syscall.EINTR) || errors.Is(err, syscall.EAGAIN) || errors.Is(err, syscall.EWOULDBLOCK) {
				continue
			}
			if errors.Is(err, syscall.ENOBUFS) {
				t.refreshProcNow()
				continue
			}
			return
		}
		if n <= 0 {
			continue
		}
		msgs, err := syscall.ParseNetlinkMessage(buf[:n])
		if err != nil {
			continue
		}
		for _, m := range msgs {
			if entry, ok := ParseCTNetlinkMsg(m.Header.Type, m.Data); ok {
				t.IngestEvent(entry)
			}
		}
	}
}

func (t *WGFlowTracker) refreshProcNow() {
	f, err := os.Open(procConntrack)
	if err != nil {
		return
	}
	entries := ParseProcConntrack(f)
	_ = f.Close()
	t.IngestSnapshot(entries)
}

func (t *WGFlowTracker) maybeRefreshProc() {
	t.mu.Lock()
	should := t.mode == "ctnetlink+proc" || t.mode == "proc"
	age := t.nowFn().Sub(t.lastProcSync)
	t.mu.Unlock()

	if should && age >= wgSnapshotMinProcAge {
		t.refreshProcNow()
	}
}
