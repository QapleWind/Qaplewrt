//go:build !linux

package main

import (
	"context"
	"fmt"
	"io"
)

func session(_ context.Context, _ options, _ io.Reader, _ io.Writer) error {
	return fmt.Errorf("unified execution requires a NIC-free disposable Linux VM; no host/device backend")
}

func serviceRun(_ []string, _ io.Writer, errOut io.Writer) int {
	fmt.Fprintln(errOut, "persistent service requires a NIC-free disposable Linux VM")
	return 2
}
