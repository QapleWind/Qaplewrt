//go:build !linux

package main

import "fmt"

func platform(o options) error {
	return fmt.Errorf("component execution requires a NIC-free disposable Linux VM; compile is available offline")
}
