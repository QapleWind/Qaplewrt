package main

import (
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"io"
	"os"
	"os/exec"
	"runtime"
	"time"
)

const pveLabAdapter = "/mnt/pve/KB/homelab-lab-stage/pve-lab-publish.py"

type pveLabPolicy struct {
	Schema string       `json:"schema"`
	DNS    *pveLabDNS   `json:"dns,omitempty"`
	Rules  []pveLabRule `json:"rules"`
}
type pveLabDNS struct {
	Client  string   `json:"client"`
	Names   []string `json:"names"`
	TCPPort uint16   `json:"tcp_port"`
}

type pveLabRule struct {
	Source      string `json:"source"`
	Destination string `json:"destination"`
	TCPPort     uint16 `json:"tcp_port"`
	Egress      string `json:"egress"`
}

func publishPVELab(o options) error {
	if runtime.GOOS != "linux" || (o.action != "publish" && o.action != "rollback" && o.action != "watch") {
		return fmt.Errorf("PVE lab mode supports publish, watch, and rollback on Linux")
	}
	file, err := os.Open(o.config)
	if err != nil {
		return err
	}
	defer file.Close()
	var p pveLabPolicy
	decoder := json.NewDecoder(io.LimitReader(file, 16384))
	decoder.DisallowUnknownFields()
	if err := decoder.Decode(&p); err != nil {
		return fmt.Errorf("decode PVE lab policy: %w", err)
	}
	if decoder.Decode(new(any)) != io.EOF {
		return fmt.Errorf("unexpected data after PVE lab policy")
	}
	if p.Schema != "hpc.pve-lab/v2" || len(p.Rules) == 0 || len(p.Rules) > 32 {
		return fmt.Errorf("policy outside the supported isolated PVE fixture")
	}
	input, err := json.Marshal(p)
	if err != nil {
		return err
	}
	ctx, cancel := context.WithTimeout(context.Background(), 75*time.Second)
	defer cancel()
	if o.action == "watch" {
		ctx = context.Background()
	}
	cmd := exec.CommandContext(ctx, "/usr/bin/python3", pveLabAdapter, o.action)
	cmd.Stdin = bytes.NewReader(input)
	cmd.Stdout, cmd.Stderr = os.Stdout, os.Stderr
	if err := cmd.Run(); err != nil {
		return fmt.Errorf("PVE lab %s: %w", o.action, err)
	}
	return nil
}
