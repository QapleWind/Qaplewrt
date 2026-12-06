//go:build linux

package main

import (
	"fmt"
	"os"
	"path/filepath"
	"time"

	"homelab-policy-controller/internal/executor"
	"homelab-policy-controller/internal/netnslab"
	"homelab-policy-controller/internal/policy"
)

func compiler(o options, e executor.Environment, src *policy.DWSplitSource) (func() (*netnslab.Spec, *executor.Plan, error), func(), error) {
	compileDir, err := os.MkdirTemp("", "dwsplit-unified-compile-")
	if err != nil {
		return nil, nil, err
	}
	revision := 0
	compile := func() (*netnslab.Spec, *executor.Plan, error) {
		c, err := policy.Load(o.config)
		if err != nil {
			return nil, nil, err
		}
		if o.synthetic && (!c.Metadata.IllustrativeOnly || c.Metadata.Lifecycle != "lab") {
			return nil, nil, fmt.Errorf("synthetic clock requires an illustrative lab configuration")
		}
		var h *policy.HealthSnapshot
		if o.health != "" {
			h, err = policy.LoadHealth(o.health, c)
			if err != nil {
				return nil, nil, err
			}
		}
		now := time.Now().UTC()
		if o.synthetic && h != nil {
			h.EvaluatedAt = now.Format(time.RFC3339Nano)
			for i := range h.Members {
				h.Members[i].ObservedAt = h.EvaluatedAt
			}
		}
		revision++
		dir := filepath.Join(compileDir, fmt.Sprintf("revision-%d", revision))
		if err = executor.Init(dir, e, now); err != nil {
			return nil, nil, err
		}
		s, err := executor.Status(dir)
		if err != nil {
			return nil, nil, err
		}
		p, err := executor.Build(c, src, s, h, now)
		if err != nil {
			return nil, nil, err
		}
		spec, err := netnslab.Prepare(p, e)
		return spec, p, err
	}
	return compile, func() { os.RemoveAll(compileDir) }, nil
}
