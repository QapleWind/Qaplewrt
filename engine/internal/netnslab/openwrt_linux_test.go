//go:build linux

package netnslab

import (
	"context"
	"encoding/json"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"syscall"
	"testing"
	"time"
)

func procdPID(t *testing.T, name string) int {
	t.Helper()
	b, e := exec.Command("ubus", "call", "service", "list", fmt.Sprintf(`{"name":%q}`, name)).CombinedOutput()
	must(t, e)
	var all map[string]struct {
		Instances map[string]struct {
			PID     int  `json:"pid"`
			Running bool `json:"running"`
		} `json:"instances"`
	}
	must(t, json.Unmarshal(b, &all))
	for _, i := range all[name].Instances {
		if i.Running {
			return i.PID
		}
	}
	return 0
}
func waitProcd(t *testing.T, name string, old int) int {
	t.Helper()
	end := time.Now().Add(6 * time.Second)
	for {
		n := procdPID(t, name)
		if n > 0 && n != old {
			return n
		}
		if time.Now().After(end) {
			t.Fatalf("procd did not start/respawn %s", name)
		}
		time.Sleep(30 * time.Millisecond)
	}
}
func initAction(t *testing.T, action string) {
	t.Helper()
	b, e := exec.Command("/etc/init.d/dwsplit", action).CombinedOutput()
	if e != nil {
		t.Fatalf("OpenWrt %s: %v %.1500s", action, e, b)
	}
}
func TestOpenWrtProcdTakeover(t *testing.T) {
	if os.Getenv("HPC_OPENWRT_TEST") != "1" {
		t.Skip("real OpenWrt procd guest only")
	}
	b, e := os.ReadFile("/proc/1/comm")
	must(t, e)
	if strings.TrimSpace(string(b)) != "procd" {
		t.Fatal("PID1 is not procd")
	}
	dir := "/persist/dwsplit-hpc"
	must(t, os.MkdirAll("/etc/dwsplit-hpc", 0700))
	must(t, os.MkdirAll("/persist", 0700))
	config := shortConfig(t, 2)
	for name, src := range map[string]string{"policy.yaml": config, "environment.yaml": "/work/examples/executor-environment.yaml", "health.yaml": "/work/examples/health.yaml"} {
		data, e := os.ReadFile(src)
		must(t, e)
		must(t, os.WriteFile("/etc/dwsplit-hpc/"+name, data, 0600))
	}
	data := `config controller 'main'
 option enabled '1'
 option state_dir '/persist/dwsplit-hpc'
 option policy '/etc/dwsplit-hpc/policy.yaml'
 option environment '/etc/dwsplit-hpc/environment.yaml'
 option health '/etc/dwsplit-hpc/health.yaml'
 option source '/work/internal/policy/testdata/dwsplit-1.4.4'
 option synthetic_fixture '1'
 option bootstrap '1'
`
	must(t, os.WriteFile("/etc/config/dwsplit_hpc", []byte(data), 0600))
	initAction(t, "start")
	core := waitProcd(t, "dwsplit", 0)
	watch := waitProcd(t, "dwsplit-watchdog", 0)
	if core == watch {
		t.Fatal("watchdog shares controller process")
	}
	t.Cleanup(func() {
		exec.Command("/etc/init.d/dwsplit", "stop").Run()
		exec.Command("/etc/init.d/dwsplit-watchdog", "stop").Run()
		if h, e := OpenPersistent(context.Background(), dir); e == nil {
			h.Close()
		}
	})
	j := ctl(t, dir, "publish", "procd-kill", 0)
	t.Logf("procd namespace %s", j.Namespace)
	deadline := j.Deadline
	must(t, syscall.Kill(core, syscall.SIGKILL))
	core = waitProcd(t, "dwsplit", core)
	if procdPID(t, "dwsplit-watchdog") != watch {
		t.Fatal("core respawn restarted watchdog")
	}
	j = waitPhase(t, dir, "rolled_back_protected")
	if j.Deadline != deadline || len(j.Guards) == 0 {
		t.Fatal("lost deadline/guard on procd respawn")
	}
	// The independent recovery service is also supervised separately.
	must(t, syscall.Kill(watch, syscall.SIGKILL))
	watch = waitProcd(t, "dwsplit-watchdog", watch)
	if procdPID(t, "dwsplit") != core {
		t.Fatal("watchdog respawn restarted core")
	}
	// Confirm one revision, then exercise actual rc.common and hotplug entry paths.
	ctl(t, dir, "compile", "", 0)
	j = ctl(t, dir, "publish", "procd-confirm", j.Generation)
	j = ctl(t, dir, "confirm", "procd-confirm", j.Generation)
	initAction(t, "reloadsets")
	initAction(t, "reload")
	for _, action := range []string{"ifdown", "ifup", "ifupdate"} {
		c := exec.Command("/bin/sh", "/etc/hotplug.d/iface/95-dwsplit")
		c.Env = append(os.Environ(), "INTERFACE=wan_fixture", "ACTION="+action)
		b, e := c.CombinedOutput()
		if e != nil {
			t.Fatalf("hotplug %s: %v %.1000s", action, e, b)
		}
	}
	// Disabling config must stop active selection even though startup is gated.
	must(t, os.WriteFile("/etc/config/dwsplit_hpc", []byte(strings.Replace(data, "option enabled '1'", "option enabled '0'", 1)), 0600))
	initAction(t, "reload")
	initAction(t, "stop")
	if procdPID(t, "dwsplit-watchdog") != watch {
		t.Fatal("service stop killed recovery watchdog")
	}
	j = waitPhase(t, dir, "stopped_protected")
	if len(j.Guards) == 0 || len(j.Resources) != 0 {
		t.Fatal(j)
	}
	must(t, os.WriteFile("/etc/config/dwsplit_hpc", []byte(data), 0600))
	initAction(t, "start")
	j = ctl(t, dir, "status", "", 0)
	if j.Phase != "ready_protected" || len(j.Resources) != 0 {
		t.Fatal("restart implicitly republished expired policy")
	}
	if procdPID(t, "dwsplit-watchdog") != watch {
		t.Fatal("restart replaced independent watchdog")
	}
	// Stop then inspect the same namespaces; no fresh topology was created.
	initAction(t, "stop")
	_, e = exec.Command("/etc/init.d/dwsplit-watchdog", "stop").CombinedOutput()
	must(t, e)
	h := reopen(t, dir)
	defer func() { must(t, h.Close()) }()
	h.peers(t)
	h.probe(t, "192.0.2.20", "blocked")
	if _, e = os.Stat(filepath.Join(dir, "checkpoint.json")); e != nil {
		t.Fatal(e)
	}
}
