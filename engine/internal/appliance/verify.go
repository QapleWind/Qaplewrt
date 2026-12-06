package appliance

import (
	"encoding/json"
	"fmt"
	"strings"
	"time"
)

// Readback compares the installed rule structure and every live authorized
// tuple. A matching table comment alone is never a successful acknowledgement.
func kernelShape(raw string) (string, map[string]map[string]bool, error) {
	var doc map[string]any
	if e := json.Unmarshal([]byte(raw), &doc); e != nil {
		return "", nil, e
	}
	sets := map[string]map[string]bool{}
	rows, _ := doc["nftables"].([]any)
	kept := []any{}
	for _, row := range rows {
		obj, ok := row.(map[string]any)
		if !ok {
			continue
		}
		if _, ok = obj["metainfo"]; ok {
			continue
		}
		if s, ok := obj["set"].(map[string]any); ok {
			name, _ := s["name"].(string)
			elements := map[string]bool{}
			if elems, ok := s["elem"].([]any); ok {
				for _, el := range elems {
					m, ok := el.(map[string]any)
					if !ok {
						continue
					}
					if v, ok := m["elem"].(map[string]any); ok {
						m, _ = v["val"].(map[string]any)
					}
					if a, ok := m["concat"].([]any); ok && len(a) == 3 {
						elements[fmt.Sprint(a[0], "/", a[1], "/", a[2])] = true
					}
				}
			}
			sets[name] = elements
			delete(s, "elem")
		}
		scrubKernel(obj)
		kept = append(kept, obj)
	}
	b, e := json.Marshal(kept)
	return string(b), sets, e
}
func scrubKernel(v any) {
	switch x := v.(type) {
	case map[string]any:
		for k, v := range x {
			if k == "handle" || k == "packets" || k == "bytes" || k == "expires" {
				delete(x, k)
			} else {
				scrubKernel(v)
			}
		}
	case []any:
		for _, v := range x {
			scrubKernel(v)
		}
	}
}
func (d *Device) readback(p Plan, establish bool) error {
	raw, e := command("nft", "-j", "list", "table", "inet", "hpc_product")
	if e != nil {
		return e
	}
	plain, err := command("nft", "list", "table", "inet", "hpc_product")
	if err != nil {
		return err
	}
	if !strings.Contains(plain, "hpc:"+p.Digest) {
		return fmt.Errorf("kernel digest differs")
	}
	shape, sets, e := kernelShape(raw)
	if e != nil {
		return e
	}
	if !establish && d.shape != "" && shape != d.shape {
		return fmt.Errorf("installed rule structure changed")
	}
	expected := map[string]map[string]bool{}
	for _, id := range []string{"a", "b", "sdwan", "blocked"} {
		expected["flows_"+id] = map[string]bool{}
	}
	now := time.Now().Unix()
	for _, f := range p.Flows {
		if f.Until > 0 && f.Until <= now {
			continue
		}
		id := d.choose(f)
		if d.cfg.Role == "egress" && id != "sdwan" {
			continue
		}
		expected["flows_"+id][fmt.Sprint(f.Source, "/", f.Destination, "/", f.Port)] = true
	}
	for name, want := range expected {
		got, ok := sets[name]
		if !ok || len(want) != len(got) {
			return fmt.Errorf("installed set %s differs", name)
		}
		for key := range want {
			if !got[key] {
				return fmt.Errorf("installed tuple missing from %s", name)
			}
		}
	}
	if establish {
		d.shape = shape
	}
	return nil
}
