package policy

import (
	"bytes"
	"fmt"
	"io"
	"os"
	"reflect"
	"strings"

	"go.yaml.in/yaml/v3"
)

const MaxInputBytes = 4 << 20

func ReadLocal(path string) ([]byte, error) {
	return readLimited(path, MaxInputBytes)
}
func readLimited(path string, limit int64) ([]byte, error) {
	f, err := os.Open(path)
	if err != nil {
		return nil, err
	}
	defer f.Close()
	b, err := io.ReadAll(io.LimitReader(f, limit+1))
	if err == nil && int64(len(b)) > limit {
		return nil, fmt.Errorf("input exceeds %d bytes", limit)
	}
	return b, err
}
func Load(path string) (*Config, error) {
	b, err := ReadLocal(path)
	if err != nil {
		return nil, err
	}
	var c Config
	if err = DecodeStrict(b, &c); err != nil {
		return nil, err
	}
	return &c, nil
}

// DecodeStrict rejects type coercion, duplicate keys, multi-document streams,
// aliases and merge keys before decoding. Null is reserved for optional values.
func DecodeStrict(b []byte, target any) error {
	if len(b) > MaxInputBytes {
		return fmt.Errorf("input exceeds %d bytes", MaxInputBytes)
	}
	d := yaml.NewDecoder(bytes.NewReader(b))
	var doc yaml.Node
	if err := d.Decode(&doc); err != nil {
		return fmt.Errorf("YAML: %w", err)
	}
	if len(doc.Content) != 1 {
		return fmt.Errorf("expected one nonempty YAML document")
	}
	var next yaml.Node
	if err := d.Decode(&next); err != io.EOF {
		return fmt.Errorf("expected exactly one YAML document")
	}
	if err := checkNode(doc.Content[0], reflect.TypeOf(target).Elem(), "$", 0); err != nil {
		return err
	}
	// Member shorthand has been expanded after strict type validation.
	normalized, err := yaml.Marshal(&doc)
	if err != nil {
		return err
	}
	d = yaml.NewDecoder(bytes.NewReader(normalized))
	d.KnownFields(true)
	if err := d.Decode(target); err != nil {
		return fmt.Errorf("schema: %w", err)
	}
	return nil
}

var memberType = reflect.TypeOf(Member{})

func checkNode(n *yaml.Node, t reflect.Type, path string, depth int) error {
	fail := func(s string) error { return fmt.Errorf("%s (line %d): %s", path, n.Line, s) }
	if depth > 40 {
		return fail("nesting exceeds 40 levels")
	}
	if n.Kind == yaml.AliasNode || n.Anchor != "" {
		return fail("YAML anchors and aliases are unsupported")
	}
	if t.Kind() == reflect.Pointer {
		if n.Tag == "!!null" {
			return nil
		}
		return checkNode(n, t.Elem(), path, depth+1)
	}
	if n.Tag == "!!null" {
		switch t.Kind() {
		case reflect.String, reflect.Slice, reflect.Map:
			return nil
		}
		return fail("null is not allowed here")
	}
	if t == memberType && n.Kind == yaml.ScalarNode && n.Tag == "!!str" {
		value := *n
		*n = yaml.Node{Kind: yaml.MappingNode, Tag: "!!map", Line: n.Line, Content: []*yaml.Node{
			{Kind: yaml.ScalarNode, Tag: "!!str", Value: "egress"}, &value,
		}}
	}
	switch t.Kind() {
	case reflect.Struct:
		if n.Kind != yaml.MappingNode {
			return fail("expected mapping")
		}
		fields := map[string]reflect.Type{}
		for i := 0; i < t.NumField(); i++ {
			f := t.Field(i)
			fields[strings.Split(f.Tag.Get("yaml"), ",")[0]] = f.Type
		}
		seen := map[string]bool{}
		for i := 0; i < len(n.Content); i += 2 {
			k, v := n.Content[i], n.Content[i+1]
			ft, ok := fields[k.Value]
			if k.Tag != "!!str" || !ok {
				return fail("unknown field " + k.Value)
			}
			if seen[k.Value] {
				return fail("duplicate field " + k.Value)
			}
			seen[k.Value] = true
			if err := checkNode(v, ft, path+"."+k.Value, depth+1); err != nil {
				return err
			}
		}
		for _, key := range requiredFields(t.Name()) {
			if !seen[key] {
				return fail("required field missing: " + key)
			}
		}
	case reflect.Slice:
		if n.Kind != yaml.SequenceNode {
			return fail("expected sequence")
		}
		if len(n.Content) > 20000 {
			return fail("sequence exceeds 20000 items")
		}
		for i, v := range n.Content {
			if err := checkNode(v, t.Elem(), fmt.Sprintf("%s[%d]", path, i), depth+1); err != nil {
				return err
			}
		}
	case reflect.Map:
		if n.Kind != yaml.MappingNode {
			return fail("expected mapping")
		}
		seen := map[string]bool{}
		for i := 0; i < len(n.Content); i += 2 {
			k := n.Content[i]
			if k.Tag != "!!str" || seen[k.Value] {
				return fail("invalid or duplicate map key")
			}
			seen[k.Value] = true
			if err := checkNode(n.Content[i+1], t.Elem(), path+"."+k.Value, depth+1); err != nil {
				return err
			}
		}
	case reflect.String:
		if n.Kind != yaml.ScalarNode || n.Tag != "!!str" {
			return fail("expected string")
		}
	case reflect.Bool:
		if n.Kind != yaml.ScalarNode || n.Tag != "!!bool" {
			return fail("expected true or false")
		}
	case reflect.Int, reflect.Uint32:
		if n.Kind != yaml.ScalarNode || n.Tag != "!!int" {
			return fail("expected integer")
		}
	default:
		return fail("unsupported schema type")
	}
	return nil
}

func requiredFields(name string) []string {
	switch name {
	case "Config":
		return []string{"api_version", "kind", "metadata", "controller", "nodes", "source_scopes", "egresses", "egress_groups", "policies"}
	case "Metadata":
		return []string{"name", "version", "lifecycle"}
	case "Controller":
		return []string{"mode", "read_only", "publishing"}
	case "Publishing":
		return []string{"enabled", "auto_apply"}
	case "Node":
		return []string{"id", "role", "backend"}
	case "SourceScope", "Application", "DataSet", "Underlay", "Probe":
		return []string{"id"}
	case "Egress":
		return []string{"id", "type", "node"}
	case "EgressGroup":
		return []string{"id", "selector", "members", "fail_action"}
	case "Member":
		return []string{"egress"}
	case "Policy":
		return []string{"id", "enabled", "priority", "match", "action", "terminal"}
	case "Match":
		return []string{"source_scope"}
	case "HealthSnapshot":
		return []string{"schema_version", "evaluated_at", "max_age_seconds", "members"}
	case "MemberHealth":
		return []string{"egress", "state", "observed_at"}
	}
	return nil
}
