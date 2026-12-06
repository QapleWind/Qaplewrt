package policy

import (
	"reflect"
	"strings"
)

// Schema describes the structural schema. Cross-reference, resource ownership,
// conflict and offline-mode checks remain semantic checks in Validate.
func Schema() map[string]any {
	defs := map[string]any{}
	var build func(reflect.Type) map[string]any
	build = func(t reflect.Type) map[string]any {
		if t.Kind() == reflect.Pointer {
			return map[string]any{"anyOf": []any{build(t.Elem()), map[string]any{"type": "null"}}}
		}
		if t.Kind() == reflect.Struct {
			if t.Name() != "" {
				if _, ok := defs[t.Name()]; ok {
					return map[string]any{"$ref": "#/$defs/" + t.Name()}
				}
				defs[t.Name()] = nil
			}
			props := map[string]any{}
			for i := 0; i < t.NumField(); i++ {
				f := t.Field(i)
				props[strings.Split(f.Tag.Get("yaml"), ",")[0]] = build(f.Type)
			}
			obj := map[string]any{"type": "object", "additionalProperties": false, "properties": props}
			if required := requiredFields(t.Name()); len(required) > 0 {
				obj["required"] = required
			}
			if t == memberType {
				obj = map[string]any{"oneOf": []any{map[string]any{"type": "string"}, obj}}
			}
			if t.Name() == "Config" {
				props["api_version"] = map[string]any{"const": "hpc/v1alpha1"}
				props["kind"] = map[string]any{"const": "PolicyBundle"}
			}
			if t.Name() != "" {
				defs[t.Name()] = obj
				return map[string]any{"$ref": "#/$defs/" + t.Name()}
			}
			return obj
		}
		switch t.Kind() {
		case reflect.String:
			return map[string]any{"type": []string{"string", "null"}}
		case reflect.Bool:
			return map[string]any{"type": "boolean"}
		case reflect.Int:
			return map[string]any{"type": "integer"}
		case reflect.Uint32:
			return map[string]any{"type": "integer", "minimum": 0, "maximum": uint64(4294967295)}
		case reflect.Slice:
			return map[string]any{"type": []string{"array", "null"}, "items": build(t.Elem()), "maxItems": 20000}
		case reflect.Map:
			return map[string]any{"type": []string{"object", "null"}, "additionalProperties": build(t.Elem())}
		}
		panic("unsupported schema type")
	}
	root := build(reflect.TypeOf(Config{}))
	root["$schema"] = "https://json-schema.org/draft/2020-12/schema"
	root["$defs"] = defs
	root["title"] = "HPC offline PolicyBundle v1alpha1"
	root["description"] = "Structural schema. hpc validate additionally enforces offline safety, references, normalized domain/CIDR formats, policy conflicts and resource constraints."
	return root
}
