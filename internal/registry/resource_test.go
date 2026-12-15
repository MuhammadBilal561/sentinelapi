package registry

import "testing"

func resourceTool() obj {
	tool := baseTool("orders.lookup")
	tool["args_schema"] = closedObject(obj{
		"order_id":  obj{"type": "string"},
		"tenant_id": obj{"type": "string"},
	}, "order_id", "tenant_id")
	tool["review_fields"] = []any{}
	tool["audit_fields"] = []any{}
	tool["resource"] = obj{"mode": "owned", "type": "order", "id_field": "order_id", "tenant_field": "tenant_id"}
	return tool
}

func TestResourceBindingMetadata(t *testing.T) {
	t.Run("valid binding", func(t *testing.T) {
		r := mustParseDoc(t, document(resourceTool()))
		info, ok := r.Tool("orders.lookup")
		if !ok {
			t.Fatal("tool missing")
		}
		want := ResourceBinding{Mode: ResourceOwned, Type: "order", IDField: "order_id", TenantField: "tenant_id"}
		if info.Resource != want {
			t.Fatalf("Resource = %+v, want %+v", info.Resource, want)
		}
	})
	t.Run("tenant field is optional", func(t *testing.T) {
		tool := resourceTool()
		delete(tool["resource"].(obj), "tenant_field")
		r := mustParseDoc(t, document(tool))
		info, _ := r.Tool("orders.lookup")
		if info.Resource.TenantField != "" || info.Resource.IDField != "order_id" {
			t.Fatalf("Resource = %+v", info.Resource)
		}
	})
	t.Run("explicit no resource", func(t *testing.T) {
		tool := baseTool("a.b")
		r := mustParseDoc(t, document(tool))
		info, _ := r.Tool("a.b")
		if info.Resource.Mode != ResourceNone || info.Resource.Configured() {
			t.Fatalf("Resource = %+v", info.Resource)
		}
	})
	t.Run("local ref string type is accepted", func(t *testing.T) {
		tool := resourceTool()
		tool["args_schema"] = obj{
			"type":                 "object",
			"additionalProperties": false,
			"properties": obj{
				"order_id":  obj{"$ref": "#/$defs/order"},
				"tenant_id": obj{"$ref": "#/$defs/tenant"},
			},
			"required": []any{"order_id", "tenant_id"},
			"$defs": obj{
				"order":  obj{"type": "string", "pattern": "^ord_[0-9]+$"},
				"tenant": obj{"type": "string", "pattern": "^t_[a-z0-9]+$"},
			},
		}
		mustParseDoc(t, document(tool))
	})
}

func TestResourceBindingRejectsMalformedMetadata(t *testing.T) {
	cases := []struct {
		name   string
		mutate func(obj)
		kind   LoadKind
		want   string
	}{
		{"not an object", func(t obj) { t["resource"] = "order" }, KindStructure, "must be a JSON object"},
		{"missing mode", func(t obj) { delete(t["resource"].(obj), "mode") }, KindStructure, "missing required field"},
		{"unknown mode", func(t obj) { t["resource"].(obj)["mode"] = "sometimes" }, KindMetadata, `must be "owned" or "none"`},
		{"none with type", func(t obj) { t["resource"] = obj{"mode": "none", "type": "order"} }, KindStructure, `not allowed when "mode" is "none"`},
		{"missing type", func(t obj) { delete(t["resource"].(obj), "type") }, KindStructure, "missing required field"},
		{"missing id field", func(t obj) { delete(t["resource"].(obj), "id_field") }, KindStructure, "missing required field"},
		{"unknown field", func(t obj) { t["resource"].(obj)["owner"] = "t_demo" }, KindStructure, "unknown field"},
		{"invalid type", func(t obj) { t["resource"].(obj)["type"] = "Order Type" }, KindMetadata, "resource type"},
		{"empty id field", func(t obj) { t["resource"].(obj)["id_field"] = "" }, KindMetadata, "non-empty"},
		{"empty tenant field", func(t obj) { t["resource"].(obj)["tenant_field"] = "" }, KindMetadata, "non-empty"},
		{"unknown id property", func(t obj) { t["resource"].(obj)["id_field"] = "missing" }, KindMetadata, "not a top-level property"},
		{"unknown tenant property", func(t obj) { t["resource"].(obj)["tenant_field"] = "missing" }, KindMetadata, "not a top-level property"},
		{"non-string id property", func(t obj) {
			t["args_schema"] = closedObject(obj{"order_id": obj{"type": "integer"}, "tenant_id": obj{"type": "string"}}, "order_id", "tenant_id")
		}, KindMetadata, "string type"},
		{"non-string tenant property", func(t obj) {
			t["args_schema"] = closedObject(obj{"order_id": obj{"type": "string"}, "tenant_id": obj{"type": "integer"}}, "order_id", "tenant_id")
		}, KindMetadata, "string type"},
		{"ambiguous union property", func(t obj) {
			t["args_schema"] = closedObject(obj{
				"order_id":  obj{"anyOf": []any{obj{"type": "string"}, obj{"type": "integer"}}},
				"tenant_id": obj{"type": "string"},
			}, "order_id", "tenant_id")
		}, KindMetadata, "string type"},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			tool := resourceTool()
			tc.mutate(tool)
			r, err := parseDoc(t, document(tool))
			expectLoadError(t, r, err, tc.kind, tc.want)
		})
	}
}
