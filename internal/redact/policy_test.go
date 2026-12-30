package redact

import (
	"reflect"
	"strings"
	"testing"

	"github.com/MoeForge/moego/ojson"
	"github.com/Star-Trails/sing-redact/internal/jsonx"
)

func TestEnginePlanOJSONMatchesPlan(t *testing.T) {
	input := `{"outbounds":[{"type":"vless","server":"node.example","server_port":443,"uuid":"bf000d23-0752-40b4-affe-68f7707a9661","tls":{"server_name":"sni.example","reality":{"enabled":true,"public_key":"PUB","short_id":["12345678"]}}}],"route":{"rules":[{"interface_address":{"eth0":["192.168.1.2/24"]}}]}}`
	root, err := jsonx.Parse([]byte(input))
	if err != nil {
		t.Fatal(err)
	}
	engine, err := NewEngine()
	if err != nil {
		t.Fatal(err)
	}
	for _, mode := range []Mode{ModeCredentials, ModeShare, ModeStrict} {
		fromValue, err := engine.Plan(root, mode)
		if err != nil {
			t.Fatalf("%s Plan() error = %v", mode, err)
		}
		fromOJSON, err := engine.PlanOJSON(ojson.ParseBytes([]byte(input)), mode)
		if err != nil {
			t.Fatalf("%s PlanOJSON() error = %v", mode, err)
		}
		if !reflect.DeepEqual(fromValue, fromOJSON) {
			t.Fatalf("%s Plan vs PlanOJSON mismatch:\ngot:  %#v\nwant: %#v", mode, fromOJSON, fromValue)
		}
	}
}

func TestEnginePlanAfterInPlaceApplyWithoutReparse(t *testing.T) {
	input := `{"outbounds":[{"type":"trojan","server":"node.example","server_port":443,"password":"SECRET"}],"handshake_for_server_name":{"sni-1.redacted.example":{"server":"a.example"},"real.example":{"server":"b.example"}}}`
	root, err := jsonx.Parse([]byte(input))
	if err != nil {
		t.Fatal(err)
	}
	engine, err := NewEngine()
	if err != nil {
		t.Fatal(err)
	}
	ops1, err := engine.Plan(root, ModeStrict)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := Apply(root, ops1); err != nil {
		t.Fatal(err)
	}
	firstBytes, err := root.MarshalIndent()
	if err != nil {
		t.Fatal(err)
	}

	// Re-plan directly on the mutated Value without calling jsonx.Parse again.
	ops2, err := engine.Plan(root, ModeStrict)
	if err != nil {
		t.Fatal(err)
	}
	findings2, err := Apply(root, ops2)
	if err != nil {
		t.Fatal(err)
	}
	secondBytes, err := root.MarshalIndent()
	if err != nil {
		t.Fatal(err)
	}
	if string(firstBytes) != string(secondBytes) {
		t.Fatalf("second in-place pass changed output:\nfirst:\n%s\nsecond:\n%s", firstBytes, secondBytes)
	}
	if len(findings2) != 0 {
		t.Fatalf("second in-place pass reported %d findings: %#v", len(findings2), findings2)
	}
}

func TestEnginePlanHandConstructedValueAndErrors(t *testing.T) {
	engine, err := NewEngine()
	if err != nil {
		t.Fatal(err)
	}
	root := &jsonx.Value{
		Kind: jsonx.Object,
		Obj: []jsonx.Member{
			{Key: "password", Value: &jsonx.Value{Kind: jsonx.String, Str: "SECRET"}},
		},
	}
	ops, err := engine.Plan(root, ModeShare)
	if err != nil {
		t.Fatalf("Plan on hand-constructed value failed: %v", err)
	}
	if len(ops) != 1 || ops[0].Action != "PASSWORD" {
		t.Fatalf("unexpected ops: %#v", ops)
	}

	arrRoot, err := jsonx.Parse([]byte(`[1, 2, 3]`))
	if err != nil {
		t.Fatal(err)
	}
	if _, err := engine.Plan(arrRoot, ModeShare); err == nil {
		t.Fatal("expected error for non-object root")
	}
	if _, err := engine.PlanOJSON(ojson.Parse(`{}`), Mode("invalid")); err == nil {
		t.Fatal("expected error for invalid mode")
	}
}

func TestKeyCollisionIdempotence(t *testing.T) {
	input := `{
		"handshake_for_server_name": {
			"sni-1.redacted.example": {"server": "a.example"},
			"real.example": {"server": "b.example"}
		},
		"dns": {
			"servers": [{
				"type": "hosts",
				"predefined": {
					"host-1.redacted.example": "10.0.0.1",
					"nas.local": "10.0.0.2"
				}
			}]
		},
		"route": {
			"rules": [{
				"interface_address": {
					"interface-1": ["192.168.1.1/24"],
					"eth0": ["192.168.2.1/24"]
				}
			}]
		}
	}`
	_, first := sanitize(t, input, ModeStrict)
	if !strings.Contains(first, `"sni-1-2.redacted.example"`) ||
		!strings.Contains(first, `"host-1-2.redacted.example"`) ||
		!strings.Contains(first, `"interface-1-2"`) {
		t.Fatalf("collision-safe keys missing:\n%s", first)
	}
	_, second := sanitize(t, first, ModeStrict)
	if second != first {
		t.Fatalf("collision-resolved output is not idempotent:\nfirst:\n%s\nsecond:\n%s", first, second)
	}
}

func TestFieldPriorityPrecedence(t *testing.T) {
	input := `{
		"headers": {
			"Authorization": "eyJhbGciOiJIUzI1NiJ9.eyJzdWIiOiJhbGljZSJ9.sig",
			"Cookie": "session=secret",
			"Host": "api.private.example"
		},
		"outbounds": [
			{"type": "hysteria", "obfs": "hysteria-obfs-secret", "auth": "hysteria-auth"},
			{"type": "hysteria2", "obfs": {"type": "salamander", "password": "hy2-obfs-password"}}
		],
		"custom_pem": "-----BEGIN PRIVATE KEY-----\nabc\n-----END PRIVATE KEY-----",
		"custom_bearer": "Bearer my-token",
		"custom_jwt": "eyJhbGciOiJIUzI1NiJ9.eyJzdWIiOiJhbGljZSJ9.sig"
	}`
	root, err := jsonx.Parse([]byte(input))
	if err != nil {
		t.Fatal(err)
	}
	engine, err := NewEngine()
	if err != nil {
		t.Fatal(err)
	}
	ops, err := engine.Plan(root, ModeShare)
	if err != nil {
		t.Fatal(err)
	}
	byPath := make(map[string]Operation, len(ops))
	for _, op := range ops {
		byPath[jsonx.FormatPath(op.Path)] = op
	}
	want := map[string]struct{ action, category string }{
		"$.headers.Authorization":      {"AUTHORIZATION", "AUTHORIZATION"},
		"$.headers.Cookie":             {"COOKIE", "COOKIE"},
		"$.headers.Host":               {"ENDPOINT", "ENDPOINT"},
		"$.outbounds[0].obfs":          {"SECRET", "CREDENTIAL"},
		"$.outbounds[0].auth":          {"SECRET", "CREDENTIAL"},
		"$.outbounds[1].obfs.password": {"PASSWORD", "CREDENTIAL"},
		"$.custom_pem":                 {"PRIVATE_KEY", "PRIVATE_KEY"},
		"$.custom_bearer":              {"AUTHORIZATION", "AUTHORIZATION"},
		"$.custom_jwt":                 {"TOKEN", "CREDENTIAL"},
	}
	for path, expected := range want {
		got, ok := byPath[path]
		if !ok {
			t.Errorf("missing operation for %s", path)
			continue
		}
		if got.Action != expected.action || got.Category != expected.category {
			t.Errorf("%s = {%s, %s}, want {%s, %s}", path, got.Action, got.Category, expected.action, expected.category)
		}
	}
}
