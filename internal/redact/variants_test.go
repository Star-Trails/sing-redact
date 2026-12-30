package redact

import (
	"strings"
	"testing"

	"github.com/Star-Trails/sing-redact/internal/audit"
	"github.com/Star-Trails/sing-redact/internal/jsonx"
)

func TestHysteriaByteArrays(t *testing.T) {
	input := `{"outbounds":[{"type":"hysteria","auth":[84,69,83,84]}],"inbounds":[{"type":"hysteria","users":[{"auth":[0,1,255]}]}]}`
	original, err := jsonx.Parse([]byte(input))
	if err != nil {
		t.Fatal(err)
	}
	for _, mode := range []Mode{ModeCredentials, ModeShare, ModeStrict} {
		if got := audit.Scan(original, string(mode)); len(got) != 2 {
			t.Fatalf("%s audit missed byte arrays: %v", mode, got)
		}
		root, _ := sanitize(t, input, mode)
		for _, path := range [][]any{{"outbounds", 0, "auth"}, {"inbounds", 0, "users", 0, "auth"}} {
			before, _ := original.At(path)
			after, ok := root.At(path)
			if !ok || len(after.Arr) != len(before.Arr) {
				t.Fatalf("%s changed auth shape", mode)
			}
			for _, n := range after.Arr {
				if n.Kind != jsonx.Number || n.Num.String() != "0" {
					t.Fatalf("%s retained a credential byte", mode)
				}
			}
		}
		if got := audit.Scan(root, string(mode)); len(got) != 0 {
			t.Fatalf("%s audit rejected zeroed bytes: %v", mode, got)
		}
	}
}

func TestDashboardVariants(t *testing.T) {
	input := `{"services":[{"type":"api","dashboard":"/mock/a"},{"type":"api","dashboard":{"path":"/mock/b"}},{"type":"api","dashboard":true}]}`
	for _, mode := range []Mode{ModeCredentials, ModeShare, ModeStrict} {
		_, out := sanitize(t, input, mode)
		want := 0
		if mode == ModeCredentials {
			want = 2
		}
		if strings.Count(out, "/mock/") != want || !strings.Contains(out, `"dashboard": true`) {
			t.Fatalf("%s mishandled dashboard: %s", mode, out)
		}
	}
}
