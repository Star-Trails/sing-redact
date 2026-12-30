package jsonx

import (
	"os"
	"strings"
	"testing"
)

func BenchmarkJSON(b *testing.B) {
	data, err := os.ReadFile("../../testdata/all-sensitive.json")
	if err != nil {
		b.Fatal(err)
	}
	root, err := Parse(data)
	if err != nil {
		b.Fatal(err)
	}
	b.Run("Parse", func(b *testing.B) {
		for b.Loop() {
			if _, err := Parse(data); err != nil {
				b.Fatal(err)
			}
		}
	})
	b.Run("Write", func(b *testing.B) {
		for b.Loop() {
			if _, err := root.MarshalIndent(); err != nil {
				b.Fatal(err)
			}
		}
	})
	b.Run("RoundTrip", func(b *testing.B) {
		for b.Loop() {
			v, err := Parse(data)
			if err != nil {
				b.Fatal(err)
			}
			if _, err := v.MarshalIndent(); err != nil {
				b.Fatal(err)
			}
		}
	})
}

func TestParseJSONCAndPreserveObjectOrder(t *testing.T) {
	input := []byte(`{
		// comment
		"z": 1,
		"a": [true,],
		# hash comment /home/example/config.json
		"path": "/dns-query",
	}`)
	value, err := Parse(input)
	if err != nil {
		t.Fatalf("Parse() error = %v", err)
	}
	if got := []string{value.Obj[0].Key, value.Obj[1].Key, value.Obj[2].Key}; strings.Join(got, ",") != "z,a,path" {
		t.Fatalf("object key order = %v", got)
	}
	output, err := value.MarshalIndent()
	if err != nil {
		t.Fatalf("MarshalIndent() error = %v", err)
	}
	if !strings.Contains(string(output), `"path": "/dns-query"`) {
		t.Fatalf("output lost HTTP path: %s", output)
	}
	if !strings.HasSuffix(string(output), "\n") {
		t.Fatal("output does not end with newline")
	}
	if _, err = Parse(output); err != nil {
		t.Fatalf("serialized output is not valid JSON: %v", err)
	}
}

func TestMarshalPreservesLiteralEscapes(t *testing.T) {
	input := `{"\\u003c":"\\u003e\\u0026<&>","number":9007199254740993}`
	root, err := Parse([]byte(input))
	if err != nil {
		t.Fatal(err)
	}
	data, err := root.MarshalIndent()
	if err != nil {
		t.Fatal(err)
	}
	again, err := Parse(data)
	if err != nil || again.Obj[0].Key != `\u003c` || again.Obj[0].Value.Str != `\u003e\u0026<&>` || again.Obj[1].Value.Num.String() != "9007199254740993" {
		t.Fatalf("invalid round trip: %s (%v)", data, err)
	}
}

func TestMarshalDoesNotHTMLEscapePlaceholders(t *testing.T) {
	value := &Value{Kind: Object, Obj: []Member{{Key: "password", Value: &Value{Kind: String, Str: "<REDACTED:PASSWORD>"}}}}
	output, err := value.MarshalIndent()
	if err != nil {
		t.Fatal(err)
	}
	if strings.Contains(string(output), `\u003c`) || !strings.Contains(string(output), `<REDACTED:PASSWORD>`) {
		t.Fatalf("placeholder encoding = %s", output)
	}
}

func TestParseRejectsDuplicateKeys(t *testing.T) {
	cases := []struct {
		name  string
		input string
	}{
		{"root", `{"a": 1, "a": 2}`},
		{"nested", `{"outer": {"k": 1, "other": 2, "k": 3}}`},
		{"escaped_equivalent", `{"a": 1, "\u0061": 2}`},
		{"large_object_dup_first", `{"k1":1,"k2":2,"k3":3,"k4":4,"k5":5,"k6":6,"k7":7,"k8":8,"k9":9,"k1":10}`},
		{"large_object_dup_ninth", `{"k1":1,"k2":2,"k3":3,"k4":4,"k5":5,"k6":6,"k7":7,"k8":8,"k9":9,"k9":10}`},
		{"jsonc_duplicate", "{\n// comment\n\"dup\": 1,\n# hash\n\"dup\": 2,\n}"},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			if _, err := Parse([]byte(tc.input)); err == nil {
				t.Fatalf("expected duplicate-key error for %s", tc.input)
			}
		})
	}
}

func TestParsePreservesPrecisionCommentsAndOrder(t *testing.T) {
	input := []byte(`{
		# leading hash comment
		/* block comment with # hash and // slash */
		"big_int": 9007199254740993,
		"uint64_max": 18446744073709551615,
		"decimal": 1.2345678901234567890123456789,
		"sci": 1e+100,
		"neg_zero": -0,
		"hash_in_str": "https://example.com/#frag", // trailing line comment
	}`)
	root, err := Parse(input)
	if err != nil {
		t.Fatalf("Parse() error = %v", err)
	}
	wantOrder := []string{"big_int", "uint64_max", "decimal", "sci", "neg_zero", "hash_in_str"}
	if len(root.Obj) != len(wantOrder) {
		t.Fatalf("got %d members, want %d", len(root.Obj), len(wantOrder))
	}
	for i, key := range wantOrder {
		if root.Obj[i].Key != key {
			t.Fatalf("member[%d].Key = %q, want %q", i, root.Obj[i].Key, key)
		}
	}
	wantNums := map[string]string{
		"big_int":    "9007199254740993",
		"uint64_max": "18446744073709551615",
		"decimal":    "1.2345678901234567890123456789",
		"sci":        "1e+100",
		"neg_zero":   "-0",
	}
	for key, want := range wantNums {
		v, ok := root.At([]any{key})
		if !ok || v.Kind != Number || v.Num.String() != want {
			t.Fatalf("%s = %#v, want %s", key, v, want)
		}
	}
	if v, ok := root.At([]any{"hash_in_str"}); !ok || v.Str != "https://example.com/#frag" {
		t.Fatalf("hash_in_str = %#v", v)
	}
	out, err := root.MarshalIndent()
	if err != nil {
		t.Fatal(err)
	}
	for _, want := range wantNums {
		if !strings.Contains(string(out), want) {
			t.Fatalf("output lost precision %s: %s", want, out)
		}
	}
}

func TestParseRejectsMalformedInput(t *testing.T) {
	deep := strings.Repeat("[", maxParseDepth+5) + strings.Repeat("]", maxParseDepth+5)
	cases := []string{
		"",
		"   \n\t ",
		`{"a":1} {"b":2}`,
		`{"a":}`,
		"{\"a\":\"\xff\"}",
		deep,
	}
	for _, input := range cases {
		if _, err := Parse([]byte(input)); err == nil {
			t.Fatalf("expected parse error for %q", input)
		}
	}
}

func TestOJSONViewCachingAndInvalidation(t *testing.T) {
	root, err := Parse([]byte(`{"server":"node.example","port":443}`))
	if err != nil {
		t.Fatal(err)
	}
	if !root.hasOJSON {
		t.Fatal("Parse should populate cached ojson view")
	}
	res, err := root.OJSON()
	if err != nil || res.Get("server").Str != "node.example" {
		t.Fatalf("OJSON() = %#v, %v", res, err)
	}
	root.Obj[0].Value.Str = "redacted.example"
	root.InvalidateOJSON()
	if root.hasOJSON {
		t.Fatal("InvalidateOJSON did not clear cache")
	}
	res, err = root.OJSON()
	if err != nil || res.Get("server").Str != "redacted.example" {
		t.Fatalf("refreshed OJSON() = %#v, %v", res, err)
	}

	manual := &Value{Kind: Object, Obj: []Member{{Key: "password", Value: &Value{Kind: String, Str: "secret"}}}}
	manualRes, err := manual.OJSON()
	if err != nil || manualRes.Get("password").Str != "secret" {
		t.Fatalf("manual OJSON() = %#v, %v", manualRes, err)
	}
}
