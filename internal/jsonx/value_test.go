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
