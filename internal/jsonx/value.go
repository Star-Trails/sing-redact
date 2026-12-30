package jsonx

import (
	"bytes"
	"errors"
	"fmt"
	"strconv"
	"strings"
	"unicode/utf8"

	"github.com/MoeForge/moego/json"
	"github.com/MoeForge/moego/ojson"
	"github.com/MoeForge/moego/regexp"
	"github.com/tailscale/hujson"
)

const maxParseDepth = 1000

type Kind uint8

const (
	Null Kind = iota
	Object
	Array
	String
	Number
	Bool
)

type Member struct {
	Key   string
	Value *Value
}

type Value struct {
	Kind     Kind
	Obj      []Member
	Arr      []*Value
	Str      string
	Num      json.Number
	Bool     bool
	ojsonRes ojson.Result
	hasOJSON bool
}

// Parse accepts standard JSON as well as sing-box JSONC (//, /* */, trailing commas)
// and hash (#) comments. It rejects invalid syntax and duplicate object keys while
// preserving member order, exact number literals, and an ojson root view for traversal.
func Parse(input []byte) (*Value, error) {
	standard, err := standardize(input)
	if err != nil {
		return nil, errors.New("invalid JSON syntax")
	}
	res := ojson.ParseBytes(standard)
	if !res.Exists() {
		return nil, errors.New("invalid JSON syntax")
	}
	value, err := fromOJSON(res, 0)
	if err != nil {
		return nil, errors.New("invalid JSON syntax")
	}
	value.ojsonRes = res
	value.hasOJSON = true
	return value, nil
}

func standardize(input []byte) ([]byte, error) {
	if utf8.Valid(input) && ojson.ValidBytes(input) {
		return input, nil
	}
	standard, err := hujson.Standardize(stripHashComments(input))
	if err != nil {
		return nil, err
	}
	if !utf8.Valid(standard) || !ojson.ValidBytes(standard) {
		return nil, errors.New("invalid JSON syntax")
	}
	return standard, nil
}

func fromOJSON(res ojson.Result, depth int) (*Value, error) {
	if depth > maxParseDepth {
		return nil, errors.New("maximum JSON nesting depth exceeded")
	}
	switch res.Type {
	case ojson.Null:
		return &Value{Kind: Null}, nil
	case ojson.True:
		return &Value{Kind: Bool, Bool: true}, nil
	case ojson.False:
		return &Value{Kind: Bool, Bool: false}, nil
	case ojson.String:
		return &Value{Kind: String, Str: res.Str}, nil
	case ojson.Number:
		return &Value{Kind: Number, Num: json.Number(res.Raw)}, nil
	case ojson.JSON:
		if res.IsObject() {
			result := &Value{Kind: Object}
			var seen map[string]struct{}
			var parseErr error
			res.ForEach(func(key, val ojson.Result) bool {
				k := key.Str
				if seen == nil {
					for i := range result.Obj {
						if result.Obj[i].Key == k {
							parseErr = errors.New("duplicate object key")
							return false
						}
					}
					if len(result.Obj) >= 8 {
						seen = make(map[string]struct{}, len(result.Obj)+8)
						for i := range result.Obj {
							seen[result.Obj[i].Key] = struct{}{}
						}
						seen[k] = struct{}{}
					}
				} else {
					if _, exists := seen[k]; exists {
						parseErr = errors.New("duplicate object key")
						return false
					}
					seen[k] = struct{}{}
				}
				child, err := fromOJSON(val, depth+1)
				if err != nil {
					parseErr = err
					return false
				}
				result.Obj = append(result.Obj, Member{Key: k, Value: child})
				return true
			})
			if parseErr != nil {
				return nil, parseErr
			}
			return result, nil
		}
		if res.IsArray() {
			result := &Value{Kind: Array}
			var parseErr error
			res.ForEach(func(_, val ojson.Result) bool {
				child, err := fromOJSON(val, depth+1)
				if err != nil {
					parseErr = err
					return false
				}
				result.Arr = append(result.Arr, child)
				return true
			})
			if parseErr != nil {
				return nil, parseErr
			}
			return result, nil
		}
	}
	return nil, errors.New("unsupported JSON token")
}

// OJSON returns an ojson.Result view of v without re-serializing when v came
// directly from Parse and has not been mutated. For programmatically built or
// mutated values, it serializes once on demand and caches the result.
func (v *Value) OJSON() (ojson.Result, error) {
	if v == nil {
		return ojson.Result{}, errors.New("nil JSON value")
	}
	if v.hasOJSON {
		return v.ojsonRes, nil
	}
	compact, err := v.MarshalCompact()
	if err != nil {
		return ojson.Result{}, err
	}
	res := ojson.ParseBytes(compact)
	if !res.Exists() {
		return ojson.Result{}, errors.New("failed to materialize ojson view")
	}
	v.ojsonRes = res
	v.hasOJSON = true
	return res, nil
}

// InvalidateOJSON clears any cached ojson view after in-place mutations.
func (v *Value) InvalidateOJSON() {
	if v == nil {
		return
	}
	v.ojsonRes = ojson.Result{}
	v.hasOJSON = false
}

func (v *Value) Clone() *Value {
	if v == nil {
		return nil
	}
	clone := Value{
		Kind: v.Kind,
		Str:  v.Str,
		Num:  v.Num,
		Bool: v.Bool,
	}
	if v.Kind == Object {
		clone.Obj = make([]Member, len(v.Obj))
		for index, member := range v.Obj {
			clone.Obj[index] = Member{Key: member.Key, Value: member.Value.Clone()}
		}
	}
	if v.Kind == Array {
		clone.Arr = make([]*Value, len(v.Arr))
		for index, child := range v.Arr {
			clone.Arr[index] = child.Clone()
		}
	}
	return &clone
}

func (v *Value) MarshalCompact() ([]byte, error) {
	var output bytes.Buffer
	encoder := json.NewEncoder(&output)
	encoder.SetEscapeHTML(false)
	if err := encodeCompact(&output, encoder, v); err != nil {
		return nil, err
	}
	return output.Bytes(), nil
}

func (v *Value) MarshalIndent() ([]byte, error) {
	var output bytes.Buffer
	encoder := json.NewEncoder(&output)
	encoder.SetEscapeHTML(false)
	if err := encodeValue(&output, encoder, v, 0); err != nil {
		return nil, err
	}
	output.WriteByte('\n')
	return output.Bytes(), nil
}

func encodeCompact(output *bytes.Buffer, encoder *json.Encoder, value *Value) error {
	if value == nil {
		return errors.New("nil JSON value")
	}
	switch value.Kind {
	case Null:
		output.WriteString("null")
	case Bool:
		output.WriteString(strconv.FormatBool(value.Bool))
	case Number:
		output.WriteString(value.Num.String())
	case String:
		return writeJSONString(output, encoder, value.Str)
	case Array:
		output.WriteByte('[')
		for index, child := range value.Arr {
			if index > 0 {
				output.WriteByte(',')
			}
			if err := encodeCompact(output, encoder, child); err != nil {
				return err
			}
		}
		output.WriteByte(']')
	case Object:
		output.WriteByte('{')
		for index, member := range value.Obj {
			if index > 0 {
				output.WriteByte(',')
			}
			if err := writeJSONString(output, encoder, member.Key); err != nil {
				return err
			}
			output.WriteByte(':')
			if err := encodeCompact(output, encoder, member.Value); err != nil {
				return err
			}
		}
		output.WriteByte('}')
	default:
		return errors.New("unknown JSON kind")
	}
	return nil
}

func encodeValue(output *bytes.Buffer, encoder *json.Encoder, value *Value, depth int) error {
	if value == nil {
		return errors.New("nil JSON value")
	}
	switch value.Kind {
	case Null:
		output.WriteString("null")
	case Bool:
		output.WriteString(strconv.FormatBool(value.Bool))
	case Number:
		output.WriteString(value.Num.String())
	case String:
		return writeJSONString(output, encoder, value.Str)
	case Array:
		if len(value.Arr) == 0 {
			output.WriteString("[]")
			return nil
		}
		output.WriteString("[\n")
		for index, child := range value.Arr {
			writeIndent(output, depth+1)
			if err := encodeValue(output, encoder, child, depth+1); err != nil {
				return err
			}
			if index+1 < len(value.Arr) {
				output.WriteByte(',')
			}
			output.WriteByte('\n')
		}
		writeIndent(output, depth)
		output.WriteByte(']')
	case Object:
		if len(value.Obj) == 0 {
			output.WriteString("{}")
			return nil
		}
		output.WriteString("{\n")
		for index, member := range value.Obj {
			writeIndent(output, depth+1)
			if err := writeJSONString(output, encoder, member.Key); err != nil {
				return err
			}
			output.WriteString(": ")
			if err := encodeValue(output, encoder, member.Value, depth+1); err != nil {
				return err
			}
			if index+1 < len(value.Obj) {
				output.WriteByte(',')
			}
			output.WriteByte('\n')
		}
		writeIndent(output, depth)
		output.WriteByte('}')
	default:
		return errors.New("unknown JSON kind")
	}
	return nil
}

func writeJSONString(output *bytes.Buffer, encoder *json.Encoder, value string) error {
	if err := encoder.Encode(value); err != nil {
		return err
	}
	// Encode appends a newline. The surrounding object or array owns spacing.
	output.Truncate(output.Len() - 1)
	return nil
}

func writeIndent(output *bytes.Buffer, depth int) {
	for range depth {
		output.WriteString("  ")
	}
}

func (v *Value) At(path []any) (*Value, bool) {
	current := v
	for _, segment := range path {
		switch typed := segment.(type) {
		case string:
			if current.Kind != Object {
				return nil, false
			}
			found := false
			for index := range current.Obj {
				if current.Obj[index].Key == typed {
					current = current.Obj[index].Value
					found = true
					break
				}
			}
			if !found {
				return nil, false
			}
		case int:
			if current.Kind != Array || typed < 0 || typed >= len(current.Arr) {
				return nil, false
			}
			current = current.Arr[typed]
		default:
			return nil, false
		}
	}
	return current, true
}

func (v *Value) ParentObject(path []any) (*Value, string, bool) {
	if len(path) == 0 {
		return nil, "", false
	}
	key, ok := path[len(path)-1].(string)
	if !ok {
		return nil, "", false
	}
	parent, ok := v.At(path[:len(path)-1])
	if !ok || parent.Kind != Object {
		return nil, "", false
	}
	return parent, key, true
}

var simpleJSONPathKey = regexp.MustCompile(`^[A-Za-z_$][A-Za-z0-9_$]*$`)

func FormatPath(path []any) string {
	return PathLabels(nil).Format(path)
}

// PathLabels assigns opaque numbers to private map keys within one report.
// Without a label map, diagnostics use a wildcard instead.
type PathLabels map[string]int

func (labels PathLabels) Format(path []any) string {
	var result strings.Builder
	result.WriteByte('$')
	for index, segment := range path {
		switch typed := segment.(type) {
		case string:
			if index > 0 {
				switch path[index-1] {
				case "predefined", "interface_address", "handshake_for_server_name":
					if labels == nil {
						result.WriteString("[*]")
					} else {
						if labels[typed] == 0 {
							labels[typed] = len(labels) + 1
						}
						fmt.Fprintf(&result, `["entry-%d"]`, labels[typed])
					}
					continue
				}
			}
			if simpleJSONPathKey.MatchString(typed) {
				result.WriteByte('.')
				result.WriteString(typed)
			} else {
				encoded, _ := json.Marshal(typed)
				result.WriteByte('[')
				result.Write(encoded)
				result.WriteByte(']')
			}
		case int:
			fmt.Fprintf(&result, "[%d]", typed)
		}
	}
	return result.String()
}
