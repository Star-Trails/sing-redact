package redact

import (
	"errors"
	"fmt"
	"strings"

	"github.com/MoeForge/moego/ojson"
	"github.com/Star-Trails/sing-redact/internal/jsonx"
	"github.com/Star-Trails/sing-redact/internal/report"
)

type Mode string

const (
	ModeCredentials Mode = "credentials"
	ModeShare       Mode = "share"
	ModeStrict      Mode = "strict"
)

func ParseMode(value string) (Mode, error) {
	mode := Mode(strings.ToLower(value))
	switch mode {
	case ModeCredentials, ModeShare, ModeStrict:
		return mode, nil
	default:
		return "", fmt.Errorf("invalid mode %q; expected credentials, share, or strict", value)
	}
}

type Engine struct{}

type Operation struct {
	Kind     string
	Path     []any
	Action   string
	Category string
}

func NewEngine() (*Engine, error) {
	return &Engine{}, nil
}

func (e *Engine) Plan(root *jsonx.Value, mode Mode) ([]Operation, error) {
	if root == nil || root.Kind != jsonx.Object {
		return nil, errors.New("sing-box configuration root must be an object")
	}
	res, err := root.OJSON()
	if err != nil {
		return nil, fmt.Errorf("prepare ojson view: %w", err)
	}
	return e.PlanOJSON(res, mode)
}

func (e *Engine) PlanOJSON(root ojson.Result, mode Mode) ([]Operation, error) {
	if !root.IsObject() {
		return nil, errors.New("sing-box configuration root must be an object")
	}
	switch mode {
	case ModeCredentials, ModeShare, ModeStrict:
	default:
		return nil, fmt.Errorf("invalid mode %q; expected credentials, share, or strict", mode)
	}
	var ops []Operation
	path := make([]any, 0, 16)
	scanOJSON(mode, root, &path, "", &ops)
	return ops, nil
}

func Apply(root *jsonx.Value, operations []Operation) ([]report.Finding, error) {
	mapper := NewMapper()
	labels := make(jsonx.PathLabels)
	findings := make([]report.Finding, 0, len(operations))
	mutated := false
	for _, operation := range operations {
		if operation.Kind != "value" {
			continue
		}
		value, exists := root.At(operation.Path)
		if !exists {
			return nil, fmt.Errorf("redaction path no longer exists: %s", jsonx.FormatPath(operation.Path))
		}
		if mapper.replace(operation.Action, value) {
			mutated = true
			findings = append(findings, report.Finding{Category: operation.Category, Path: labels.Format(operation.Path)})
		}
	}
	for _, operation := range operations {
		if operation.Kind != "key" {
			continue
		}
		parent, original, exists := root.ParentObject(operation.Path)
		if !exists {
			return nil, fmt.Errorf("redaction key path no longer exists: %s", jsonx.FormatPath(operation.Path))
		}
		memberIndex := -1
		for index := range parent.Obj {
			if parent.Obj[index].Key == original {
				memberIndex = index
				break
			}
		}
		if memberIndex < 0 {
			return nil, fmt.Errorf("redaction key no longer exists: %s", jsonx.FormatPath(operation.Path))
		}
		replacement := mapper.objectKey(operation.Action, original)
		if replacement == original {
			continue
		}
		replacement = collisionSafeKey(parent, memberIndex, replacement)
		parent.Obj[memberIndex].Key = replacement
		mutated = true
		findings = append(findings, report.Finding{Category: operation.Category, Path: labels.Format(operation.Path)})
	}
	if mutated {
		root.InvalidateOJSON()
	}
	return report.Dedupe(findings), nil
}

func collisionSafeKey(parent *jsonx.Value, memberIndex int, candidate string) string {
	available := func(value string) bool {
		for index, member := range parent.Obj {
			if index != memberIndex && member.Key == value {
				return false
			}
		}
		return true
	}
	if available(candidate) {
		return candidate
	}
	for suffix := 2; ; suffix++ {
		var alternate string
		if strings.HasSuffix(candidate, ".redacted.example") {
			alternate = strings.TrimSuffix(candidate, ".redacted.example") + fmt.Sprintf("-%d.redacted.example", suffix)
		} else {
			alternate = fmt.Sprintf("%s-%d", candidate, suffix)
		}
		if available(alternate) {
			return alternate
		}
	}
}
