package rules

import (
	"encoding/json"
	"strings"

	"github.com/jwmoss/strixhalo-doctor/internal/logevidence"
	"github.com/jwmoss/strixhalo-doctor/internal/model"
)

func mapOf(v any) map[string]any {
	if m, ok := v.(map[string]any); ok && m != nil {
		return m
	}
	return map[string]any{}
}

func sliceOf(v any) []any {
	if s, ok := v.([]any); ok {
		return s
	}
	return nil
}

func number(v any) (float64, bool) {
	switch x := v.(type) {
	case float64:
		return x, true
	case float32:
		return float64(x), true
	case int:
		return float64(x), true
	case int64:
		return float64(x), true
	case uint64:
		return float64(x), true
	case json.Number:
		f, err := x.Float64()
		return f, err == nil
	}
	return 0, false
}

func numFromMap(m map[string]any, key string) (float64, bool) {
	return number(m[key])
}

func stringVal(v any) string {
	if s, ok := v.(string); ok {
		return s
	}
	return ""
}

func boolVal(v any) bool {
	if b, ok := v.(bool); ok {
		return b
	}
	return false
}

func stringList(v any) []string {
	out := []string{}
	for _, item := range sliceOf(v) {
		if s, ok := item.(string); ok {
			out = append(out, s)
		}
	}
	return out
}

func firstGPU(report *model.ScanReport) map[string]any {
	if gpus := sliceOf(report.GPU["gpus"]); len(gpus) > 0 {
		if m, ok := gpus[0].(map[string]any); ok {
			return m
		}
	}
	return report.GPU
}

func gfxTarget(report *model.ScanReport) string {
	amdgpu := mapOf(report.GPU["amdgpu"])
	if target := stringVal(amdgpu["gfx_target"]); target != "" {
		return target
	}
	return ""
}

func pythonInfo(report *model.ScanReport) map[string]any {
	return mapOf(report.ROCm["python"])
}

func backendString(p model.ProcessInfo) string {
	if p.DetectedBackend == nil {
		return ""
	}
	return *p.DetectedBackend
}

func carriedOver(report *model.ScanReport, ruleID string) []model.Finding {
	if report.LogEvidence != nil {
		return nil
	}
	for _, v := range report.Logs {
		if v != "" {
			return nil
		}
	}
	out := []model.Finding{}
	for _, f := range report.Findings {
		if f.RuleID != ruleID {
			continue
		}
		copyF := f
		copyF.Evidence = append(append([]string{}, f.Evidence...), logevidence.CarriedOverNote)
		out = append(out, copyF)
	}
	return out
}

func containsAny(s string, needles []string) bool {
	low := strings.ToLower(s)
	for _, n := range needles {
		if strings.Contains(low, strings.ToLower(n)) {
			return true
		}
	}
	return false
}
