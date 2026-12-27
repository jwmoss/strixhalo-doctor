package logevidence

import (
	"regexp"
	"strings"

	"github.com/jwmoss/strixhalo-doctor/internal/model"
)

const (
	SignalOOMKill     = "oom_kill"
	SignalAMDGPUError = "amdgpu_error"
	SignalNPUError    = "npu_error"
	SignalThermal     = "thermal"
	SignalTTMOOM      = "ttm_oom"
	SignalKVCacheOOM  = "kv_cache_oom"
	SignalBackendOOM  = "backend_oom"
	MaxLinesPerKind   = 100
	MaxLineChars      = 1024
	CarriedOverNote   = "Carried over from the original scan: its raw logs were not saved, so this was not re-checked."
)

var (
	oomKillRE      = regexp.MustCompile(`(?i)(Memory cgroup )?Out of memory: Killed process ([0-9]+) \((.*?)\)(?:[\s,]|$)`)
	errorWordRE    = regexp.MustCompile(`(?i)\b(reset|timeout|timed out|fault|failed|failure|error|hang|hung|invalid|corrupt|evict\w*|fence|oom)\b|page fault|VM_L2`)
	ttmOOMRE       = regexp.MustCompile(`(?i)(out of memory|failed to allocate|no memory|allocation failed)`)
	kvCacheRE      = regexp.MustCompile(`(?i)no available memory for (?:the )?cache blocks`)
	vllmRE         = regexp.MustCompile(`(?i)vllm`)
	backendOOMRE   = regexp.MustCompile(`(?i)(out of memory|hiperroroutofmemory|hip error: out of memory|cuda out of memory|ggml_vulkan.*out of memory)`)
	backendWordRE  = regexp.MustCompile(`(?i)(vllm|llama|ollama|sglang|halogen|maya|gufo|hip|rocm|vulkan|ggml)`)
	syslogKernelRE = regexp.MustCompile(`^\S+ [ \d]?\d \d{2}:\d{2}:\d{2} \S+ kernel: `)
	dmesgPrefixRE  = regexp.MustCompile(`^\[[^\]]*\]\s*`)
)

var thermalKeywords = []string{
	"thermal shutdown", "over temperature", "overheat", "thermal event",
	"critical temperature", "thermal trip", "gpu thermal",
}

func truncateLine(line string) string {
	line = strings.TrimSpace(line)
	if len(line) > MaxLineChars {
		return line[:MaxLineChars]
	}
	return line
}

func KernelMessage(line string) string {
	if loc := syslogKernelRE.FindStringIndex(line); loc != nil {
		return line[loc[1]:]
	}
	return dmesgPrefixRE.ReplaceAllString(line, "")
}

func signalsForKernel(line string) []string {
	out := []string{}
	if oomKillRE.MatchString(line) {
		out = append(out, SignalOOMKill)
	}
	low := strings.ToLower(line)
	if strings.Contains(low, "amdgpu") && errorWordRE.MatchString(line) {
		out = append(out, SignalAMDGPUError)
	}
	if strings.Contains(low, "amdxdna") && errorWordRE.MatchString(line) {
		out = append(out, SignalNPUError)
	}
	if (strings.Contains(low, "ttm") || strings.Contains(low, "amdgpu")) && ttmOOMRE.MatchString(line) {
		out = append(out, SignalTTMOOM)
	}
	for _, kw := range thermalKeywords {
		if strings.Contains(low, kw) {
			out = append(out, SignalThermal)
			break
		}
	}
	return out
}

func signalsForJournal(line string) []string {
	// The general journal also carries kernel lines. Kernel OOM kills belong to
	// memory.oom_killer, not to backend allocation failures.
	if syslogKernelRE.MatchString(line) || oomKillRE.MatchString(line) {
		return nil
	}
	out := []string{}
	if kvCacheRE.MatchString(line) && vllmRE.MatchString(line) {
		out = append(out, SignalKVCacheOOM)
	} else if backendOOMRE.MatchString(line) && backendWordRE.MatchString(line) {
		out = append(out, SignalBackendOOM)
	}
	return out
}

func kindKey(line, signal string) string {
	if signal == SignalOOMKill {
		if m := oomKillRE.FindStringSubmatch(line); len(m) == 4 {
			if m[1] != "" {
				return signal + ":cgroup"
			}
		}
	}
	return signal
}

func extract(lines []struct{ source, line string }) []model.LogEvidence {
	out := []model.LogEvidence{}
	seen := map[string]bool{}
	counts := map[string]int{}
	for _, item := range lines {
		line := truncateLine(item.line)
		if line == "" {
			continue
		}
		keyText := line
		if item.source == "kernel" {
			keyText = KernelMessage(line)
		}
		var signals []string
		if item.source == "kernel" {
			signals = signalsForKernel(line)
		} else {
			signals = signalsForJournal(line)
		}
		for _, signal := range signals {
			key := signal + "\x00" + keyText
			kind := kindKey(line, signal)
			if seen[key] || counts[kind] >= MaxLinesPerKind {
				continue
			}
			seen[key] = true
			counts[kind]++
			out = append(out, model.LogEvidence{Source: item.source, Signal: signal, Line: line})
		}
	}
	return out
}

func ExtractKernel(texts []string) []model.LogEvidence {
	lines := []struct{ source, line string }{}
	for _, text := range texts {
		for _, line := range strings.Split(text, "\n") {
			lines = append(lines, struct{ source, line string }{"kernel", line})
		}
	}
	return extract(lines)
}

func ExtractJournal(text string) []model.LogEvidence {
	lines := []struct{ source, line string }{}
	for _, line := range strings.Split(text, "\n") {
		lines = append(lines, struct{ source, line string }{"journal", line})
	}
	return extract(lines)
}

func legacyEvidence(logs map[string]string) []model.LogEvidence {
	lines := []struct{ source, line string }{}
	for _, line := range strings.Split(logs["dmesg_tail"], "\n") {
		lines = append(lines, struct{ source, line string }{"kernel", line})
	}
	for _, line := range strings.Split(logs["journal_tail"], "\n") {
		source := "journal"
		if syslogKernelRE.MatchString(strings.TrimSpace(line)) {
			source = "kernel"
		}
		lines = append(lines, struct{ source, line string }{source, line})
	}
	return extract(lines)
}

func LinesFor(report *model.ScanReport, signal string) []model.LogEvidence {
	var evidence []model.LogEvidence
	if report.LogEvidence != nil {
		evidence = *report.LogEvidence
	} else {
		evidence = legacyEvidence(report.Logs)
	}
	out := []model.LogEvidence{}
	for _, e := range evidence {
		if e.Signal != signal {
			continue
		}
		if e.Source == "kernel" {
			found := false
			for _, s := range signalsForKernel(e.Line) {
				if s == signal {
					found = true
					break
				}
			}
			if !found {
				continue
			}
		} else if e.Source == "journal" {
			found := false
			for _, s := range signalsForJournal(e.Line) {
				if s == signal {
					found = true
					break
				}
			}
			if !found {
				continue
			}
		} else {
			continue
		}
		out = append(out, e)
	}
	return out
}

func ParseOOMKill(line string) (pid, name string, cgroup, ok bool) {
	m := oomKillRE.FindStringSubmatch(line)
	if len(m) != 4 {
		return "", "", false, false
	}
	return m[2], m[3], m[1] != "", true
}

func IsHardAMDGPUError(line string) bool {
	low := strings.ToLower(line)
	return strings.Contains(low, "gpu reset") || strings.Contains(low, "ring") &&
		(strings.Contains(low, "timeout") || strings.Contains(low, "reset")) ||
		strings.Contains(low, "page fault") || strings.Contains(low, "vm_l2") ||
		strings.Contains(low, "hang") || strings.Contains(low, "hung")
}
