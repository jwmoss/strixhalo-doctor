package rules

import (
	"fmt"
	"sort"
	"strings"

	"github.com/jwmoss/strixhalo-doctor/internal/logevidence"
	"github.com/jwmoss/strixhalo-doctor/internal/model"
)

var heavyBackends = map[string]bool{
	"vllm": true, "sglang": true, "llama.cpp": true, "ollama": true,
	"comfyui": true, "halogen": true, "maya": true, "gufo": true,
}

const heavyRSSKB = 1_000_000

func isContainerCgroup(cgroup string) bool {
	for _, marker := range []string{"libpod-", "docker-", "crio-", "containerd-", ".scope/container", "libpod-"} {
		if strings.Contains(cgroup, marker) {
			return true
		}
	}
	return false
}

func instanceRoot(proc model.ProcessInfo, byPID map[int]model.ProcessInfo) int {
	root := proc.PID
	seen := map[int]bool{proc.PID: true}
	ppid := proc.PPID
	for ppid != nil && !seen[*ppid] {
		parent, ok := byPID[*ppid]
		if !ok {
			break
		}
		seen[parent.PID] = true
		if backendString(parent) == backendString(proc) {
			root = parent.PID
		}
		ppid = parent.PPID
	}
	return root
}

func instanceKey(proc model.ProcessInfo, byPID map[int]model.ProcessInfo, legacy bool) string {
	if legacy {
		return "0"
	}
	if proc.Cgroup != "" && isContainerCgroup(proc.Cgroup) {
		return "cgroup:" + proc.Cgroup
	}
	return fmt.Sprintf("pid:%d", instanceRoot(proc, byPID))
}

func evalBackendMultipleHeavy(report *model.ScanReport) []model.Finding {
	heavy := []model.ProcessInfo{}
	for _, p := range report.Processes {
		b := backendString(p)
		if !heavyBackends[b] {
			continue
		}
		if p.RSSKB == nil || *p.RSSKB < heavyRSSKB {
			continue
		}
		heavy = append(heavy, p)
	}
	legacy := true
	for _, p := range report.Processes {
		if p.PPID != nil {
			legacy = false
			break
		}
	}
	byPID := map[int]model.ProcessInfo{}
	for _, p := range report.Processes {
		byPID[p.PID] = p
	}
	groups := map[string]map[string][]model.ProcessInfo{}
	for _, p := range heavy {
		b := backendString(p)
		if groups[b] == nil {
			groups[b] = map[string][]model.ProcessInfo{}
		}
		key := instanceKey(p, byPID, legacy)
		groups[b][key] = append(groups[b][key], p)
	}
	instanceCount := 0
	for _, instances := range groups {
		instanceCount += len(instances)
	}
	if instanceCount < 2 {
		return nil
	}
	evidence := []string{}
	totalRSS := 0.0
	names := make([]string, 0, len(groups))
	for name := range groups {
		names = append(names, name)
	}
	sort.Strings(names)
	for _, name := range names {
		instances := groups[name]
		procs := []model.ProcessInfo{}
		for _, members := range instances {
			procs = append(procs, members...)
		}
		rss := 0.0
		for _, p := range procs {
			if p.RSSKB != nil {
				rss += float64(*p.RSSKB)
			}
		}
		rssGB := rss / (1024 * 1024)
		totalRSS += rssGB
		instanceText := ""
		if !legacy {
			instanceText = fmt.Sprintf("%d instance(s), ", len(instances))
		}
		evidence = append(evidence, fmt.Sprintf("%s: %s%d process(es), %.1f GB RSS", name, instanceText, len(procs), rssGB))
	}
	evidence = append(evidence, fmt.Sprintf("Total heavy backend RSS: %.1f GB", totalRSS))
	return []model.Finding{{
		RuleID:     "backend.multiple_heavy_models",
		Title:      "Multiple heavy model servers running",
		Severity:   "warning",
		Confidence: "medium",
		Evidence:   evidence,
		Explanation: "Two or more heavy model servers are running at the same time, either different backends or " +
			"separate instances of the same one. They compete for unified memory and GPU time on Strix Halo.",
		RecommendedActions: []string{
			"Stop idle model servers.",
			"Use a model swapper or router instead of keeping all models resident.",
			"Re-run strixhalo-doctor scan with only one workload active.",
		},
		SourceNote: "Process RSS and backend detection across the process tree.",
	}}
}

func evalBackendKVCacheOOM(report *model.ScanReport) []model.Finding {
	lines := logevidence.LinesFor(report, logevidence.SignalKVCacheOOM)
	if len(lines) == 0 {
		return carriedOver(report, "backend.kv_cache_oom")
	}
	evidence := []string{}
	for i, e := range lines {
		if i >= 5 {
			break
		}
		evidence = append(evidence, "System journal: "+truncate(e.Line, 200))
	}
	return []model.Finding{{
		RuleID:     "backend.kv_cache_oom",
		Title:      "vLLM had no memory left for a KV cache",
		Severity:   "critical",
		Confidence: "high",
		Evidence:   evidence,
		Explanation: "vLLM reported 'No available memory for the cache blocks'. Model weights, activation memory, " +
			"and graph capture used the whole memory budget, so the engine cannot serve requests. On Strix Halo " +
			"this is usually unified memory or GTT exhaustion rather than a separate VRAM pool.",
		RecommendedActions: []string{
			"Read the vLLM startup log lines about model weights, available KV cache memory, and graph memory.",
			"If graph memory is large, add --enforce-eager or lower --max-num-seqs.",
			"If weights are large, use a smaller or more quantized model.",
			"Check MemAvailable, GTT usage, and the TTM limit before raising gpu_memory_utilization.",
		},
		SourceNote: "vLLM 'No available memory for the cache blocks' in the system journal.",
	}}
}

func evalBackendHIPOOM(report *model.ScanReport) []model.Finding {
	lines := logevidence.LinesFor(report, logevidence.SignalBackendOOM)
	if len(lines) == 0 {
		return carriedOver(report, "backend.hip_oom")
	}
	evidence := []string{}
	for i, e := range lines {
		if i >= 5 {
			break
		}
		evidence = append(evidence, "System journal: "+truncate(e.Line, 200))
	}
	return []model.Finding{{
		RuleID:     "backend.hip_oom",
		Title:      "Inference backend reported an out-of-memory error",
		Severity:   "critical",
		Confidence: "high",
		Evidence:   evidence,
		Explanation: "A model server logged a HIP, ROCm, Vulkan, or generic out-of-memory error. The backend could " +
			"not allocate GPU or unified memory for weights, KV cache, or a request.",
		RecommendedActions: []string{
			"Reduce model size, context length, batch size, or KV cache allocation.",
			"Stop other GPU workloads and check MemAvailable and GTT usage.",
			"Check the TTM limit and the backend's memory-related settings.",
		},
		SourceNote: "Backend out-of-memory messages in the system journal.",
	}}
}
