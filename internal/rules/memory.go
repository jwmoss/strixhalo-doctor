package rules

import (
	"fmt"
	"sort"

	"github.com/jwmoss/strixhalo-doctor/internal/logevidence"
	"github.com/jwmoss/strixhalo-doctor/internal/model"
)

func evalMemoryUMAPressure(report *model.ScanReport) []model.Finding {
	mem := report.Memory
	if mem == nil {
		return nil
	}
	warn := false
	critical := false
	evidence := []string{}
	memAvailGB := 0.0
	memTotalGB := 0.0
	if mem.MemAvailableKB != nil {
		memAvailGB = float64(*mem.MemAvailableKB) / (1024 * 1024)
		evidence = append(evidence, fmt.Sprintf("MemAvailable %.1f GB", memAvailGB))
	}
	if mem.MemTotalKB != nil {
		memTotalGB = float64(*mem.MemTotalKB) / (1024 * 1024)
		evidence = append(evidence, fmt.Sprintf("MemTotal %.1f GB", memTotalGB))
	}
	psiSome := 0.0
	psiFull := 0.0
	hasSome, hasFull := false, false
	if v, ok := mem.PSIMemory["some"]["avg10"]; ok {
		psiSome = v
		hasSome = true
	}
	if v, ok := mem.PSIMemory["full"]["avg10"]; ok {
		psiFull = v
		hasFull = true
		evidence = append(evidence, fmt.Sprintf("memory PSI full avg10 %.1f%%", psiFull))
	}
	swapUsedGB := 0.0
	hasSwap := false
	if mem.SwapTotalKB != nil && mem.SwapFreeKB != nil {
		usedKB := *mem.SwapTotalKB - *mem.SwapFreeKB
		swapUsedGB = float64(usedKB) / (1024 * 1024)
		hasSwap = true
		if swapUsedGB > 0.1 {
			evidence = append(evidence, fmt.Sprintf("swap used %.1f GB", swapUsedGB))
		}
	}
	if mem.MemAvailableKB != nil {
		if memAvailGB < 8 {
			critical = true
		} else if memAvailGB < 16 {
			warn = true
		}
		if memTotalGB > 0 && memAvailGB/memTotalGB < 0.15 {
			warn = true
		}
	}
	if hasFull {
		if psiFull >= 5.0 {
			critical = true
		} else if psiFull >= 1.0 {
			warn = true
		}
	}
	if hasSome && psiSome >= 10.0 {
		warn = true
		evidence = append(evidence, fmt.Sprintf("memory PSI some avg10 %.1f%%", psiSome))
	}
	if hasSwap && swapUsedGB > 8 {
		warn = true
	}
	if !warn && !critical {
		return nil
	}
	return []model.Finding{{
		RuleID:     "memory.uma_pressure",
		Title:      "Unified memory pressure elevated",
		Severity:   severity(critical, warn),
		Confidence: "medium",
		Evidence:   evidence,
		Explanation: "Available memory is low, swap use is high, or the kernel reports memory pressure. " +
			"On Strix Halo the CPU and GPU share one unified memory pool, so model weights, KV cache, GTT mappings, " +
			"and every process on the host draw from the same budget.",
		RecommendedActions: []string{
			"Reduce the model server memory budget (for example gpu_memory_utilization, context length, or KV cache slots).",
			"Unload idle models or stop idle containers before starting another engine.",
			"Check GPU GTT usage and the TTM limit; a large model can pin tens of GB of unified memory.",
			"Treat swap as a safety net, not a performance fix.",
		},
		SourceNote: "Linux MemAvailable, PSI, and swap signals with Strix Halo unified memory behavior.",
	}}
}

func severity(critical, warn bool) string {
	if critical {
		return "critical"
	}
	if warn {
		return "warning"
	}
	return "info"
}

func evalMemoryGTTPressure(report *model.ScanReport) []model.Finding {
	gpu := firstGPU(report)
	total, okTotal := numFromMap(gpu, "gtt_total_bytes")
	used, okUsed := numFromMap(gpu, "gtt_used_bytes")
	if !okTotal || !okUsed || total <= 0 {
		return nil
	}
	ratio := used / total
	if ratio < 0.80 {
		return nil
	}
	sev := "warning"
	if ratio >= 0.90 {
		sev = "critical"
	}
	return []model.Finding{{
		RuleID:     "memory.gtt_pressure",
		Title:      "GPU GTT memory near the TTM limit",
		Severity:   sev,
		Confidence: "medium",
		Evidence: []string{
			fmt.Sprintf("GTT used %.1f GB of %.1f GB (%.1f%%)", used/(1024*1024*1024), total/(1024*1024*1024), ratio*100),
		},
		Explanation: "On Strix Halo the GPU maps system RAM through GTT. When GTT use approaches the TTM limit, " +
			"new allocations, KV cache growth, or model loading can fail even if some system memory looks free.",
		RecommendedActions: []string{
			"Reduce model size, context length, or KV cache allocation.",
			"Stop other GPU workloads or containers.",
			"Only raise ttm.pages_limit when system RAM has enough free headroom, then reboot.",
		},
		SourceNote: "amdgpu mem_info_gtt_used and mem_info_gtt_total sysfs attributes.",
	}}
}

func evalMemoryUMACarveout(report *model.ScanReport) []model.Finding {
	gpu := firstGPU(report)
	vramTotal, ok := numFromMap(gpu, "vram_total_bytes")
	if !ok || vramTotal <= 0 {
		return nil
	}
	memTotal := 0.0
	if report.Memory != nil && report.Memory.MemTotalKB != nil {
		memTotal = float64(*report.Memory.MemTotalKB) * 1024
	}
	const largeCarveout = 8 * 1024 * 1024 * 1024
	if vramTotal <= largeCarveout && (memTotal <= 0 || vramTotal <= memTotal*0.25) {
		return nil
	}
	evidence := []string{fmt.Sprintf("VRAM carveout %.1f GB", vramTotal/(1024*1024*1024))}
	if memTotal > 0 {
		evidence = append(evidence, fmt.Sprintf("system RAM %.1f GB", memTotal/(1024*1024*1024)))
	}
	return []model.Finding{{
		RuleID:     "memory.uma_carveout_large",
		Title:      "Large BIOS UMA frame buffer carveout",
		Severity:   "warning",
		Confidence: "medium",
		Evidence:   evidence,
		Explanation: "Strix Halo shares RAM between CPU and GPU. A large dedicated VRAM carveout reduces the memory " +
			"available to Linux and to dynamic GTT allocations. Most local-inference setups work best with the BIOS " +
			"UMA frame buffer set to its minimum and let GTT manage GPU memory.",
		RecommendedActions: []string{
			"Set the BIOS UMA frame buffer (or dedicated GPU memory) to the minimum supported size, often 2 GB.",
			"Keep ttm.pages_limit large enough for the models you run, and reboot after changing firmware settings.",
			"Re-run strixhalo-doctor scan after the reboot.",
		},
		SourceNote: "Strix Halo BIOS UMA frame buffer behavior and amdgpu mem_info_vram_total.",
	}}
}

func evalMemoryTTMLimit(report *model.ScanReport) []model.Finding {
	osMap := report.OS
	pages, ok := numFromMap(osMap, "ttm_pages_limit")
	if !ok || pages <= 0 {
		return nil
	}
	limitBytes := pages * 4096
	memTotalBytes := 0.0
	if report.Memory != nil && report.Memory.MemTotalKB != nil {
		memTotalBytes = float64(*report.Memory.MemTotalKB) * 1024
	}
	if memTotalBytes <= 0 {
		return nil
	}
	ratio := limitBytes / memTotalBytes
	if ratio >= 0.50 {
		return nil
	}
	sev := "warning"
	if ratio < 0.25 {
		sev = "critical"
	}
	return []model.Finding{{
		RuleID:     "memory.ttm_limit_low",
		Title:      "TTM GPU memory limit is low for the installed RAM",
		Severity:   sev,
		Confidence: "high",
		Evidence: []string{
			fmt.Sprintf("ttm.pages_limit=%d maps %.1f GB (%.1f%% of %.1f GB system RAM)", int64(pages), limitBytes/(1024*1024*1024), ratio*100, memTotalBytes/(1024*1024*1024)),
		},
		Explanation: "The TTM page limit caps how much system RAM the amdgpu driver can map for the GPU. " +
			"A limit below half of installed RAM can prevent large models, KV caches, or GTT buffers from loading.",
		RecommendedActions: []string{
			fmt.Sprintf("If the host needs large GPU allocations, set ttm.pages_limit to about 90%% of RAM (%d pages for this host) in the kernel command line.", int64(memTotalBytes*0.9/4096)),
			"Set ttm.page_pool_size to the same value on kernels that support it.",
			"Reboot after changing kernel parameters and re-run strixhalo-doctor scan.",
		},
		SourceNote: "Strix Halo TTM/GTT configuration; /sys/module/ttm/parameters/pages_limit.",
	}}
}

func evalMemoryOOMKiller(report *model.ScanReport) []model.Finding {
	lines := logevidence.LinesFor(report, logevidence.SignalOOMKill)
	if len(lines) == 0 {
		return carriedOver(report, "memory.oom_killer")
	}
	type kill struct {
		pid    string
		name   string
		cgroup bool
		line   string
	}
	kills := []kill{}
	for _, e := range lines {
		pid, name, cgroup, ok := logevidence.ParseOOMKill(e.Line)
		if !ok {
			continue
		}
		kills = append(kills, kill{pid: pid, name: name, cgroup: cgroup, line: e.Line})
	}
	if len(kills) == 0 {
		return nil
	}
	sort.SliceStable(kills, func(i, j int) bool { return !kills[i].cgroup && kills[j].cgroup })
	hostKills := 0
	evidence := []string{}
	for i, k := range kills {
		if i >= 5 {
			break
		}
		prefix := "Kernel OOM killer"
		if k.cgroup {
			prefix = "Container memory limit"
		} else {
			hostKills++
		}
		evidence = append(evidence, fmt.Sprintf("%s killed %s (pid %s)", prefix, k.name, k.pid))
	}
	if len(kills) > 5 {
		evidence = append(evidence, fmt.Sprintf("At least %d more OOM kill(s) since boot", len(kills)-5))
	}
	sev := "warning"
	if hostKills > 0 {
		sev = "critical"
	}
	explanation := "A container or service hit its own memory limit and the kernel killed a process inside it. The host as a whole may still have free memory."
	actions := []string{
		"Raise or remove the memory limit on the container or service that was killed.",
		"Or reduce the workload's memory use (model size, context length, batch size).",
	}
	if hostKills > 0 {
		explanation = "The Linux kernel ran out of memory and killed a process to recover. On Strix Halo the CPU and GPU share one unified memory pool, so a model server, its KV cache, and everything else on the box draw from the same budget."
		actions = []string{
			"Check whether the killed process was your model server; if so, it is no longer running.",
			"Lower the model server memory budget, context length, or KV cache size.",
			"Stop other models or heavy processes before starting the server again.",
			"Re-run strixhalo-doctor scan while the workload runs to see current memory pressure.",
		}
	}
	return []model.Finding{{
		RuleID:             "memory.oom_killer",
		Title:              "The kernel killed a process for running out of memory",
		Severity:           sev,
		Confidence:         "high",
		Evidence:           evidence,
		Explanation:        explanation,
		RecommendedActions: actions,
		SourceNote:         "Kernel 'Out of memory: Killed process' messages in this boot's kernel log.",
	}}
}
