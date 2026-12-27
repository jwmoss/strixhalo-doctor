package rules

import (
	"fmt"
	"time"

	"github.com/jwmoss/strixhalo-doctor/internal/logevidence"
	"github.com/jwmoss/strixhalo-doctor/internal/model"
)

func evalThermalShutdownRisk(report *model.ScanReport) []model.Finding {
	maxTemp := -1.0
	for _, s := range report.GPUSamples {
		if s.GPUTemperatureC != nil && *s.GPUTemperatureC > maxTemp {
			maxTemp = *s.GPUTemperatureC
		}
	}
	logLines := logevidence.LinesFor(report, logevidence.SignalThermal)
	warn := maxTemp >= 85
	critical := maxTemp >= 90 || len(logLines) > 0
	if !warn && !critical {
		return carriedOver(report, "thermal.shutdown_risk")
	}
	evidence := []string{}
	if maxTemp >= 0 {
		evidence = append(evidence, fmt.Sprintf("Peak GPU temperature %.1f C", maxTemp))
	}
	for i, e := range logLines {
		if i >= 5 {
			break
		}
		evidence = append(evidence, "Kernel log: "+truncate(e.Line, 200))
	}
	if len(logLines) > 5 {
		evidence = append(evidence, fmt.Sprintf("At least %d more thermal kernel message(s) since boot", len(logLines)-5))
	}
	return []model.Finding{{
		RuleID:     "thermal.shutdown_risk",
		Title:      "Thermal risk or shutdown-like behavior",
		Severity:   severity(critical, warn),
		Confidence: "medium",
		Evidence:   evidence,
		Explanation: "The GPU temperature is high or logs suggest a thermal event. Sustained high temperatures " +
			"can cause throttling or automatic shutdown on Strix Halo systems.",
		RecommendedActions: []string{
			"Stop or reduce the current workload.",
			"Improve airflow and clearance around the machine.",
			"Confirm ambient temperature is within the supported range.",
			"Re-run strixhalo-doctor scan under load after cooling.",
		},
		EscalationActions: []string{
			"If shutdowns persist after cooling and firmware updates, inspect the cooling assembly and consider service or RMA.",
		},
		SourceNote: "amdgpu hwmon temperature and thermal messages in this boot's kernel log.",
	}}
}

func truncate(s string, n int) string {
	if len(s) <= n {
		return s
	}
	return s[:n]
}

func consecutiveSamples(prev, cur model.MetricSample) bool {
	if prev.Timestamp == nil || cur.Timestamp == nil {
		return prev.Timestamp == nil && cur.Timestamp == nil
	}
	gap := cur.Timestamp.Sub(*prev.Timestamp)
	return gap > 0 && gap <= 5*time.Second
}

func evalPowerGPUClock(report *model.ScanReport) []model.Finding {
	runs := [][]model.MetricSample{}
	var prev *model.MetricSample
	for i := range report.GPUSamples {
		s := report.GPUSamples[i]
		if s.GPUUtilizationPercent == nil || *s.GPUUtilizationPercent < 80 {
			prev = nil
			continue
		}
		if prev == nil || !consecutiveSamples(*prev, s) {
			runs = append(runs, []model.MetricSample{})
		}
		runs[len(runs)-1] = append(runs[len(runs)-1], s)
		prev = &report.GPUSamples[i]
	}
	if len(runs) == 0 {
		return nil
	}
	best := runs[0]
	for _, r := range runs[1:] {
		if len(r) > len(best) {
			best = r
		}
	}
	if len(best) < 3 {
		return nil
	}
	missing, low, high := 0, 0, 0
	evidence := []string{fmt.Sprintf("Qualifying run: %d consecutive samples at >=80%% GPU utilization", len(best))}
	for i, s := range best {
		clockText := "n/a"
		if s.GPUClockMHz != nil {
			c := *s.GPUClockMHz
			clockText = fmt.Sprintf("%.0f", c)
			if c <= 1000 {
				low++
			} else {
				high++
			}
		} else {
			missing++
		}
		if i < 5 {
			util := 0.0
			if s.GPUUtilizationPercent != nil {
				util = *s.GPUUtilizationPercent
			}
			power := 0.0
			if s.GPUPowerDrawWatts != nil {
				power = *s.GPUPowerDrawWatts
			}
			evidence = append(evidence, fmt.Sprintf("GPU util %.0f%%, power %.1f W, clock %s MHz", util, power, clockText))
		}
	}
	if missing == 0 && high > 0 {
		return nil
	}
	if high == 0 && missing == 0 && low == len(best) {
		return []model.Finding{{
			RuleID:     "power.gpu_clock_stuck",
			Title:      "GPU clock stays low under sustained load",
			Severity:   "critical",
			Confidence: "high",
			Evidence:   evidence,
			Explanation: "The GPU reports high utilization while the graphics clock stays at or below 1000 MHz for " +
				"consecutive samples. Strix Halo idles near 600 MHz and should boost much higher under load; a pinned " +
				"low clock can indicate a power, thermal, firmware, or driver issue.",
			RecommendedActions: []string{
				"Confirm the load is real and sustained, then re-run strixhalo-doctor scan --sample-seconds 15.",
				"Check power_dpm_force_performance_level and power_dpm_state under /sys/class/drm/card0/device.",
				"Check temperatures and cooling, and update firmware, kernel, and ROCm packages.",
				"Reboot before investigating hardware faults.",
			},
			EscalationActions: []string{
				"If the low clock persists after a reboot and firmware updates, collect this report for support.",
			},
			SourceNote: "Strix Halo amdgpu sclk behavior; idle is about 600 MHz and boost can reach about 2900 MHz.",
		}}
	}
	return []model.Finding{{
		RuleID:     "power.gpu_clock_stuck",
		Title:      "GPU clock readings under load are mixed or incomplete",
		Severity:   "warning",
		Confidence: "medium",
		Evidence:   evidence,
		Explanation: fmt.Sprintf("High GPU utilization was sustained, but %d of %d clock readings were missing and %d were above 1000 MHz. "+
			"This does not confirm a pinned low-clock state.", missing, len(best), high),
		RecommendedActions: []string{
			"Collect more samples with strixhalo-doctor scan --sample-seconds 15 while the workload runs.",
			"Compare the clock, power, and utilization readings across samples before changing system settings.",
		},
		SourceNote: "Strix Halo amdgpu sclk sampling.",
	}}
}

func evalGPUAMDGPUError(report *model.ScanReport) []model.Finding {
	lines := logevidence.LinesFor(report, logevidence.SignalAMDGPUError)
	if len(lines) == 0 {
		return carriedOver(report, "gpu.amdgpu_error")
	}
	hard := false
	evidence := []string{}
	for i, e := range lines {
		if i < 5 {
			evidence = append(evidence, "Kernel log: "+truncate(e.Line, 220))
		}
		if logevidence.IsHardAMDGPUError(e.Line) {
			hard = true
		}
	}
	if len(lines) > 5 {
		evidence = append(evidence, fmt.Sprintf("At least %d more amdgpu error message(s) since boot", len(lines)-5))
	}
	sev := "warning"
	confidence := "medium"
	if hard {
		sev = "critical"
		confidence = "high"
	}
	actions := []string{
		"Check the program that was using the GPU at that time and retry the workload.",
		"Update the kernel, linux-firmware, and ROCm userspace to a version that supports gfx1151.",
		"Re-run strixhalo-doctor scan after the update and check whether the error returns.",
	}
	escalation := []string{}
	if hard {
		actions = append([]string{"Save your work and reboot the machine; a GPU reset or ring timeout may leave the GPU unusable."}, actions...)
		escalation = append(escalation, "If the same reset or ring timeout returns after a reboot and updates, include this report in a support request.")
	}
	return []model.Finding{{
		RuleID:             "gpu.amdgpu_error",
		Title:              "AMD GPU driver reported errors",
		Severity:           sev,
		Confidence:         confidence,
		Evidence:           evidence,
		Explanation:        "The amdgpu kernel driver logged an error. On Strix Halo this can come from a GPU reset, ring timeout, page fault, or memory allocation failure, and may break ROCm or Vulkan inference until the GPU recovers.",
		RecommendedActions: actions,
		EscalationActions:  escalation,
		SourceNote:         "amdgpu messages in this boot's kernel log.",
	}}
}

func evalGPUTTMOOM(report *model.ScanReport) []model.Finding {
	lines := logevidence.LinesFor(report, logevidence.SignalTTMOOM)
	if len(lines) == 0 {
		return carriedOver(report, "gpu.ttm_oom")
	}
	evidence := []string{}
	for i, e := range lines {
		if i < 5 {
			evidence = append(evidence, "Kernel log: "+truncate(e.Line, 220))
		}
	}
	if len(lines) > 5 {
		evidence = append(evidence, fmt.Sprintf("At least %d more TTM allocation failure message(s) since boot", len(lines)-5))
	}
	return []model.Finding{{
		RuleID:     "gpu.ttm_oom",
		Title:      "GPU memory allocation failed in TTM",
		Severity:   "critical",
		Confidence: "high",
		Evidence:   evidence,
		Explanation: "The amdgpu/TTM layer could not allocate or map GPU memory. On Strix Halo this usually means " +
			"the model, KV cache, or context exceeds available unified memory or the configured TTM limit.",
		RecommendedActions: []string{
			"Reduce model size, context length, or KV cache allocation.",
			"Stop other GPU workloads and check MemAvailable and GTT usage.",
			"Verify ttm.pages_limit is large enough for the installed RAM, then reboot if you change it.",
		},
		SourceNote: "TTM/amdgpu allocation failure messages in this boot's kernel log.",
	}}
}

func evalGPUNPUError(report *model.ScanReport) []model.Finding {
	lines := logevidence.LinesFor(report, logevidence.SignalNPUError)
	if len(lines) == 0 {
		return carriedOver(report, "gpu.npu_error")
	}
	evidence := []string{}
	for i, e := range lines {
		if i < 5 {
			evidence = append(evidence, "Kernel log: "+truncate(e.Line, 220))
		}
	}
	return []model.Finding{{
		RuleID:      "gpu.npu_error",
		Title:       "AMD NPU driver reported errors",
		Severity:    "warning",
		Confidence:  "medium",
		Evidence:    evidence,
		Explanation: "The amdxdna NPU driver logged an error. NPU-backed features such as Halogen's NPU models may fail until the device recovers.",
		RecommendedActions: []string{
			"Check whether the NPU workload is still running.",
			"Update the kernel and linux-firmware; amdxdna support for Strix Halo is still changing quickly.",
			"Reboot if the NPU device stops responding.",
		},
		SourceNote: "amdxdna messages in this boot's kernel log.",
	}}
}

func evalGPUNPUUnavailable(report *model.ScanReport) []model.Finding {
	npu := mapOf(report.GPU["npu"])
	if !boolVal(npu["present"]) {
		return nil
	}
	devices := sliceOf(npu["devices"])
	problems := []string{}
	evidence := []string{}
	if len(devices) == 0 {
		problems = append(problems, "NPU PCI hardware is present but no /sys/class/accel device is registered")
		evidence = append(evidence, fmt.Sprintf("pci_id=%s driver=%q", stringVal(npu["pci_id"]), stringVal(npu["driver"])))
	}
	for _, item := range devices {
		d := mapOf(item)
		node := stringVal(d["node"])
		driver := stringVal(d["driver"])
		exists := boolVal(d["device_exists"])
		accessible := boolVal(d["accessible"])
		if driver != "amdxdna" {
			problems = append(problems, fmt.Sprintf("%s: driver is %q, expected amdxdna", node, driver))
		}
		if !exists {
			problems = append(problems, fmt.Sprintf("%s: device node %s is missing", node, stringVal(d["device_node"])))
		} else if !accessible {
			problems = append(problems, fmt.Sprintf("%s: device node %s is not accessible to this user", node, stringVal(d["device_node"])))
		}
		evidence = append(evidence, fmt.Sprintf("%s: driver=%s node=%s exists=%t accessible=%t", node, driver, stringVal(d["device_node"]), exists, accessible))
	}
	if len(problems) == 0 {
		return nil
	}
	return []model.Finding{{
		RuleID:      "gpu.npu_unavailable",
		Title:       "AMD NPU is present but not ready",
		Severity:    "warning",
		Confidence:  "high",
		Evidence:    append(problems, evidence...),
		Explanation: "The system exposes an AMD NPU device, but the driver or device node is not ready for the current user.",
		RecommendedActions: []string{
			"Check that the amdxdna kernel module is loaded and the kernel/firmware support the NPU.",
			"Check /dev/accel/accel0 permissions and the render group membership.",
			"Re-run strixhalo-doctor scan after fixing the device.",
		},
		SourceNote: "/sys/class/accel and /dev/accel device state.",
	}}
}

func evalGPUDevicePermissions(report *model.ScanReport) []model.Finding {
	if !boolVal(report.GPU["available"]) {
		return nil
	}
	devices := mapOf(report.GPU["devices"])
	if len(devices) == 0 {
		return nil
	}
	renderNode := stringVal(report.GPU["render_node"])
	if renderNode == "" {
		if minor, ok := numFromMap(mapOf(report.GPU["amdgpu"]), "drm_render_minor"); ok && minor > 0 {
			renderNode = fmt.Sprintf("/dev/dri/renderD%d", int64(minor))
		} else {
			renderNode = "/dev/dri/renderD128"
		}
	}
	required := []string{"/dev/kfd", renderNode}
	problems := []string{}
	evidence := []string{}
	for _, path := range required {
		d := mapOf(devices[path])
		exists := boolVal(d["exists"])
		accessible := boolVal(d["accessible"])
		if !exists {
			problems = append(problems, path+": device node is missing")
		} else if !accessible {
			problems = append(problems, path+": device node is not accessible to this user")
		}
		evidence = append(evidence, fmt.Sprintf("%s: exists=%t accessible=%t mode=%s", path, exists, accessible, stringVal(d["mode"])))
	}
	if len(problems) == 0 {
		return nil
	}
	return []model.Finding{{
		RuleID:      "gpu.device_permissions",
		Title:       "GPU device nodes are missing or not accessible",
		Severity:    "warning",
		Confidence:  "high",
		Evidence:    append(problems, evidence...),
		Explanation: "ROCm and Vulkan workloads need /dev/kfd and a render node under /dev/dri. Missing nodes or missing permissions stop GPU inference from starting.",
		RecommendedActions: []string{
			"Add your user to the render and video groups, then log out and back in.",
			"Check that the amdgpu kernel module is loaded and the device nodes exist.",
			"Re-run strixhalo-doctor scan after fixing permissions.",
		},
		SourceNote: "/dev/kfd and /dev/dri render node access checks.",
	}}
}
