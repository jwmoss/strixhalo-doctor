package rules

import (
	"fmt"

	"github.com/jwmoss/strixhalo-doctor/internal/model"
)

type Rule struct {
	ID string
	Fn func(*model.ScanReport) []model.Finding
}

func RunRules(report *model.ScanReport) []model.Finding {
	findings := []model.Finding{}
	for _, rule := range allRules() {
		findings = append(findings, runRule(rule, report)...)
	}
	model.SortFindings(findings)
	return findings
}

func runRule(rule Rule, report *model.ScanReport) (findings []model.Finding) {
	defer func() {
		if r := recover(); r != nil {
			findings = []model.Finding{{
				RuleID:      "rule.error." + rule.ID,
				Title:       "Rule " + rule.ID + " errored",
				Severity:    "info",
				Confidence:  "low",
				Evidence:    []string{fmt.Sprintf("panic: %v", r)},
				Explanation: "Rule panicked during evaluation.",
			}}
		}
	}()
	return rule.Fn(report)
}

func RuleCount() int {
	return len(allRules())
}

func allRules() []Rule {
	return []Rule{
		{ID: "memory.uma_pressure", Fn: evalMemoryUMAPressure},
		{ID: "memory.gtt_pressure", Fn: evalMemoryGTTPressure},
		{ID: "memory.uma_carveout_large", Fn: evalMemoryUMACarveout},
		{ID: "memory.ttm_limit_low", Fn: evalMemoryTTMLimit},
		{ID: "memory.oom_killer", Fn: evalMemoryOOMKiller},
		{ID: "thermal.shutdown_risk", Fn: evalThermalShutdownRisk},
		{ID: "power.gpu_clock_stuck", Fn: evalPowerGPUClock},
		{ID: "gpu.amdgpu_error", Fn: evalGPUAMDGPUError},
		{ID: "gpu.ttm_oom", Fn: evalGPUTTMOOM},
		{ID: "gpu.npu_error", Fn: evalGPUNPUError},
		{ID: "gpu.npu_unavailable", Fn: evalGPUNPUUnavailable},
		{ID: "gpu.device_permissions", Fn: evalGPUDevicePermissions},
		{ID: "runtime.container_runtime_missing", Fn: evalRuntimeMissing},
		{ID: "runtime.container_unreachable", Fn: evalRuntimeUnreachable},
		{ID: "runtime.container_gpu_access", Fn: evalRuntimeContainerAccess},
		{ID: "backend.multiple_heavy_models", Fn: evalBackendMultipleHeavy},
		{ID: "backend.kv_cache_oom", Fn: evalBackendKVCacheOOM},
		{ID: "backend.hip_oom", Fn: evalBackendHIPOOM},
		{ID: "rocm.torch_cpu_only", Fn: evalROCmTorchCPUOnly},
		{ID: "rocm.torch_missing_gfx1151", Fn: evalROCmTorchMissingArch},
		{ID: "rocm.torch_unavailable", Fn: evalROCmTorchUnavailable},
		{ID: "rocm.hsa_override_mismatch", Fn: evalROCmHSAOverride},
		{ID: "rocm.toolkit_gfx_mismatch", Fn: evalROCmToolkitMismatch},
		{ID: "network.nic_link_below_1g", Fn: evalNetworkNICLink},
	}
}
