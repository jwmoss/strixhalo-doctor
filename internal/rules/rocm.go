package rules

import (
	"fmt"
	"strings"

	"github.com/jwmoss/strixhalo-doctor/internal/model"
)

func torchImported(py map[string]any) bool {
	if py == nil {
		return false
	}
	ok, _ := py["torch_import_ok"].(bool)
	return ok
}

func evalROCmTorchCPUOnly(report *model.ScanReport) []model.Finding {
	py := pythonInfo(report)
	if !torchImported(py) {
		return nil
	}
	version := stringVal(py["torch_version"])
	hipVal, hasHip := py["torch_hip_version"]
	cudaVal, hasCuda := py["torch_cuda_version"]
	hip := stringVal(hipVal)
	cuda := stringVal(cudaVal)
	avail, hasAvail := py["torch_cuda_available"].(bool)
	cpuTagged := strings.Contains(strings.ToLower(version), "+cpu")
	noGPUAPI := (hasHip && (hipVal == nil || hip == "")) && (hasCuda && (cudaVal == nil || cuda == "")) && hasAvail && !avail
	cudaOnly := hasHip && (hipVal == nil || hip == "") && hasCuda && cuda != ""
	if !cpuTagged && !noGPUAPI && !cudaOnly {
		return nil
	}
	executable := stringVal(py["executable"])
	if executable == "" {
		executable = stringVal(report.ROCm["python_executable"])
	}
	evidence := []string{}
	if executable != "" {
		evidence = append(evidence, "Inspected Python: "+executable)
	}
	evidence = append(evidence,
		fmt.Sprintf("torch %s imported successfully", version),
		fmt.Sprintf("torch.version.hip=%v; torch.version.cuda=%v; torch.cuda.is_available()=%v", hipVal, cudaVal, avail),
	)
	title := "Selected Python has a CPU-only PyTorch build"
	explanation := "PyTorch in the selected Python environment was built without ROCm or CUDA support, so it cannot use the Strix Halo GPU. " +
		"This finding applies only to the inspected interpreter; it does not establish whether a separate container or environment is working."
	if cudaOnly {
		title = "Selected Python has a PyTorch build without ROCm support"
		explanation = "PyTorch in the selected Python environment is an NVIDIA CUDA build, not a ROCm build, so it cannot use the Strix Halo GPU. " +
			"This finding applies only to the inspected interpreter; it does not establish whether a separate container or environment is working."
	}
	return []model.Finding{{
		RuleID:      "rocm.torch_cpu_only",
		Title:       title,
		Severity:    "warning",
		Confidence:  "high",
		Evidence:    evidence,
		Explanation: explanation,
		RecommendedActions: []string{
			"Confirm which Python environment runs your workload. Re-run strixhalo-doctor scan --python /path/to/workload/python to inspect that interpreter.",
			"If this environment is intended for GPU work, install a ROCm PyTorch wheel that supports gfx1151.",
			"If the inspected environment is intentionally CPU-only and GPU work runs elsewhere, this warning can be ignored; check that workload separately.",
		},
		SourceNote: "PyTorch ROCm/CUDA build metadata from the selected Python environment.",
	}}
}

func evalROCmTorchMissingArch(report *model.ScanReport) []model.Finding {
	py := pythonInfo(report)
	if !torchImported(py) {
		return nil
	}
	if stringVal(py["torch_hip_version"]) == "" {
		return nil
	}
	gfx := gfxTarget(report)
	if gfx == "" {
		return nil
	}
	archList := stringList(py["torch_arch_list"])
	if len(archList) == 0 {
		return nil
	}
	found := false
	for _, arch := range archList {
		if strings.HasPrefix(strings.ToLower(arch), strings.ToLower(gfx)) {
			found = true
			break
		}
	}
	if found {
		return nil
	}
	executable := stringVal(py["executable"])
	evidence := []string{
		fmt.Sprintf("torch %s arch list: %s", stringVal(py["torch_version"]), strings.Join(archList, ", ")),
		fmt.Sprintf("GPU gfx target: %s", gfx),
	}
	if executable != "" {
		evidence = append([]string{"Inspected Python: " + executable}, evidence...)
	}
	return []model.Finding{{
		RuleID:     "rocm.torch_missing_gfx1151",
		Title:      "PyTorch ROCm build does not include gfx1151 kernels",
		Severity:   "warning",
		Confidence: "medium",
		Evidence:   evidence,
		Explanation: "This PyTorch build ships no kernels for the Strix Halo gfx1151 architecture. It may fall back to PTX or fail with " +
			"'no kernel image is available for execution on the device'.",
		RecommendedActions: []string{
			"Use a ROCm PyTorch wheel or container that includes gfx1151 kernels.",
			"If building from source, set PYTORCH_ROCM_ARCH=gfx1151.",
			"Do not set HSA_OVERRIDE_GFX_VERSION unless you are using an older ROCm release that lacks native gfx1151 support.",
		},
		SourceNote: "PyTorch torch.cuda.get_arch_list() and KFD gfx target.",
	}}
}

func evalROCmTorchUnavailable(report *model.ScanReport) []model.Finding {
	py := pythonInfo(report)
	if !torchImported(py) {
		return nil
	}
	hip := stringVal(py["torch_hip_version"])
	if hip == "" {
		return nil
	}
	avail, ok := py["torch_cuda_available"].(bool)
	if !ok || avail {
		return nil
	}
	executable := stringVal(py["executable"])
	evidence := []string{
		fmt.Sprintf("torch %s (ROCm %s) imported, but torch.cuda.is_available() is false", stringVal(py["torch_version"]), hip),
	}
	if executable != "" {
		evidence = append([]string{"Inspected Python: " + executable}, evidence...)
	}
	if count, ok := numFromMap(py, "torch_device_count"); ok {
		evidence = append(evidence, fmt.Sprintf("torch.cuda.device_count()=%d", int(count)))
	}
	return []model.Finding{{
		RuleID:     "rocm.torch_unavailable",
		Title:      "ROCm PyTorch cannot see the GPU",
		Severity:   "warning",
		Confidence: "medium",
		Evidence:   evidence,
		Explanation: "PyTorch was built with ROCm, but its GPU API reports no available device. This usually means /dev/kfd or /dev/dri permissions, " +
			"a missing render group, a container without device passthrough, or an unsupported gfx target.",
		RecommendedActions: []string{
			"Check /dev/kfd and /dev/dri/renderD128 permissions and render/video group membership.",
			"If this runs in a container, pass /dev/kfd and /dev/dri and use --group-add keep-groups with rootless Podman.",
			"Run rocminfo to confirm the GPU is visible to ROCm.",
			"Check HSA_OVERRIDE_GFX_VERSION and use a ROCm build that supports gfx1151.",
		},
		SourceNote: "PyTorch ROCm device visibility probe.",
	}}
}

func evalROCmHSAOverride(report *model.ScanReport) []model.Finding {
	env := mapOf(report.ROCm["env"])
	override := stringVal(env["HSA_OVERRIDE_GFX_VERSION"])
	if override == "" {
		return nil
	}
	gfx := gfxTarget(report)
	if gfx == "" || gfx != "gfx1151" {
		return nil
	}
	if override == "11.5.1" || override == "11.5.0" {
		return nil
	}
	return []model.Finding{{
		RuleID:     "rocm.hsa_override_mismatch",
		Title:      "HSA_OVERRIDE_GFX_VERSION does not match gfx1151",
		Severity:   "warning",
		Confidence: "medium",
		Evidence: []string{
			fmt.Sprintf("HSA_OVERRIDE_GFX_VERSION=%s", override),
			fmt.Sprintf("GPU gfx target: %s", gfx),
		},
		Explanation: "HSA_OVERRIDE_GFX_VERSION forces ROCm to treat the GPU as another architecture. A mismatched value can make kernels fail or run code for the wrong GPU.",
		RecommendedActions: []string{
			"Unset HSA_OVERRIDE_GFX_VERSION when using a ROCm release that natively supports gfx1151.",
			"If an older ROCm release needs an override, use 11.5.1 for gfx1151 and verify the workload.",
			"Re-run strixhalo-doctor scan after changing the environment.",
		},
		SourceNote: "HSA_OVERRIDE_GFX_VERSION environment and KFD gfx target.",
	}}
}

func evalROCmToolkitMismatch(report *model.ScanReport) []model.Finding {
	ok, hasOK := report.ROCm["rocminfo_ok"].(bool)
	if !hasOK || !ok {
		return nil
	}
	targets := stringList(report.ROCm["rocminfo_gfx_targets"])
	gfx := gfxTarget(report)
	if gfx == "" {
		return nil
	}
	found := false
	for _, target := range targets {
		if strings.EqualFold(target, gfx) {
			found = true
			break
		}
	}
	if found {
		return nil
	}
	targetText := strings.Join(targets, ", ")
	if targetText == "" {
		targetText = "none reported"
	}
	return []model.Finding{{
		RuleID:     "rocm.toolkit_gfx_mismatch",
		Title:      "ROCm toolkit does not list the GPU gfx target",
		Severity:   "warning",
		Confidence: "medium",
		Evidence: []string{
			fmt.Sprintf("rocminfo completed but targets: %s", targetText),
			fmt.Sprintf("GPU gfx target: %s", gfx),
		},
		Explanation: "rocminfo on PATH does not report the GPU's gfx target. ROCm userspace and kernel driver versions may not match this Strix Halo GPU.",
		RecommendedActions: []string{
			"Install a ROCm release that supports gfx1151 and matches the kernel driver.",
			"Check which rocminfo is on PATH and whether multiple ROCm installations are present.",
			"Re-run strixhalo-doctor scan after fixing the ROCm installation.",
		},
		SourceNote: "rocminfo gfx targets and KFD gfx target.",
	}}
}
