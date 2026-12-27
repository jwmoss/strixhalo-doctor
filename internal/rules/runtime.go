package rules

import (
	"fmt"
	"strings"

	"github.com/jwmoss/strixhalo-doctor/internal/model"
)

func evalRuntimeMissing(report *model.ScanReport) []model.Finding {
	c := report.Container
	if boolVal(c["podman_installed"]) || boolVal(c["docker_installed"]) {
		return nil
	}
	if len(c) == 0 {
		return nil
	}
	return []model.Finding{{
		RuleID:      "runtime.container_runtime_missing",
		Title:       "No container runtime installed",
		Severity:    "warning",
		Confidence:  "high",
		Evidence:    []string{"Neither podman nor docker was found on PATH."},
		Explanation: "Containerized model servers on Strix Halo need Podman or Docker with access to /dev/kfd, /dev/dri, and optionally /dev/accel. Without a runtime, container recipes cannot start.",
		RecommendedActions: []string{
			"Install Podman (rootless is enough) or Docker.",
			"Pass /dev/kfd, /dev/dri, and /dev/accel/accel0 to GPU containers; use --group-add keep-groups with rootless Podman.",
			"Re-run strixhalo-doctor scan after installing the runtime.",
		},
		SourceNote: "Podman and Docker availability checks.",
	}}
}

func evalRuntimeUnreachable(report *model.ScanReport) []model.Finding {
	c := report.Container
	if len(c) == 0 {
		return nil
	}
	if boolVal(c["daemon_reachable"]) || boolVal(c["daemon_check_skipped"]) || boolVal(c["podman_remote_skipped"]) {
		return nil
	}
	installed := []string{}
	if boolVal(c["podman_installed"]) {
		installed = append(installed, "podman")
	}
	if boolVal(c["docker_installed"]) {
		installed = append(installed, "docker")
	}
	if len(installed) == 0 {
		return nil
	}
	return []model.Finding{{
		RuleID:      "runtime.container_unreachable",
		Title:       "Container runtime is installed but not reachable",
		Severity:    "warning",
		Confidence:  "high",
		Evidence:    []string{fmt.Sprintf("Installed runtime(s): %s; daemon_reachable=false.", strings.Join(installed, ", "))},
		Explanation: "The container runtime is installed, but the CLI could not reach its local service or storage. Running model containers may be invisible to the diagnostic.",
		RecommendedActions: []string{
			"Check the rootless Podman socket or Docker daemon and your user permissions.",
			"Run podman info or docker info as the user that runs the model server.",
			"Re-run strixhalo-doctor scan after fixing the runtime.",
		},
		SourceNote: "Podman info and Docker info reachability checks.",
	}}
}

func containerStateRunning(state string) bool {
	if state == "" {
		return true
	}
	low := strings.ToLower(state)
	return low == "running" || strings.HasPrefix(low, "up")
}

func evalRuntimeContainerAccess(report *model.ScanReport) []model.Finding {
	findings := []model.Finding{}
	containers := sliceOf(report.Container["containers"])
	for _, item := range containers {
		c := mapOf(item)
		if !containerStateRunning(stringVal(c["state"])) {
			continue
		}
		backend := stringVal(c["backend"])
		if !heavyBackends[backend] {
			continue
		}
		name := stringVal(c["name"])
		if name == "" {
			name = stringVal(c["id"])
		}
		image := stringVal(c["image"])
		privileged := boolVal(c["privileged"])
		devices := stringList(c["devices"])
		gpuAccess := boolVal(c["gpu_access"])
		if _, hasDRI := c["dri_access"]; hasDRI {
			dri := boolVal(c["dri_access"])
			kfd := boolVal(c["kfd_access"])
			vulkan := boolVal(c["vulkan"])
			gpuAccess = privileged || boolVal(c["cdi_gpu"]) || (dri && (kfd || vulkan))
		}
		if !privileged && !gpuAccess {
			findings = append(findings, model.Finding{
				RuleID:     "runtime.container_gpu_access",
				Title:      "GPU model container lacks GPU device access",
				Severity:   "warning",
				Confidence: "high",
				Evidence: []string{
					fmt.Sprintf("Container %s (backend %s, image %s) has devices=%v, kfd_access=%v, dri_access=%v, vulkan=%v, privileged=false.",
						name, backend, image, devices, boolVal(c["kfd_access"]), boolVal(c["dri_access"]), boolVal(c["vulkan"])),
				},
				Explanation: "The container runs a GPU model backend but cannot reach a usable GPU device. Every GPU container needs /dev/dri (the render node). ROCm backends such as vLLM, SGLang, Halogen, Maya, gufo, and Ollama also need /dev/kfd; Vulkan-only containers can run with /dev/dri alone.",
				RecommendedActions: []string{
					"For ROCm, recreate the container with --device /dev/kfd --device /dev/dri --group-add keep-groups (rootless Podman).",
					"For Vulkan-only inference, pass --device /dev/dri; add /dev/kfd only when the image uses ROCm.",
					"Keep the container runtime restarted around running workloads; restarting it interrupts inference.",
					"Re-run strixhalo-doctor scan after the container starts.",
				},
				SourceNote: "Container device configuration from Podman or Docker inspect.",
			})
		}
		if !privileged && boolVal(c["uses_npu"]) && !boolVal(c["npu_access"]) {
			findings = append(findings, model.Finding{
				RuleID:     "runtime.container_npu_access",
				Title:      "NPU model container lacks NPU device access",
				Severity:   "warning",
				Confidence: "high",
				Evidence: []string{
					fmt.Sprintf("Container %s (backend %s, image %s) uses NPU models but has devices=%v and no /dev/accel device.", name, backend, image, devices),
				},
				Explanation: "The container enables NPU-backed models but was not started with /dev/accel/accel0. NPU features will fail or fall back while the device is hidden.",
				RecommendedActions: []string{
					"Recreate the container with --device /dev/accel/accel0.",
					"Verify the amdxdna driver and /dev/accel permissions on the host.",
					"Re-run strixhalo-doctor scan after the container starts.",
				},
				SourceNote: "Container device configuration and NPU model environment.",
			})
		}
	}
	return findings
}
