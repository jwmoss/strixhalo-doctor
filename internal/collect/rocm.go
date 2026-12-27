package collect

import (
	"encoding/json"
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"sort"
	"strings"
	"time"

	"github.com/jwmoss/strixhalo-doctor/internal/model"
	"github.com/jwmoss/strixhalo-doctor/internal/shell"
)

const pythonProbe = `
import json, platform, sys
info = {"python_version": platform.python_version(), "executable": sys.executable}
probe_errors = []
try:
    import importlib.metadata as md
    pkgs = {}
    for pkg in ("torch", "vllm", "triton", "flash-attn", "bitsandbytes", "onnxruntime", "rocm", "amd"):
        try:
            pkgs[pkg] = md.version(pkg)
        except md.PackageNotFoundError:
            pass
        except Exception as e:
            probe_errors.append("package metadata " + pkg + ": " + type(e).__name__ + ": " + str(e))
    info["packages"] = pkgs
except Exception as e:
    probe_errors.append("package metadata: " + type(e).__name__ + ": " + str(e))
try:
    import torch
    info["torch_import_ok"] = True
    info["torch_version"] = getattr(torch, "__version__", None)
    info["torch_hip_version"] = getattr(getattr(torch, "version", None), "hip", None)
    info["torch_cuda_version"] = getattr(getattr(torch, "version", None), "cuda", None)
    try:
        info["torch_cuda_available"] = bool(torch.cuda.is_available())
    except Exception as e:
        info["torch_cuda_available_error"] = type(e).__name__ + ": " + str(e)
    try:
        info["torch_arch_list"] = list(torch.cuda.get_arch_list())
    except Exception as e:
        info["torch_arch_list_error"] = type(e).__name__ + ": " + str(e)
    try:
        info["torch_device_count"] = int(torch.cuda.device_count())
    except Exception as e:
        info["torch_device_count_error"] = type(e).__name__ + ": " + str(e)
    try:
        if torch.cuda.is_available():
            info["torch_device_name"] = str(torch.cuda.get_device_name(0))
    except Exception as e:
        info["torch_device_name_error"] = type(e).__name__ + ": " + str(e)
except Exception as e:
    info["torch_import_ok"] = False
    info["torch_import_error"] = type(e).__name__ + ": " + str(e)
if probe_errors:
    info["probe_errors"] = probe_errors
print(json.dumps(info))
`

var gfxRE = regexp.MustCompile(`gfx[0-9a-fA-F]+(?:-[a-z0-9]+)?`)

func resolveExecutable(name string) string {
	found, err := exec.LookPath(name)
	if err != nil {
		return name
	}
	abs, err := filepath.Abs(found)
	if err != nil {
		return found
	}
	return abs
}

func probePython(pythonExecutable string, out map[string]any, status *model.CollectorStatus) {
	exe := resolveExecutable(pythonExecutable)
	probeDir, err := os.MkdirTemp("", "strixhalo-doctor-probe-")
	if err != nil {
		status.Errors = append(status.Errors, "python probe: cannot create isolated working directory: "+err.Error())
		return
	}
	defer os.RemoveAll(probeDir)

	origCwd, _ := os.Getwd()
	env := os.Environ()
	if pp, ok := os.LookupEnv("PYTHONPATH"); ok && pp != "" {
		parts := strings.Split(pp, string(os.PathListSeparator))
		absParts := []string{}
		for _, p := range parts {
			if p == "" {
				continue
			}
			if !filepath.IsAbs(p) {
				if a, err := filepath.Abs(p); err == nil {
					p = a
				}
			}
			p = filepath.Clean(p)
			// Do not let PYTHONPATH=. or the probe temp directory shadow the probe modules.
			if p == origCwd || p == probeDir {
				continue
			}
			absParts = append(absParts, p)
		}
		if len(absParts) == 0 {
			env = unsetEnv(env, "PYTHONPATH")
		} else {
			env = replaceEnv(env, "PYTHONPATH", strings.Join(absParts, string(os.PathListSeparator)))
		}
	}

	res := shell.RunEnv([]string{exe, "-B", "-c", pythonProbe}, 60*time.Second, env, probeDir)
	if !res.OK || strings.TrimSpace(res.Stdout) == "" {
		if res.Error == "command_not_found" {
			status.Errors = append(status.Errors, "python probe: "+pythonExecutable+" not found")
		} else {
			status.Errors = append(status.Errors, "python probe: "+res.Error)
		}
		return
	}
	lines := strings.Split(strings.TrimSpace(res.Stdout), "\n")
	last := strings.TrimSpace(lines[len(lines)-1])
	var parsed map[string]any
	if err := json.Unmarshal([]byte(last), &parsed); err != nil {
		status.Errors = append(status.Errors, "python probe: unparseable output")
		return
	}
	if _, ok := parsed["torch_import_ok"].(bool); !ok {
		status.Errors = append(status.Errors, "python probe: unparseable output")
		return
	}
	out["python"] = parsed
	if errs, ok := parsed["probe_errors"].([]any); ok {
		for _, e := range errs {
			if s, ok := e.(string); ok {
				status.Errors = append(status.Errors, "python probe: "+truncate(s, 200))
			}
		}
	}
	for _, key := range []string{"torch_cuda_available_error", "torch_arch_list_error", "torch_device_count_error", "torch_device_name_error"} {
		if s, ok := parsed[key].(string); ok && s != "" {
			status.Errors = append(status.Errors, "python probe "+key+": "+truncate(s, 200))
		}
	}
}

func replaceEnv(env []string, key, value string) []string {
	prefix := key + "="
	out := make([]string, 0, len(env)+1)
	replaced := false
	for _, item := range env {
		if strings.HasPrefix(item, prefix) {
			if !replaced {
				out = append(out, prefix+value)
				replaced = true
			}
			continue
		}
		out = append(out, item)
	}
	if !replaced {
		out = append(out, prefix+value)
	}
	return out
}

func unsetEnv(env []string, key string) []string {
	prefix := key + "="
	out := make([]string, 0, len(env))
	for _, item := range env {
		if !strings.HasPrefix(item, prefix) {
			out = append(out, item)
		}
	}
	return out
}

func truncate(s string, n int) string {
	if len(s) <= n {
		return s
	}
	return s[:n]
}

func CollectROCmEnv(pythonExecutable string) (map[string]any, model.CollectorStatus) {
	status := model.CollectorStatus{Name: "rocm_env", OK: true, Errors: []string{}}
	out := map[string]any{"python_executable": pythonExecutable}

	envVars := map[string]string{}
	for _, key := range []string{
		"HSA_OVERRIDE_GFX_VERSION", "HSA_ENABLE_SDMA", "HSA_XNACK", "HIP_VISIBLE_DEVICES",
		"ROCR_VISIBLE_DEVICES", "GPU_MAX_HW_QUEUES", "PYTORCH_ROCM_ARCH",
		"AMD_SERIALIZE_KERNEL", "GGML_VK_VISIBLE_DEVICES",
		"VK_ICD_FILENAMES", "HIP_FORCE_DEV_KERNARG", "ROCM_PATH", "HIP_PATH",
	} {
		if v := os.Getenv(key); v != "" {
			envVars[key] = v
		}
	}
	out["env"] = envVars

	tools := map[string]bool{}
	for _, name := range []string{"rocminfo", "rocm-smi", "amd-smi", "hipconfig", "vulkaninfo", "ldconfig"} {
		tools[name] = shell.Which(name)
	}
	out["tools"] = tools

	if tools["rocminfo"] {
		res := shell.Run([]string{"rocminfo"}, 10*time.Second)
		if res.OK {
			targets := map[string]bool{}
			for _, m := range gfxRE.FindAllString(res.Stdout, -1) {
				targets[m] = true
			}
			list := make([]string, 0, len(targets))
			for t := range targets {
				list = append(list, t)
			}
			sort.Strings(list)
			out["rocminfo_gfx_targets"] = list
			out["rocminfo_ok"] = true
		} else {
			out["rocminfo_ok"] = false
			out["rocminfo_error"] = res.Error
		}
	}
	if tools["hipconfig"] {
		res := shell.Run([]string{"hipconfig", "--version"}, 8*time.Second)
		if res.OK {
			out["hip_version"] = strings.TrimSpace(res.Stdout)
		}
	}
	if tools["rocm-smi"] {
		res := shell.Run([]string{"rocm-smi", "--version"}, 8*time.Second)
		if res.OK {
			out["rocm_smi_version"] = strings.TrimSpace(res.Stdout)
		}
	}
	if tools["amd-smi"] {
		res := shell.Run([]string{"amd-smi", "version"}, 8*time.Second)
		if res.OK {
			out["amd_smi_version"] = strings.TrimSpace(res.Stdout)
		}
	}
	if tools["vulkaninfo"] {
		res := shell.Run([]string{"vulkaninfo", "--summary"}, 10*time.Second)
		if res.OK {
			out["vulkaninfo_ok"] = true
			for _, line := range strings.Split(res.Stdout, "\n") {
				if strings.Contains(line, "deviceName") || strings.Contains(line, "driverName") || strings.Contains(line, "apiVersion") {
					line = strings.TrimSpace(line)
					if line != "" {
						if arr, ok := out["vulkan_summary"].([]string); ok {
							out["vulkan_summary"] = append(arr, truncate(line, 200))
						} else {
							out["vulkan_summary"] = []string{truncate(line, 200)}
						}
					}
				}
			}
		} else {
			out["vulkaninfo_ok"] = false
		}
	}
	if tools["ldconfig"] {
		res := shell.Run([]string{"ldconfig", "-p"}, 8*time.Second)
		if res.OK {
			libs := map[string]bool{}
			for _, line := range strings.Split(res.Stdout, "\n") {
				for _, name := range []string{"libamdhip64.so", "libhsa-runtime64.so", "librocm_smi64.so", "libvulkan.so"} {
					if strings.Contains(line, name) {
						libs[name] = true
					}
				}
			}
			list := make([]string, 0, len(libs))
			for lib := range libs {
				list = append(list, lib)
			}
			sort.Strings(list)
			out["rocm_libs"] = list
		}
	}

	probePython(pythonExecutable, out, &status)
	status.OK = len(out) > 1
	return out, status
}
