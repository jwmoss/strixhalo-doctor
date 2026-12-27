package collect

import (
	"math"
	"os"
	"path/filepath"
	"runtime"
	"strconv"
	"strings"
	"time"

	"github.com/jwmoss/strixhalo-doctor/internal/model"
	"github.com/jwmoss/strixhalo-doctor/internal/shell"
)

func parseKeyValue(text string) map[string]string {
	return parseDelimited(text, "=")
}

func parseColonKeyValue(text string) map[string]string {
	return parseDelimited(text, ":")
}

func parseDelimited(text, delimiter string) map[string]string {
	out := map[string]string{}
	for _, line := range strings.Split(text, "\n") {
		line = strings.TrimSpace(line)
		if line == "" || strings.HasPrefix(line, "#") {
			continue
		}
		k, v, ok := strings.Cut(line, delimiter)
		if !ok {
			continue
		}
		v = strings.TrimSpace(v)
		if delimiter == "=" && len(v) >= 2 && ((v[0] == '"' && v[len(v)-1] == '"') || (v[0] == '\'' && v[len(v)-1] == '\'')) {
			v = v[1 : len(v)-1]
		}
		out[strings.TrimSpace(k)] = v
	}
	return out
}

func parseFloat(s string) (float64, bool) {
	f, err := strconv.ParseFloat(strings.TrimSpace(s), 64)
	if err != nil || math.IsNaN(f) || math.IsInf(f, 0) {
		return 0, false
	}
	return f, true
}

func parseInt64(s string) (int64, bool) {
	v, err := strconv.ParseInt(strings.TrimSpace(s), 10, 64)
	if err != nil {
		return 0, false
	}
	return v, true
}

func CollectOS() (map[string]any, model.CollectorStatus) {
	status := model.CollectorStatus{Name: "os", OK: true, Errors: []string{}}
	out := map[string]any{}

	if text, ok := shell.ReadText("/etc/os-release"); ok {
		out["os_release"] = parseKeyValue(text)
	} else {
		status.Errors = append(status.Errors, "missing:/etc/os-release")
	}

	uname := shell.Run([]string{"uname", "-a"}, 5*time.Second)
	if uname.OK {
		out["uname"] = strings.TrimSpace(uname.Stdout)
	} else {
		status.Errors = append(status.Errors, "uname -a: "+uname.Error)
	}
	mach := shell.Run([]string{"uname", "-m"}, 5*time.Second)
	if mach.OK && strings.TrimSpace(mach.Stdout) != "" {
		out["arch"] = strings.TrimSpace(mach.Stdout)
	} else {
		arch := runtime.GOARCH
		if arch == "amd64" {
			arch = "x86_64"
		} else if arch == "arm64" {
			arch = "aarch64"
		}
		out["arch"] = arch
	}

	if text, ok := shell.ReadText("/proc/uptime"); ok {
		parts := strings.Fields(text)
		if len(parts) > 0 {
			if v, ok := parseFloat(parts[0]); ok {
				out["uptime_seconds"] = v
			} else {
				status.Errors = append(status.Errors, "/proc/uptime: invalid value")
			}
		} else {
			status.Errors = append(status.Errors, "/proc/uptime: invalid value")
		}
	} else {
		status.Errors = append(status.Errors, "missing:/proc/uptime")
	}

	if text, ok := shell.ReadText("/proc/loadavg"); ok {
		parts := strings.Fields(text)
		if len(parts) >= 3 {
			vals := []float64{}
			good := true
			for i := 0; i < 3; i++ {
				v, ok := parseFloat(parts[i])
				if !ok {
					good = false
					break
				}
				vals = append(vals, v)
			}
			if good {
				out["loadavg"] = vals
			} else {
				status.Errors = append(status.Errors, "/proc/loadavg: invalid values")
			}
		} else {
			status.Errors = append(status.Errors, "/proc/loadavg: invalid values")
		}
	} else {
		status.Errors = append(status.Errors, "missing:/proc/loadavg")
	}

	if text, ok := shell.ReadText("/proc/cpuinfo"); ok {
		info := parseColonKeyValue(text)
		if v := info["model name"]; v != "" {
			out["cpu_model"] = v
		}
		if v := info["vendor_id"]; v != "" {
			out["cpu_vendor"] = v
		}
		if v := info["cpu cores"]; v != "" {
			if n, ok := parseInt64(v); ok {
				out["cpu_cores"] = n
			}
		}
		threads := 0
		for _, line := range strings.Split(text, "\n") {
			if strings.HasPrefix(strings.TrimSpace(line), "processor") {
				threads++
			}
		}
		if threads > 0 {
			out["cpu_threads"] = threads
		}
	} else {
		status.Errors = append(status.Errors, "missing:/proc/cpuinfo")
	}

	cmdline, _ := shell.ReadText("/proc/cmdline")
	cmdline = strings.TrimSpace(cmdline)
	out["kernel_cmdline"] = cmdline
	params := map[string]string{}
	for _, field := range strings.Fields(cmdline) {
		k, v, ok := strings.Cut(field, "=")
		if !ok {
			v = "1"
		}
		params[k] = v
	}
	out["cmdline_params"] = params

	if text, ok := shell.ReadText("/sys/module/ttm/parameters/pages_limit"); ok {
		if v, ok := parseInt64(text); ok {
			out["ttm_pages_limit"] = v
		}
	}
	if text, ok := shell.ReadText("/sys/module/ttm/parameters/page_pool_size"); ok {
		if v, ok := parseInt64(text); ok {
			out["ttm_page_pool_size"] = v
		}
	}
	// Fall back to kernel command-line values when the module is built in or not loaded yet.
	if _, ok := out["ttm_pages_limit"]; !ok {
		if v, ok := params["ttm.pages_limit"]; ok {
			if n, ok := parseInt64(v); ok {
				out["ttm_pages_limit"] = n
			}
		}
	}
	if _, ok := out["ttm_page_pool_size"]; !ok {
		if v, ok := params["ttm.page_pool_size"]; ok {
			if n, ok := parseInt64(v); ok {
				out["ttm_page_pool_size"] = n
			}
		}
	}

	amdgpuParams := map[string]string{}
	interesting := map[string]bool{
		"gttsize": true, "no_system_mem_limit": true, "ppfeaturemask": true,
		"gpu_recovery": true, "lockup_timeout": true, "dpm": true, "msi": true,
		"pcie_p2p": true, "gartsize": true, "hws_gws_support": true, "halt_if_hws_hang": true,
	}
	if entries, err := os.ReadDir("/sys/module/amdgpu/parameters"); err == nil {
		for _, e := range entries {
			if !interesting[e.Name()] {
				continue
			}
			if text, ok := shell.ReadText(filepath.Join("/sys/module/amdgpu/parameters", e.Name())); ok {
				amdgpuParams[e.Name()] = strings.TrimSpace(text)
			}
		}
	}
	if len(amdgpuParams) > 0 {
		out["amdgpu_params"] = amdgpuParams
	}

	if shell.Which("dpkg-query") {
		pkg := shell.Run([]string{"dpkg-query", "-W", "-f=${Package} ${Version}\n", "*rocm*", "*amdgpu*", "*hip*", "podman*", "docker*"}, 8*time.Second)
		if pkg.OK || (pkg.ReturnCode != nil && *pkg.ReturnCode == 1) {
			packages := map[string]string{}
			for _, line := range strings.Split(pkg.Stdout, "\n") {
				parts := strings.Fields(line)
				if len(parts) >= 2 {
					packages[parts[0]] = strings.Join(parts[1:], " ")
				}
			}
			if len(packages) > 0 {
				out["packages"] = packages
			}
		} else if pkg.Error != "command_not_found" {
			status.Errors = append(status.Errors, "dpkg-query: "+pkg.Error)
		}
	}

	status.OK = len(out) > 0
	return out, status
}
