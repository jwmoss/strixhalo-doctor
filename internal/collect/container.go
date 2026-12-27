package collect

import (
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"sort"
	"strings"
	"time"

	"github.com/jwmoss/strixhalo-doctor/internal/model"
	"github.com/jwmoss/strixhalo-doctor/internal/shell"
)

func asMap(v any) map[string]any {
	if m, ok := v.(map[string]any); ok {
		return m
	}
	return map[string]any{}
}

func asSlice(v any) []any {
	if s, ok := v.([]any); ok {
		return s
	}
	return nil
}

func asString(v any) string {
	if s, ok := v.(string); ok {
		return s
	}
	return ""
}

func asBool(v any) bool {
	if b, ok := v.(bool); ok {
		return b
	}
	return false
}

func stringSlice(v any) []string {
	out := []string{}
	for _, item := range asSlice(v) {
		if s, ok := item.(string); ok {
			out = append(out, s)
		}
	}
	return out
}

func uniqueSorted(items map[string]bool) []string {
	out := make([]string, 0, len(items))
	for item := range items {
		out = append(out, item)
	}
	sort.Strings(out)
	return out
}

func addDevice(set map[string]bool, value string) {
	value = strings.TrimSpace(value)
	if value == "" {
		return
	}
	// Podman and Docker allow /dev/dri:/dev/dri or /dev/dri:/dev/dri:rw.
	host := strings.Split(value, ":")[0]
	if host != "" {
		set[host] = true
	}
}

func parseCreateDevices(args []string) (map[string]bool, map[string]bool, bool) {
	devices := map[string]bool{}
	groupAdd := map[string]bool{}
	privileged := false
	for i := 0; i < len(args); i++ {
		arg := args[i]
		switch {
		case arg == "--device" && i+1 < len(args):
			addDevice(devices, args[i+1])
			i++
		case strings.HasPrefix(arg, "--device="):
			addDevice(devices, strings.TrimPrefix(arg, "--device="))
		case arg == "--group-add" && i+1 < len(args):
			groupAdd[args[i+1]] = true
			i++
		case strings.HasPrefix(arg, "--group-add="):
			groupAdd[strings.TrimPrefix(arg, "--group-add=")] = true
		case arg == "--privileged":
			privileged = true
		}
	}
	return devices, groupAdd, privileged
}

func containerHasPath(devices map[string]bool, path string) bool {
	if devices[path] {
		return true
	}
	for d := range devices {
		if strings.HasPrefix(d, path+"/") {
			return true
		}
	}
	return false
}

func containerEnv(envList []string) map[string]string {
	out := map[string]string{}
	for _, item := range envList {
		k, v, ok := strings.Cut(item, "=")
		if !ok {
			continue
		}
		switch k {
		case "HALOGEN_NPU_MODELS", "HALOGEN_ARCH", "HSA_OVERRIDE_GFX_VERSION", "ROCM_PATH", "HIP_PATH", "HALOGEN_CTX", "HALOGEN_KV_POOL_POSITIONS":
			out[k] = v
		}
	}
	return out
}

func containerEntry(id, name, image, state string, createArgs []string, inspectDevices map[string]bool, inspectGroups map[string]bool, privileged bool, envList []string, ports []string) map[string]any {
	devices := map[string]bool{}
	for d := range inspectDevices {
		devices[d] = true
	}
	groups := map[string]bool{}
	for g := range inspectGroups {
		groups[g] = true
	}
	createDevices, createGroups, createPriv := parseCreateDevices(createArgs)
	for d := range createDevices {
		devices[d] = true
	}
	for g := range createGroups {
		groups[g] = true
	}
	if createPriv {
		privileged = true
	}
	env := containerEnv(envList)
	kfdAccess := privileged || containerHasPath(devices, "/dev/kfd")
	driAccess := privileged || containerHasPath(devices, "/dev/dri")
	vulkanHint := false
	text := strings.ToLower(name + " " + image + " " + strings.Join(createArgs, " ") + " " + strings.Join(envList, " "))
	for _, hint := range []string{"vulkan", "ggml_vk", "radv"} {
		if strings.Contains(text, hint) {
			vulkanHint = true
			break
		}
	}
	gpuAccess := privileged || (driAccess && (kfdAccess || vulkanHint))
	npuAccess := privileged || containerHasPath(devices, "/dev/accel")
	usesNPU := npuAccess || env["HALOGEN_NPU_MODELS"] != ""
	backend := backendFromText(name + " " + image)
	if backend == "" {
		for _, arg := range createArgs {
			if b := backendFromText(arg); b != "" && strings.Contains(arg, "/") {
				backend = b
				break
			}
		}
	}
	entry := map[string]any{
		"id":         id,
		"name":       name,
		"image":      image,
		"state":      state,
		"backend":    backend,
		"devices":    uniqueSorted(devices),
		"group_add":  uniqueSorted(groups),
		"privileged": privileged,
		"kfd_access": kfdAccess,
		"dri_access": driAccess,
		"vulkan":     vulkanHint,
		"gpu_access": gpuAccess,
		"npu_access": npuAccess,
		"uses_npu":   usesNPU,
		"env":        env,
		"ports":      ports,
	}
	return entry
}

func podmanPorts(v any) []string {
	out := []string{}
	for _, item := range asSlice(v) {
		m := asMap(item)
		host := asString(m["host_port"])
		container := asString(m["container_port"])
		proto := asString(m["protocol"])
		if host != "" && container != "" {
			if proto != "" {
				out = append(out, fmt.Sprintf("%s:%s/%s", host, container, proto))
			} else {
				out = append(out, fmt.Sprintf("%s:%s", host, container))
			}
		}
	}
	return out
}

func envWithout(keys ...string) []string {
	remove := map[string]bool{}
	for _, key := range keys {
		remove[key] = true
	}
	out := []string{}
	for _, item := range os.Environ() {
		k, _, _ := strings.Cut(item, "=")
		if !remove[k] {
			out = append(out, item)
		}
	}
	return out
}

func runEnv(args []string, timeout time.Duration, env []string) shell.Result {
	return shell.RunEnv(args, timeout, env, "")
}

func collectPodman(out map[string]any, status *model.CollectorStatus) (bool, bool) {
	installed := shell.Which("podman")
	out["podman_installed"] = installed
	if !installed {
		return false, false
	}
	if os.Getenv("CONTAINER_HOST") != "" || os.Getenv("CONTAINER_CONNECTION") != "" {
		out["podman_reachable"] = false
		out["podman_remote_skipped"] = true
		status.Errors = append(status.Errors, "podman endpoint skipped: CONTAINER_HOST or CONTAINER_CONNECTION selects a remote connection; use local Podman")
		return true, false
	}
	podmanEnv := envWithout("CONTAINER_HOST", "CONTAINER_CONNECTION")
	podmanBase := []string{"podman", "--remote=false"}
	reachable := false
	ver := shell.Run([]string{"podman", "--version"}, 5*time.Second)
	if ver.OK {
		out["podman_version"] = strings.TrimSpace(ver.Stdout)
	}
	info := runEnv(append(append([]string{}, podmanBase...), "info", "--format", "json"), 8*time.Second, podmanEnv)
	if info.OK {
		var parsed map[string]any
		if err := json.Unmarshal([]byte(info.Stdout), &parsed); err == nil {
			reachable = true
			host := asMap(parsed["host"])
			if rootless, ok := host["security"].(map[string]any)["rootless"].(bool); ok {
				out["podman_rootless"] = rootless
			}
			if mem, ok := host["memTotal"]; ok {
				out["podman_host_mem_total"] = mem
			}
			if cpus, ok := host["cpus"]; ok {
				out["podman_host_cpus"] = cpus
			}
		} else {
			status.Errors = append(status.Errors, "podman info: unparseable output")
		}
	} else {
		status.Errors = append(status.Errors, "podman info: "+info.Error)
	}
	out["podman_reachable"] = reachable
	if !reachable {
		return true, false
	}

	containers := []map[string]any{}
	ps := runEnv(append(append([]string{}, podmanBase...), "ps", "--format", "json"), 8*time.Second, podmanEnv)
	if !ps.OK {
		status.Errors = append(status.Errors, "podman ps: "+ps.Error)
		out["containers"] = containers
		return true, true
	}
	var rows []any
	if err := json.Unmarshal([]byte(ps.Stdout), &rows); err != nil {
		status.Errors = append(status.Errors, "podman ps: unparseable output")
		out["containers"] = containers
		return true, true
	}
	for i, rowAny := range rows {
		if i >= 20 {
			break
		}
		row := asMap(rowAny)
		state := asString(row["State"])
		if state != "" && state != "running" {
			continue
		}
		if exited, ok := row["Exited"].(bool); ok && exited {
			continue
		}
		id := asString(row["Id"])
		names := stringSlice(row["Names"])
		name := ""
		if len(names) > 0 {
			name = names[0]
		}
		image := asString(row["Image"])
		ports := podmanPorts(row["Ports"])
		createArgs := []string{}
		inspectDevices := map[string]bool{}
		inspectGroups := map[string]bool{}
		privileged := false
		envList := []string{}
		if id != "" {
			ins := runEnv(append(append([]string{}, podmanBase...), "inspect", id), 8*time.Second, podmanEnv)
			if ins.OK {
				var arr []any
				if err := json.Unmarshal([]byte(ins.Stdout), &arr); err == nil && len(arr) > 0 {
					obj := asMap(arr[0])
					cfg := asMap(obj["Config"])
					createArgs = stringSlice(cfg["CreateCommand"])
					envList = stringSlice(cfg["Env"])
					hostCfg := asMap(obj["HostConfig"])
					privileged = asBool(hostCfg["Privileged"])
					for _, item := range asSlice(hostCfg["Devices"]) {
						d := asMap(item)
						if p := asString(d["PathOnHost"]); p != "" {
							addDevice(inspectDevices, p)
						}
					}
					for _, g := range stringSlice(hostCfg["GroupAdd"]) {
						inspectGroups[g] = true
					}
					if state == "" {
						state = asString(asMap(obj["State"])["Status"])
					}
					if image == "" {
						image = asString(cfg["Image"])
					}
				}
			} else {
				status.Errors = append(status.Errors, "podman inspect: "+ins.Error)
			}
		}
		containers = append(containers, containerEntry(id, name, image, state, createArgs, inspectDevices, inspectGroups, privileged, envList, ports))
	}
	out["containers"] = containers
	return true, true
}

func dockerLocalEndpoint(status *model.CollectorStatus) (string, bool) {
	endpoint := os.Getenv("DOCKER_HOST")
	if endpoint != "" {
		if !strings.HasPrefix(endpoint, "unix:///") || strings.ContainsAny(endpoint, "\r\n\t ") {
			status.Errors = append(status.Errors, "docker endpoint skipped: only a local unix:/// socket is allowed; select a local Docker context")
			return "", false
		}
		return endpoint, true
	}
	return "unix:///var/run/docker.sock", true
}

func dockerPorts(v any) []string {
	out := []string{}
	for _, item := range asSlice(v) {
		m := asMap(item)
		host := asString(m["HostPort"])
		container := asString(m["PrivatePort"])
		proto := asString(m["Type"])
		if host != "" && container != "" {
			if proto != "" {
				out = append(out, fmt.Sprintf("%s:%s/%s", host, container, proto))
			} else {
				out = append(out, fmt.Sprintf("%s:%s", host, container))
			}
		}
	}
	return out
}

func collectDocker(out map[string]any, status *model.CollectorStatus) (bool, bool) {
	installed := shell.Which("docker")
	out["docker_installed"] = installed
	if !installed {
		return false, false
	}
	endpoint, ok := dockerLocalEndpoint(status)
	if !ok {
		out["daemon_check_skipped"] = true
		out["docker_reachable"] = false
		return true, false
	}
	base := []string{"docker", "--host", endpoint}
	dockerEnv := envWithout("DOCKER_HOST", "DOCKER_CONTEXT", "DOCKER_TLS", "DOCKER_TLS_VERIFY", "DOCKER_CERT_PATH")
	ver := runEnv(append(append([]string{}, base...), "version", "--format", "{{json .}}"), 5*time.Second, dockerEnv)
	reachable := ver.OK
	out["docker_reachable"] = reachable
	if ver.OK {
		var parsed map[string]any
		if err := json.Unmarshal([]byte(ver.Stdout), &parsed); err == nil {
			if sv, ok := parsed["Server"].(map[string]any); ok {
				out["docker_version"] = asString(sv["Version"])
			}
		}
	} else {
		status.Errors = append(status.Errors, "docker version: "+ver.Error)
	}
	if !reachable {
		return true, false
	}
	info := runEnv(append(append([]string{}, base...), "info", "--format", "{{json .}}"), 5*time.Second, dockerEnv)
	if info.OK {
		var parsed map[string]any
		if err := json.Unmarshal([]byte(info.Stdout), &parsed); err == nil {
			runtimes := []string{}
			for k := range asMap(parsed["Runtimes"]) {
				runtimes = append(runtimes, k)
			}
			sort.Strings(runtimes)
			out["docker_runtimes"] = runtimes
			if sv := asString(parsed["ServerVersion"]); sv != "" {
				out["docker_server_version"] = sv
			}
		} else {
			status.Errors = append(status.Errors, "docker info: unparseable output or missing runtimes")
		}
	} else {
		status.Errors = append(status.Errors, "docker info: "+info.Error)
	}
	containers := []map[string]any{}
	ps := runEnv(append(append([]string{}, base...), "ps", "--format", "{{json .}}"), 5*time.Second, dockerEnv)
	if !ps.OK {
		status.Errors = append(status.Errors, "docker ps: "+ps.Error)
		out["containers"] = containers
		return true, true
	}
	lines := strings.Split(strings.TrimSpace(ps.Stdout), "\n")
	for i, line := range lines {
		if i >= 20 || strings.TrimSpace(line) == "" {
			continue
		}
		var row map[string]any
		if err := json.Unmarshal([]byte(line), &row); err != nil {
			status.Errors = append(status.Errors, "docker ps: unparseable container row")
			continue
		}
		id := asString(row["ID"])
		name := asString(row["Names"])
		image := asString(row["Image"])
		state := asString(row["State"])
		ports := dockerPorts(row["Ports"])
		createArgs := []string{}
		inspectDevices := map[string]bool{}
		inspectGroups := map[string]bool{}
		privileged := false
		envList := []string{}
		if id != "" {
			ins := runEnv(append(append([]string{}, base...), "inspect", id), 5*time.Second, dockerEnv)
			if ins.OK {
				var arr []any
				if err := json.Unmarshal([]byte(ins.Stdout), &arr); err == nil && len(arr) > 0 {
					obj := asMap(arr[0])
					name = strings.TrimPrefix(asString(obj["Name"]), "/")
					cfg := asMap(obj["Config"])
					if cfgImage := asString(cfg["Image"]); cfgImage != "" {
						image = cfgImage
					} else if image == "" {
						image = asString(obj["Image"])
					}
					envList = stringSlice(cfg["Env"])
					createArgs = stringSlice(cfg["Cmd"])
					hostCfg := asMap(obj["HostConfig"])
					privileged = asBool(hostCfg["Privileged"])
					for _, item := range asSlice(hostCfg["Devices"]) {
						d := asMap(item)
						if p := asString(d["PathOnHost"]); p != "" {
							addDevice(inspectDevices, p)
						}
					}
					for _, g := range stringSlice(hostCfg["GroupAdd"]) {
						inspectGroups[g] = true
					}
				}
			} else {
				status.Errors = append(status.Errors, "docker inspect: "+ins.Error)
			}
		}
		containers = append(containers, containerEntry(id, name, image, state, createArgs, inspectDevices, inspectGroups, privileged, envList, ports))
	}
	out["containers"] = containers
	return true, true
}

func cdiAMD() (bool, bool) {
	gpu, npu := false, false
	for _, dir := range []string{"/etc/cdi", "/var/run/cdi"} {
		entries, err := os.ReadDir(dir)
		if err != nil {
			continue
		}
		for _, e := range entries {
			ext := strings.ToLower(filepath.Ext(e.Name()))
			if ext != ".yaml" && ext != ".yml" && ext != ".json" {
				continue
			}
			info, err := e.Info()
			if err != nil || !info.Mode().IsRegular() || info.Size() > 64*1024 {
				continue
			}
			text, ok := shell.ReadText(filepath.Join(dir, e.Name()))
			if !ok {
				continue
			}
			if strings.Contains(text, "amd.com/gpu") {
				gpu = true
			}
			if strings.Contains(text, "amd.com/npu") {
				npu = true
			}
		}
	}
	return gpu, npu
}

func CollectContainer() (map[string]any, model.CollectorStatus) {
	status := model.CollectorStatus{Name: "container", OK: true, Errors: []string{}}
	out := map[string]any{
		"podman_installed": false,
		"docker_installed": false,
		"containers":       []map[string]any{},
		"runtimes":         []string{},
	}
	runtimes := map[string]bool{}
	podmanInstalled, podmanReachable := collectPodman(out, &status)
	podmanContainers := []map[string]any{}
	if c, ok := out["containers"].([]map[string]any); ok {
		podmanContainers = c
	}
	delete(out, "containers")
	if podmanInstalled {
		runtimes["podman"] = true
	}
	dockerInstalled, dockerReachable := collectDocker(out, &status)
	dockerContainers := []map[string]any{}
	if c, ok := out["containers"].([]map[string]any); ok {
		dockerContainers = c
	}
	out["containers"] = append(append([]map[string]any{}, podmanContainers...), dockerContainers...)
	if dockerInstalled {
		runtimes["docker"] = true
	}
	out["runtimes"] = uniqueSorted(runtimes)
	reachable := podmanReachable || dockerReachable
	out["daemon_reachable"] = reachable
	available := ""
	if podmanReachable {
		available = "podman"
	} else if dockerReachable {
		available = "docker"
	}
	out["runtime_available"] = available
	cdiGPU, cdiNPU := cdiAMD()
	out["cdi_specs_present"] = cdiGPU || cdiNPU
	out["cdi_amd_gpu"] = cdiGPU
	out["cdi_amd_npu"] = cdiNPU

	if podmanInstalled && !podmanReachable {
		status.OK = false
	}
	if dockerInstalled && !dockerReachable && !asBool(out["daemon_check_skipped"]) {
		status.OK = false
	}
	if !podmanInstalled && !dockerInstalled {
		status.OK = true
	}
	return out, status
}
