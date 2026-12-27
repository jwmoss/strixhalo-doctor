package collect

import (
	"fmt"
	"math"
	"os"
	"path/filepath"
	"regexp"
	"sort"
	"strconv"
	"strings"
	"syscall"
	"time"

	"github.com/jwmoss/strixhalo-doctor/internal/model"
	"github.com/jwmoss/strixhalo-doctor/internal/shell"
)

type gpuDevice struct {
	cardDir   string
	deviceDir string
	hwmonDir  string
	info      map[string]any
	busyPath  string
	tempPath  string
	powerPath string
	freqPath  string
	sclkPath  string
}

var gpuNameByID = map[string]string{
	"1002:1586": "AMD Strix Halo [Radeon 8050S/8060S]",
	"1002:1585": "AMD Strix Halo [Radeon 8050S/8060S]",
	"1002:150e": "AMD Strix Halo [Radeon 8050S/8060S]",
}

var (
	cardNameRE = regexp.MustCompile(`^card[0-9]+$`)
	mhzRE      = regexp.MustCompile(`(?i)(\d+)\s*mhz`)
)

func readTrim(path string) string {
	text, ok := shell.ReadText(path)
	if !ok {
		return ""
	}
	return strings.TrimSpace(text)
}

func readFloat(path string) (float64, bool) {
	text := readTrim(path)
	if text == "" {
		return 0, false
	}
	f, err := strconv.ParseFloat(strings.Fields(text)[0], 64)
	if err != nil || math.IsNaN(f) || math.IsInf(f, 0) {
		return 0, false
	}
	return f, true
}

func readInt64(path string) (int64, bool) {
	text := readTrim(path)
	if text == "" {
		return 0, false
	}
	v, err := strconv.ParseInt(strings.Fields(text)[0], 10, 64)
	if err != nil {
		return 0, false
	}
	return v, true
}

func readUevent(path string) map[string]string {
	out := map[string]string{}
	text, ok := shell.ReadText(path)
	if !ok {
		return out
	}
	for _, line := range strings.Split(text, "\n") {
		k, v, ok := strings.Cut(strings.TrimSpace(line), "=")
		if ok {
			out[k] = v
		}
	}
	return out
}

func numFromMapAny(m map[string]any, key string) (float64, bool) {
	switch x := m[key].(type) {
	case float64:
		return x, true
	case int64:
		return float64(x), true
	case int:
		return float64(x), true
	}
	return 0, false
}

func gfxTargetVersion(v int64) string {
	if v <= 0 {
		return ""
	}
	major := v / 10000
	minor := (v / 100) % 100
	stepping := v % 100
	return fmt.Sprintf("gfx%d%x%x", major, minor, stepping)
}

func activeDPMClock(text string) (float64, bool) {
	for _, line := range strings.Split(text, "\n") {
		if !strings.Contains(line, "*") {
			continue
		}
		if m := mhzRE.FindStringSubmatch(line); len(m) == 2 {
			if f, err := strconv.ParseFloat(m[1], 64); err == nil {
				return f, true
			}
		}
	}
	return 0, false
}

func deviceAccess(path string) map[string]any {
	entry := map[string]any{"path": path, "exists": false, "accessible": false}
	st, err := os.Stat(path)
	if err != nil {
		return entry
	}
	entry["exists"] = true
	entry["mode"] = fmt.Sprintf("%04o", st.Mode().Perm())
	if err := syscall.Access(path, 6); err == nil {
		entry["accessible"] = true
	}
	return entry
}

func parseKFDProperties(node string) map[string]int64 {
	props := map[string]int64{}
	if text, ok := shell.ReadText(filepath.Join(node, "properties")); ok {
		for _, line := range strings.Split(text, "\n") {
			fields := strings.Fields(line)
			if len(fields) != 2 {
				continue
			}
			if v, err := strconv.ParseInt(fields[1], 10, 64); err == nil {
				props[fields[0]] = v
			}
		}
	}
	for _, key := range []string{"gfx_target_version", "simd_count", "cu_per_simd_array", "array_count", "fw_version", "device_id", "max_engine_clk_fcompute", "drm_render_minor", "num_xcc"} {
		if _, ok := props[key]; ok {
			continue
		}
		if v, ok := readInt64(filepath.Join(node, key)); ok {
			props[key] = v
		}
	}
	return props
}

func collectKFD() map[string]any {
	out := map[string]any{}
	nodes, _ := filepath.Glob("/sys/class/kfd/kfd/topology/nodes/*")
	sort.Strings(nodes)
	for _, node := range nodes {
		props := parseKFDProperties(node)
		v := props["gfx_target_version"]
		if v <= 0 {
			continue
		}
		simd := props["simd_count"]
		if simd <= 0 {
			continue
		}
		entry := map[string]any{
			"node":               filepath.Base(node),
			"gfx_target":         gfxTargetVersion(v),
			"gfx_target_version": v,
			"simd_count":         simd,
			"cu_count":           simd / 2,
		}
		for _, key := range []string{"cu_per_simd_array", "array_count", "fw_version", "device_id", "max_engine_clk_fcompute", "drm_render_minor", "num_xcc"} {
			if val, ok := props[key]; ok {
				entry[key] = val
			}
		}
		if name := readTrim(filepath.Join(node, "name")); name != "" {
			entry["name"] = name
		}
		out = entry
		break
	}
	return out
}

func collectNPU() map[string]any {
	out := map[string]any{"present": false, "hardware_present": false, "devices": []map[string]any{}}
	nodes, _ := filepath.Glob("/sys/class/accel/accel*")
	sort.Strings(nodes)
	devices := []map[string]any{}
	for _, node := range nodes {
		base := filepath.Base(node)
		entry := map[string]any{"node": base}
		ueventPath := filepath.Join(node, "device", "uevent")
		uevent := readUevent(ueventPath)
		if driver := uevent["DRIVER"]; driver != "" {
			entry["driver"] = driver
		}
		if pciID := uevent["PCI_ID"]; pciID != "" {
			entry["pci_id"] = pciID
		}
		if slot := uevent["PCI_SLOT_NAME"]; slot != "" {
			entry["pci_slot"] = slot
		}
		if rev := readTrim(filepath.Join(node, "device", "revision")); rev != "" {
			entry["revision"] = rev
		}
		if speed := readTrim(filepath.Join(node, "device", "current_link_speed")); speed != "" {
			entry["current_link_speed"] = speed
		}
		devNode := filepath.Join("/dev/accel", base)
		entry["device_node"] = devNode
		devInfo := deviceAccess(devNode)
		entry["device_exists"] = devInfo["exists"]
		entry["accessible"] = devInfo["accessible"]
		if mode, ok := devInfo["mode"]; ok {
			entry["mode"] = mode
		}
		devices = append(devices, entry)
	}
	if len(devices) > 0 {
		out["present"] = true
		out["hardware_present"] = true
		out["devices"] = devices
		if d, ok := devices[0]["driver"].(string); ok {
			out["driver"] = d
		}
		if pci, ok := devices[0]["pci_id"].(string); ok {
			out["pci_id"] = pci
		}
		return out
	}

	// The accelerator class only appears after amdxdna binds the device. Detect
	// known XDNA PCI hardware independently so a missing driver is still reported.
	pciPaths, _ := filepath.Glob("/sys/bus/pci/devices/*")
	sort.Strings(pciPaths)
	for _, dev := range pciPaths {
		vendor := strings.ToLower(readTrim(filepath.Join(dev, "vendor")))
		device := strings.ToLower(readTrim(filepath.Join(dev, "device")))
		id := strings.TrimPrefix(vendor, "0x") + ":" + strings.TrimPrefix(device, "0x")
		if id != "1022:17f0" && id != "1022:1502" {
			continue
		}
		entry := map[string]any{
			"node": "pci", "pci_id": id, "pci_slot": filepath.Base(dev),
			"device_exists": false, "accessible": false, "device_node": "",
		}
		if target, err := os.Readlink(filepath.Join(dev, "driver")); err == nil {
			entry["driver"] = filepath.Base(target)
		}
		devices = append(devices, entry)
	}
	if len(devices) > 0 {
		out["present"] = true
		out["hardware_present"] = true
		out["devices"] = devices
		if d, ok := devices[0]["driver"].(string); ok {
			out["driver"] = d
		}
		if pci, ok := devices[0]["pci_id"].(string); ok {
			out["pci_id"] = pci
		}
	}
	return out
}

func collectThermalZones() map[string]any {
	out := map[string]any{}
	zones, _ := filepath.Glob("/sys/class/thermal/thermal_zone*")
	sort.Strings(zones)
	for _, zone := range zones {
		name := filepath.Base(zone)
		typ := readTrim(filepath.Join(zone, "type"))
		if typ != "" {
			name = typ
		}
		if v, ok := readFloat(filepath.Join(zone, "temp")); ok {
			out[name] = v / 1000.0
		}
	}
	return out
}

func findHwmon(deviceDir string) string {
	paths, _ := filepath.Glob(filepath.Join(deviceDir, "hwmon", "hwmon*"))
	sort.Strings(paths)
	if len(paths) > 0 {
		return paths[0]
	}
	return ""
}

func readGPUSample(dev *gpuDevice) model.MetricSample {
	now := time.Now().UTC()
	sample := model.MetricSample{Timestamp: &now}
	if v, ok := readFloat(dev.busyPath); ok {
		sample.GPUUtilizationPercent = &v
	}
	if v, ok := readFloat(dev.tempPath); ok {
		c := v / 1000.0
		sample.GPUTemperatureC = &c
	}
	if v, ok := readFloat(dev.powerPath); ok {
		w := v / 1000000.0
		sample.GPUPowerDrawWatts = &w
	}
	if v, ok := readFloat(dev.freqPath); ok {
		mhz := v / 1000000.0
		sample.GPUClockMHz = &mhz
	} else if text, ok := shell.ReadText(dev.sclkPath); ok {
		if mhz, ok := activeDPMClock(text); ok {
			sample.GPUClockMHz = &mhz
		}
	}
	return sample
}

func completeSample(s model.MetricSample) bool {
	return s.GPUUtilizationPercent != nil && s.GPUPowerDrawWatts != nil &&
		s.GPUClockMHz != nil && s.GPUTemperatureC != nil
}

func peakSample(samples []model.MetricSample) *model.MetricSample {
	var best *model.MetricSample
	bestUtil := -1.0
	bestPower := -1.0
	for i := range samples {
		s := &samples[i]
		if s.GPUUtilizationPercent == nil {
			continue
		}
		util := *s.GPUUtilizationPercent
		power := 0.0
		if s.GPUPowerDrawWatts != nil {
			power = *s.GPUPowerDrawWatts
		}
		if util > bestUtil || (util == bestUtil && power > bestPower) {
			best = s
			bestUtil = util
			bestPower = power
		}
	}
	return best
}

func CollectGPU(sampleSeconds int) (map[string]any, []model.MetricSample, model.CollectorStatus) {
	status := model.CollectorStatus{Name: "gpu", OK: true, Errors: []string{}}
	out := map[string]any{"available": false}
	samples := []model.MetricSample{}
	if sampleSeconds < 1 {
		sampleSeconds = 1
	}

	cards, _ := filepath.Glob("/sys/class/drm/card*")
	sort.Strings(cards)
	devices := []*gpuDevice{}
	gpus := []map[string]any{}
	for _, cardDir := range cards {
		if !cardNameRE.MatchString(filepath.Base(cardDir)) {
			continue
		}
		deviceDir := filepath.Join(cardDir, "device")
		uevent := readUevent(filepath.Join(deviceDir, "uevent"))
		if uevent["DRIVER"] != "amdgpu" {
			continue
		}
		pciID := strings.ToLower(uevent["PCI_ID"])
		info := map[string]any{
			"card":               filepath.Base(cardDir),
			"pci_slot":           uevent["PCI_SLOT_NAME"],
			"pci_id":             pciID,
			"vendor":             readTrim(filepath.Join(deviceDir, "vendor")),
			"device":             readTrim(filepath.Join(deviceDir, "device")),
			"revision":           readTrim(filepath.Join(deviceDir, "revision")),
			"driver":             uevent["DRIVER"],
			"vbios_version":      readTrim(filepath.Join(deviceDir, "vbios_version")),
			"fw_version":         readTrim(filepath.Join(deviceDir, "fw_version")),
			"numa_node":          readTrim(filepath.Join(deviceDir, "numa_node")),
			"local_cpulist":      readTrim(filepath.Join(deviceDir, "local_cpulist")),
			"current_link_speed": readTrim(filepath.Join(deviceDir, "current_link_speed")),
			"max_link_speed":     readTrim(filepath.Join(deviceDir, "max_link_speed")),
		}
		name := gpuNameByID[pciID]
		if name == "" {
			name = "AMD amdgpu device " + pciID
		}
		info["name"] = name

		memFiles := map[string]string{
			"vram_total_bytes":     "mem_info_vram_total",
			"vram_used_bytes":      "mem_info_vram_used",
			"gtt_total_bytes":      "mem_info_gtt_total",
			"gtt_used_bytes":       "mem_info_gtt_used",
			"vis_vram_total_bytes": "mem_info_vis_vram_total",
			"vis_vram_used_bytes":  "mem_info_vis_vram_used",
			"preempt_used_bytes":   "mem_info_preempt_used",
		}
		for key, file := range memFiles {
			if v, ok := readInt64(filepath.Join(deviceDir, file)); ok {
				info[key] = v
			}
		}
		if v, ok := readFloat(filepath.Join(deviceDir, "gpu_busy_percent")); ok {
			info["gpu_busy_percent"] = v
		}
		info["power_dpm_force_performance_level"] = readTrim(filepath.Join(deviceDir, "power_dpm_force_performance_level"))
		info["power_dpm_state"] = readTrim(filepath.Join(deviceDir, "power_dpm_state"))
		info["power_state"] = readTrim(filepath.Join(deviceDir, "power_state"))
		info["pp_cur_state"] = readTrim(filepath.Join(deviceDir, "pp_cur_state"))
		info["pp_dpm_sclk"] = readTrim(filepath.Join(deviceDir, "pp_dpm_sclk"))
		info["pp_dpm_mclk"] = readTrim(filepath.Join(deviceDir, "pp_dpm_mclk"))

		hwmon := findHwmon(deviceDir)
		tempPath := ""
		powerPath := ""
		freqPath := ""
		if hwmon != "" {
			tempPath = filepath.Join(hwmon, "temp1_input")
			if _, ok := readFloat(tempPath); ok {
				info["temp_label"] = readTrim(filepath.Join(hwmon, "temp1_label"))
			}
			if _, ok := readFloat(filepath.Join(hwmon, "power1_average")); ok {
				powerPath = filepath.Join(hwmon, "power1_average")
			} else {
				powerPath = filepath.Join(hwmon, "power1_input")
			}
			if _, ok := readFloat(powerPath); ok {
				info["power_label"] = readTrim(filepath.Join(hwmon, "power1_label"))
			}
			freqPath = filepath.Join(hwmon, "freq1_input")
			if _, ok := readFloat(freqPath); ok {
				info["freq_label"] = readTrim(filepath.Join(hwmon, "freq1_label"))
			}
		}
		if _, err := os.Stat(filepath.Join(deviceDir, "gpu_metrics")); err == nil {
			info["gpu_metrics_available"] = true
		} else {
			info["gpu_metrics_available"] = false
		}

		dev := &gpuDevice{
			cardDir:   cardDir,
			deviceDir: deviceDir,
			hwmonDir:  hwmon,
			info:      info,
			busyPath:  filepath.Join(deviceDir, "gpu_busy_percent"),
			tempPath:  tempPath,
			powerPath: powerPath,
			freqPath:  freqPath,
			sclkPath:  filepath.Join(deviceDir, "pp_dpm_sclk"),
		}
		devices = append(devices, dev)
		gpus = append(gpus, info)
	}

	if len(devices) == 0 {
		status.OK = false
		status.Errors = append(status.Errors, "no AMD amdgpu device found in /sys/class/drm")
		return out, samples, status
	}

	out["available"] = true
	out["gpu_count"] = len(gpus)
	out["gpus"] = gpus
	out["name"] = gpus[0]["name"]
	if driver, ok := shell.ReadText("/sys/module/amdgpu/version"); ok && strings.TrimSpace(driver) != "" {
		out["driver_version"] = strings.TrimSpace(driver)
	} else if shell.Which("modinfo") {
		res := shell.Run([]string{"modinfo", "-F", "version", "amdgpu"}, 5*time.Second)
		if res.OK && strings.TrimSpace(res.Stdout) != "" {
			out["driver_version"] = strings.TrimSpace(res.Stdout)
		}
	}
	if _, ok := out["driver_version"]; !ok {
		if release := readTrim("/proc/sys/kernel/osrelease"); release != "" {
			out["driver_version"] = release
		} else {
			out["driver_version"] = ""
		}
	}

	kfd := collectKFD()
	if len(kfd) > 0 {
		out["amdgpu"] = kfd
	}
	renderNode := "/dev/dri/renderD128"
	if minor, ok := numFromMapAny(kfd, "drm_render_minor"); ok && minor > 0 {
		renderNode = fmt.Sprintf("/dev/dri/renderD%d", int64(minor))
	}
	cardNode := "/dev/dri/card0"
	if len(devices) > 0 {
		cardNode = "/dev/dri/" + filepath.Base(devices[0].cardDir)
	}
	out["render_node"] = renderNode
	out["card_node"] = cardNode
	out["npu"] = collectNPU()
	devs := map[string]any{}
	seenDevs := map[string]bool{}
	for _, path := range []string{"/dev/kfd", renderNode, cardNode, "/dev/accel/accel0"} {
		if seenDevs[path] {
			continue
		}
		seenDevs[path] = true
		devs[path] = deviceAccess(path)
	}
	out["devices"] = devs
	out["thermal_zones"] = collectThermalZones()

	sampleErrors := []string{}
	for i := 0; i < sampleSeconds; i++ {
		if i > 0 {
			time.Sleep(time.Second)
		}
		sample := readGPUSample(devices[0])
		samples = append(samples, sample)
		if !completeSample(sample) {
			sampleErrors = append(sampleErrors, fmt.Sprintf("sysfs sample %d: missing or invalid utilization, power, clock, or temperature", i+1))
		}
	}
	if peak := peakSample(samples); peak != nil {
		peakMap := map[string]any{}
		if peak.GPUUtilizationPercent != nil {
			peakMap["gpu_utilization_percent"] = *peak.GPUUtilizationPercent
		} else {
			peakMap["gpu_utilization_percent"] = nil
		}
		if peak.GPUPowerDrawWatts != nil {
			peakMap["gpu_power_draw_watts"] = *peak.GPUPowerDrawWatts
		} else {
			peakMap["gpu_power_draw_watts"] = nil
		}
		if peak.GPUClockMHz != nil {
			peakMap["gpu_clock_mhz"] = *peak.GPUClockMHz
		} else {
			peakMap["gpu_clock_mhz"] = nil
		}
		if peak.GPUTemperatureC != nil {
			peakMap["gpu_temperature_c"] = *peak.GPUTemperatureC
		} else {
			peakMap["gpu_temperature_c"] = nil
		}
		out["peak"] = peakMap
	}
	out["sampler"] = "sysfs"

	anyComplete := false
	for _, s := range samples {
		if completeSample(s) {
			anyComplete = true
			break
		}
	}
	if anyComplete {
		status.OK = true
		if len(sampleErrors) > 0 {
			out["partial_samples"] = len(sampleErrors)
		}
	} else {
		status.OK = false
		status.Errors = append(status.Errors, sampleErrors...)
		if len(status.Errors) == 0 {
			status.Errors = append(status.Errors, "GPU sampling produced no complete sample")
		}
	}
	return out, samples, status
}
