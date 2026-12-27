package collect

import (
	"math"
	"strconv"
	"strings"

	"github.com/jwmoss/strixhalo-doctor/internal/model"
	"github.com/jwmoss/strixhalo-doctor/internal/shell"
)

func parseMeminfo(text string) map[string]int64 {
	out := map[string]int64{}
	for _, line := range strings.Split(text, "\n") {
		k, v, ok := strings.Cut(line, ":")
		if !ok {
			continue
		}
		parts := strings.Fields(v)
		if len(parts) == 0 {
			continue
		}
		n, err := strconv.ParseInt(parts[0], 10, 64)
		if err != nil || n < 0 {
			continue
		}
		out[strings.TrimSpace(k)] = n
	}
	return out
}

func parsePSI(text string, errors *[]string) map[string]map[string]float64 {
	out := map[string]map[string]float64{}
	for _, line := range strings.Split(text, "\n") {
		parts := strings.Fields(line)
		if len(parts) == 0 {
			continue
		}
		scope := parts[0]
		values := map[string]float64{}
		for _, p := range parts[1:] {
			k, v, ok := strings.Cut(p, "=")
			if !ok {
				continue
			}
			f, err := strconv.ParseFloat(v, 64)
			if err != nil || math.IsNaN(f) || math.IsInf(f, 0) || f < 0 {
				*errors = append(*errors, "PSI "+scope+"."+k+": invalid value")
				continue
			}
			values[k] = f
		}
		if len(values) > 0 {
			out[scope] = values
		}
	}
	return out
}

func readPSI(path string, errors *[]string) map[string]map[string]float64 {
	text, ok := shell.ReadText(path)
	if !ok {
		// PSI is optional when the kernel is built without CONFIG_PSI.
		return map[string]map[string]float64{}
	}
	psi := parsePSI(text, errors)
	for _, scope := range []string{"some", "full"} {
		if _, ok := psi[scope]["avg10"]; !ok {
			*errors = append(*errors, "missing or invalid:"+path+" "+scope+".avg10")
		}
	}
	return psi
}

func CollectMemory() (*model.MemorySnapshot, model.CollectorStatus) {
	status := model.CollectorStatus{Name: "memory", OK: true, Errors: []string{}}
	snap := &model.MemorySnapshot{}

	if text, ok := shell.ReadText("/proc/meminfo"); ok {
		d := parseMeminfo(text)
		if v, ok := d["MemTotal"]; ok {
			snap.MemTotalKB = &v
		} else {
			status.Errors = append(status.Errors, "/proc/meminfo: missing or invalid MemTotal")
		}
		if v, ok := d["MemAvailable"]; ok {
			snap.MemAvailableKB = &v
		} else {
			status.Errors = append(status.Errors, "/proc/meminfo: missing or invalid MemAvailable")
		}
		if v, ok := d["SwapTotal"]; ok {
			snap.SwapTotalKB = &v
		} else {
			status.Errors = append(status.Errors, "/proc/meminfo: missing or invalid SwapTotal")
		}
		if v, ok := d["SwapFree"]; ok {
			snap.SwapFreeKB = &v
		} else {
			status.Errors = append(status.Errors, "/proc/meminfo: missing or invalid SwapFree")
		}
	} else {
		status.Errors = append(status.Errors, "missing:/proc/meminfo")
	}

	snap.PSIMemory = readPSI("/proc/pressure/memory", &status.Errors)
	snap.PSIIO = readPSI("/proc/pressure/io", &status.Errors)
	status.OK = snap.MemTotalKB != nil
	return snap, status
}
