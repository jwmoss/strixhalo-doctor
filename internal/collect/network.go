package collect

import (
	"os"
	"path/filepath"
	"sort"
	"strconv"
	"strings"

	"github.com/jwmoss/strixhalo-doctor/internal/model"
	"github.com/jwmoss/strixhalo-doctor/internal/shell"
)

func CollectNetwork() (map[string]any, model.CollectorStatus) {
	status := model.CollectorStatus{Name: "network", OK: true, Errors: []string{}}
	interfaces := []map[string]any{}
	paths, err := filepath.Glob("/sys/class/net/*")
	if err != nil || len(paths) == 0 {
		status.Errors = append(status.Errors, "/sys/class/net: no network interfaces listed")
	}
	sort.Strings(paths)
	for _, path := range paths {
		name := filepath.Base(path)
		if name == "lo" || name == "bonding_masters" {
			continue
		}
		entry := map[string]any{"name": name}
		if speedText, ok := shell.ReadText(filepath.Join(path, "speed")); ok {
			speedText = strings.TrimSpace(speedText)
			if speedText != "" && speedText != "-1" {
				if speed, err := strconv.Atoi(speedText); err == nil {
					entry["speed_mbps"] = speed
				} else {
					status.Errors = append(status.Errors, name+": invalid link speed")
				}
			}
		}
		if operstate, ok := shell.ReadText(filepath.Join(path, "operstate")); ok {
			entry["operstate"] = strings.TrimSpace(operstate)
		} else {
			status.Errors = append(status.Errors, name+": cannot read operstate")
		}
		driverLink := filepath.Join(path, "device", "driver")
		if target, err := os.Readlink(driverLink); err == nil {
			entry["driver"] = filepath.Base(target)
		}
		if _, err := os.Stat(filepath.Join(path, "wireless")); err == nil {
			entry["wireless"] = true
		}
		if entry["operstate"] == "up" {
			if _, hasSpeed := entry["speed_mbps"]; !hasSpeed {
				if _, wireless := entry["wireless"]; !wireless {
					if driver, ok := entry["driver"].(string); ok && driver != "" {
						status.Errors = append(status.Errors, name+": link speed unavailable for active physical interface")
					}
				}
			}
		}
		interfaces = append(interfaces, entry)
	}
	out := map[string]any{"interfaces": interfaces}
	status.OK = len(interfaces) > 0 || len(status.Errors) == 0
	return out, status
}
