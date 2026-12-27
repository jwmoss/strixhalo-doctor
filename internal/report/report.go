package report

import (
	"fmt"
	"io"
	"sort"
	"strconv"
	"strings"

	"github.com/jwmoss/strixhalo-doctor/internal/model"
)

func printable(text string) string {
	text = strings.ReplaceAll(text, "\r\n", "\n")
	text = strings.ReplaceAll(text, "\r", "")
	return strings.Map(func(r rune) rune {
		if r == '\n' || r == '\t' {
			return r
		}
		if r < 0x20 || (r >= 0x7f && r <= 0x9f) {
			return -1
		}
		return r
	}, text)
}

func codeFence(content string) string {
	longest, run := 0, 0
	for _, r := range content {
		if r == '`' {
			run++
			if run > longest {
				longest = run
			}
		} else {
			run = 0
		}
	}
	if longest < 3 {
		return "```"
	}
	return strings.Repeat("`", longest+1)
}

func tailRunes(text string, maxRunes int) string {
	runes := []rune(text)
	if len(runes) <= maxRunes {
		return text
	}
	return string(runes[len(runes)-maxRunes:])
}

func reading(v any) string {
	if v == nil {
		return "n/a"
	}
	return fmt.Sprintf("%v", v)
}

func num(v any) (float64, bool) {
	switch x := v.(type) {
	case float64:
		return x, true
	case float32:
		return float64(x), true
	case int:
		return float64(x), true
	case int64:
		return float64(x), true
	case uint64:
		return float64(x), true
	}
	return 0, false
}

func mapOf(v any) map[string]any {
	switch m := v.(type) {
	case map[string]any:
		if m != nil {
			return m
		}
	case map[string]string:
		out := map[string]any{}
		for k, val := range m {
			out[k] = val
		}
		return out
	case map[string]bool:
		out := map[string]any{}
		for k, val := range m {
			out[k] = val
		}
		return out
	}
	return map[string]any{}
}

func sliceOf(v any) []any {
	switch s := v.(type) {
	case []any:
		return s
	case []map[string]any:
		out := make([]any, len(s))
		for i, item := range s {
			out[i] = item
		}
		return out
	case []string:
		out := make([]any, len(s))
		for i, item := range s {
			out[i] = item
		}
		return out
	}
	return nil
}

func stringVal(v any) string {
	if s, ok := v.(string); ok {
		return s
	}
	return ""
}

func boolVal(v any) bool {
	if b, ok := v.(bool); ok {
		return b
	}
	return false
}

func stringList(v any) []string {
	if s, ok := v.([]string); ok {
		return s
	}
	out := []string{}
	for _, item := range sliceOf(v) {
		if s, ok := item.(string); ok {
			out = append(out, s)
		}
	}
	return out
}

func list(items []string) string {
	lines := make([]string, 0, len(items))
	for _, item := range items {
		lines = append(lines, "- "+strings.Join(strings.Fields(item), " "))
	}
	return strings.Join(lines, "\n")
}

func section(title, body string) string {
	if strings.TrimSpace(body) == "" {
		return ""
	}
	return "## " + title + "\n\n" + strings.TrimSpace(body) + "\n"
}

func RenderConsole(w io.Writer, report *model.ScanReport) {
	status := report.OverallStatus()
	fmt.Fprintf(w, "\nStrix Halo Doctor Scan — Overall: %s\n", status)
	if report.Incomplete() {
		fmt.Fprintln(w, "Some checks could not finish. See collector notes and rule errors; system health is not fully assessed.")
	}

	python := mapOf(report.ROCm["python"])
	interpreter := stringVal(python["executable"])
	if interpreter == "" {
		interpreter = stringVal(report.ROCm["python_executable"])
	}
	if interpreter != "" {
		fmt.Fprintf(w, "Selected Python environment: %s\n", printable(interpreter))
		if len(python) == 0 {
			fmt.Fprintln(w, "The Python probe did not complete; this environment was not assessed.")
		} else if ok, _ := python["torch_import_ok"].(bool); !ok {
			fmt.Fprintln(w, "PyTorch could not be imported in this environment; its ROCm compatibility was not assessed.")
		}
	}

	if peak := mapOf(report.GPU["peak"]); len(peak) > 0 {
		fmt.Fprintf(w, "GPU peak during scan: util=%s%%, power=%s W, clock=%s MHz, temp=%s C  (samples=%d, sampler=%s)\n",
			reading(peak["gpu_utilization_percent"]), reading(peak["gpu_power_draw_watts"]),
			reading(peak["gpu_clock_mhz"]), reading(peak["gpu_temperature_c"]),
			len(report.GPUSamples), stringVal(report.GPU["sampler"]))
	}

	if len(report.Findings) == 0 {
		if report.Incomplete() {
			fmt.Fprintln(w, "No findings from the checks that completed.")
		} else {
			fmt.Fprintln(w, "No issues detected.")
		}
	} else {
		fmt.Fprintln(w, "\nFindings:")
		for i, f := range report.Findings {
			fmt.Fprintf(w, "\n%d. %s  [%s]  (%s)\n", i+1, printable(f.Title), f.Severity, f.RuleID)
			if len(f.Evidence) > 0 {
				fmt.Fprintln(w, "   Evidence:")
				for _, e := range f.Evidence {
					fmt.Fprintf(w, "     - %s\n", printable(e))
				}
			}
			if f.Explanation != "" {
				fmt.Fprintf(w, "   %s\n", printable(f.Explanation))
			}
			if len(f.RecommendedActions) > 0 {
				fmt.Fprintln(w, "   Next steps:")
				for _, a := range f.RecommendedActions {
					fmt.Fprintf(w, "     - %s\n", printable(a))
				}
			}
			if len(f.FixCommands) > 0 {
				fmt.Fprintln(w, "   Suggested commands (review before running):")
				for _, cmd := range f.FixCommands {
					fmt.Fprintf(w, "     %s\n", printable(cmd))
				}
			}
			if len(f.EscalationActions) > 0 {
				fmt.Fprintln(w, "   Escalation:")
				for _, a := range f.EscalationActions {
					fmt.Fprintf(w, "     - %s\n", printable(a))
				}
			}
		}
	}

	errs := []model.CollectorStatus{}
	for _, s := range report.CollectorStatuses {
		if !s.OK || len(s.Errors) > 0 {
			errs = append(errs, s)
		}
	}
	if len(errs) > 0 {
		fmt.Fprintln(w, "\nCollector notes:")
		for _, s := range errs {
			fmt.Fprintf(w, "  - %s: ok=%t; %s\n", s.Name, s.OK, printable(strings.Join(s.Errors, ", ")))
		}
	}
}

func renderMarkdownBody(report *model.ScanReport) string {
	lines := []string{}
	lines = append(lines, "# Strix Halo Doctor Report\n")
	lines = append(lines, fmt.Sprintf("**Overall: %s**  ", report.OverallStatus()))
	lines = append(lines, fmt.Sprintf("Schema version: %s  ", report.SchemaVersion))
	lines = append(lines, fmt.Sprintf("Strix Halo Doctor version: %s  ", report.Version))
	lines = append(lines, fmt.Sprintf("Created at: %s  ", report.CreatedAt.Format("2006-01-02T15:04:05Z07:00")))
	lines = append(lines, fmt.Sprintf("Anonymized: %t\n", report.Anonymized))
	if report.Incomplete() {
		lines = append(lines, "Some checks could not finish. See collector notes and rule errors; system health is not fully assessed.\n")
	}

	if len(report.Findings) > 0 {
		lines = append(lines, "## Findings\n")
		for i, f := range report.Findings {
			lines = append(lines, fmt.Sprintf("### %d. %s — `%s` (%s)\n", i+1, f.Title, f.Severity, f.RuleID))
			if f.Explanation != "" {
				lines = append(lines, f.Explanation+"\n")
			}
			if len(f.Evidence) > 0 {
				lines = append(lines, "**Evidence:**\n")
				escaped := make([]string, len(f.Evidence))
				for j, e := range f.Evidence {
					escaped[j] = strings.ReplaceAll(e, "<", `\<`)
				}
				lines = append(lines, list(escaped)+"\n")
			}
			if len(f.RecommendedActions) > 0 {
				lines = append(lines, "**Next steps:**\n")
				lines = append(lines, list(f.RecommendedActions)+"\n")
			}
			if len(f.FixCommands) > 0 {
				lines = append(lines, "**Suggested commands (review before running):**\n")
				cmdText := strings.Join(f.FixCommands, "\n")
				fence := codeFence(cmdText)
				lines = append(lines, fence+"bash\n"+cmdText+"\n"+fence+"\n")
			}
			if len(f.EscalationActions) > 0 {
				lines = append(lines, "**Escalation:**\n")
				lines = append(lines, list(f.EscalationActions)+"\n")
			}
		}
	} else {
		summary := "No issues detected."
		if report.Incomplete() {
			summary = "No findings from the checks that completed."
		}
		lines = append(lines, "## Findings\n\n"+summary+"\n")
	}

	python := mapOf(report.ROCm["python"])
	interpreter := stringVal(python["executable"])
	if interpreter == "" {
		interpreter = stringVal(report.ROCm["python_executable"])
	}
	if interpreter != "" {
		body := []string{"- Interpreter: `" + interpreter + "`"}
		if len(python) == 0 {
			body = append(body, "- The Python probe did not complete; this environment was not assessed.")
		} else if ok, _ := python["torch_import_ok"].(bool); !ok {
			body = append(body, "- PyTorch could not be imported here; its ROCm compatibility was not assessed.")
		} else {
			body = append(body, fmt.Sprintf("- torch: `%s`", stringVal(python["torch_version"])))
			body = append(body, fmt.Sprintf("- torch.version.hip: `%v`", python["torch_hip_version"]))
			body = append(body, fmt.Sprintf("- torch.cuda.is_available(): `%v`", python["torch_cuda_available"]))
		}
		lines = append(lines, section("Selected Python environment", strings.Join(body, "\n")))
	}

	osBody := []string{}
	osRel := mapOf(report.OS["os_release"])
	for _, k := range []string{"PRETTY_NAME", "NAME", "VERSION", "ID"} {
		if v := stringVal(osRel[k]); v != "" {
			osBody = append(osBody, fmt.Sprintf("- %s: %s", k, v))
		}
	}
	for _, k := range []string{"uname", "arch", "cpu_model"} {
		if v := stringVal(report.OS[k]); v != "" {
			osBody = append(osBody, fmt.Sprintf("- %s: `%s`", k, v))
		}
	}
	if v := stringVal(report.OS["kernel_cmdline"]); v != "" {
		osBody = append(osBody, fmt.Sprintf("- kernel_cmdline: `%s`", v))
	}
	if v, ok := num(report.OS["ttm_pages_limit"]); ok {
		osBody = append(osBody, fmt.Sprintf("- ttm.pages_limit: %d (%.1f GiB)", int64(v), v*4096/(1024*1024*1024)))
	}
	if dmi := mapOf(report.Firmware["dmi"]); len(dmi) > 0 {
		for _, k := range []string{"sys_vendor", "product_name", "board_name", "bios_version", "bios_date"} {
			if v := stringVal(dmi[k]); v != "" {
				osBody = append(osBody, fmt.Sprintf("- %s: %s", k, v))
			}
		}
	}
	if len(osBody) > 0 {
		lines = append(lines, section("Hardware and OS", strings.Join(osBody, "\n")))
	}

	gpuBody := []string{}
	if len(report.GPU) > 0 {
		gpuBody = append(gpuBody, fmt.Sprintf("- available: %v", report.GPU["available"]))
		if v, ok := num(report.GPU["gpu_count"]); ok {
			gpuBody = append(gpuBody, fmt.Sprintf("- gpu_count: %d", int(v)))
		}
		if v := stringVal(report.GPU["name"]); v != "" {
			gpuBody = append(gpuBody, "- name: "+v)
		}
		if v := stringVal(report.GPU["driver_version"]); v != "" {
			gpuBody = append(gpuBody, "- driver_version: "+v)
		}
		if amdgpu := mapOf(report.GPU["amdgpu"]); len(amdgpu) > 0 {
			gpuBody = append(gpuBody, fmt.Sprintf("- gfx_target: `%s`", stringVal(amdgpu["gfx_target"])))
			if v, ok := num(amdgpu["cu_count"]); ok {
				gpuBody = append(gpuBody, fmt.Sprintf("- compute_units: %d", int(v)))
			}
		}
		if gpus := sliceOf(report.GPU["gpus"]); len(gpus) > 0 {
			g := mapOf(gpus[0])
			if v, ok := num(g["gtt_used_bytes"]); ok {
				if total, ok2 := num(g["gtt_total_bytes"]); ok2 && total > 0 {
					gpuBody = append(gpuBody, fmt.Sprintf("- GTT used: %.1f GB / %.1f GB", v/(1024*1024*1024), total/(1024*1024*1024)))
				}
			}
			if v, ok := num(g["vram_total_bytes"]); ok {
				gpuBody = append(gpuBody, fmt.Sprintf("- VRAM carveout: %.1f GB", v/(1024*1024*1024)))
			}
			if v := stringVal(g["power_dpm_force_performance_level"]); v != "" {
				gpuBody = append(gpuBody, "- power_dpm_force_performance_level: `"+v+"`")
			}
		}
		if npu := mapOf(report.GPU["npu"]); len(npu) > 0 {
			gpuBody = append(gpuBody, fmt.Sprintf("- NPU present: %v, driver: `%s`", npu["present"], stringVal(npu["driver"])))
		}
	}
	if len(report.GPUSamples) > 0 {
		gpuBody = append(gpuBody, "\n**GPU samples:**")
		for _, s := range report.GPUSamples {
			util := "n/a"
			if s.GPUUtilizationPercent != nil {
				util = strconv.FormatFloat(*s.GPUUtilizationPercent, 'f', -1, 64)
			}
			power := "n/a"
			if s.GPUPowerDrawWatts != nil {
				power = strconv.FormatFloat(*s.GPUPowerDrawWatts, 'f', -1, 64)
			}
			clock := "n/a"
			if s.GPUClockMHz != nil {
				clock = strconv.FormatFloat(*s.GPUClockMHz, 'f', -1, 64)
			}
			temp := "n/a"
			if s.GPUTemperatureC != nil {
				temp = strconv.FormatFloat(*s.GPUTemperatureC, 'f', -1, 64)
			}
			gpuBody = append(gpuBody, fmt.Sprintf("- util=%s %%, power=%s W, clock=%s MHz, temp=%s C", util, power, clock, temp))
		}
	}
	if len(gpuBody) > 0 {
		lines = append(lines, section("GPU telemetry", strings.Join(gpuBody, "\n")))
	}

	if report.Memory != nil {
		memBody := []string{}
		m := report.Memory
		if m.MemTotalKB != nil {
			memBody = append(memBody, fmt.Sprintf("- MemTotal: %.1f GB", float64(*m.MemTotalKB)/(1024*1024)))
		}
		if m.MemAvailableKB != nil {
			memBody = append(memBody, fmt.Sprintf("- MemAvailable: %.1f GB", float64(*m.MemAvailableKB)/(1024*1024)))
		}
		if m.SwapTotalKB != nil && m.SwapFreeKB != nil {
			memBody = append(memBody, fmt.Sprintf("- Swap used: %.1f GB", float64(*m.SwapTotalKB-*m.SwapFreeKB)/(1024*1024)))
		}
		if len(m.PSIMemory) > 0 {
			memBody = append(memBody, fmt.Sprintf("- memory PSI: `%v`", m.PSIMemory))
		}
		if len(m.PSIIO) > 0 {
			memBody = append(memBody, fmt.Sprintf("- io PSI: `%v`", m.PSIIO))
		}
		if len(memBody) > 0 {
			lines = append(lines, section("Memory pressure", strings.Join(memBody, "\n")))
		}
	}

	if len(report.ROCm) > 0 {
		rocmBody := []string{}
		env := mapOf(report.ROCm["env"])
		keys := make([]string, 0, len(env))
		for k := range env {
			keys = append(keys, k)
		}
		sort.Strings(keys)
		for _, k := range keys {
			rocmBody = append(rocmBody, fmt.Sprintf("- %s=%s", k, stringVal(env[k])))
		}
		if targets := stringList(report.ROCm["rocminfo_gfx_targets"]); len(targets) > 0 {
			rocmBody = append(rocmBody, "- rocminfo targets: "+strings.Join(targets, ", "))
		}
		if libs := stringList(report.ROCm["rocm_libs"]); len(libs) > 0 {
			rocmBody = append(rocmBody, "- ROCm libraries: "+strings.Join(libs, ", "))
		}
		if len(rocmBody) > 0 {
			lines = append(lines, section("ROCm environment", strings.Join(rocmBody, "\n")))
		}
	}

	if len(report.Container) > 0 {
		c := report.Container
		body := []string{
			fmt.Sprintf("- podman_installed: %v, reachable: %v", c["podman_installed"], c["podman_reachable"]),
			fmt.Sprintf("- docker_installed: %v, reachable: %v", c["docker_installed"], c["docker_reachable"]),
			fmt.Sprintf("- runtime_available: %v", c["runtime_available"]),
		}
		containers := sliceOf(c["containers"])
		if len(containers) > 0 {
			body = append(body, fmt.Sprintf("- running containers: %d", len(containers)))
			for _, item := range containers {
				ct := mapOf(item)
				body = append(body, fmt.Sprintf("  - %s backend=%s image=%s devices=%v gpu_access=%v npu_access=%v",
					stringVal(ct["name"]), stringVal(ct["backend"]), stringVal(ct["image"]),
					stringList(ct["devices"]), ct["gpu_access"], ct["npu_access"]))
			}
		}
		lines = append(lines, section("Container runtime", strings.Join(body, "\n")))
	}

	modelProcs := []model.ProcessInfo{}
	for _, p := range report.Processes {
		if p.DetectedBackend != nil && *p.DetectedBackend != "" {
			modelProcs = append(modelProcs, p)
		}
	}
	if len(modelProcs) > 0 {
		body := []string{}
		for i, p := range modelProcs {
			if i >= 20 {
				break
			}
			rss := 0.0
			if p.RSSKB != nil {
				rss = float64(*p.RSSKB) / (1024 * 1024)
			}
			body = append(body, fmt.Sprintf("- pid=%d backend=%s rss=%.1f GB cmd=`%s`", p.PID, *p.DetectedBackend, rss, p.Command))
		}
		lines = append(lines, section("Running model processes", strings.Join(body, "\n")))
	}

	if ifaces := sliceOf(report.Network["interfaces"]); len(ifaces) > 0 {
		body := []string{}
		for _, item := range ifaces {
			iface := mapOf(item)
			entry := fmt.Sprintf("- %s: state=%s", stringVal(iface["name"]), stringVal(iface["operstate"]))
			if speed, ok := num(iface["speed_mbps"]); ok {
				entry += fmt.Sprintf(", speed=%d Mbps", int(speed))
			}
			if driver := stringVal(iface["driver"]); driver != "" {
				entry += ", driver=" + driver
			}
			body = append(body, entry)
		}
		lines = append(lines, section("Network", strings.Join(body, "\n")))
	}

	if len(report.Logs) > 0 {
		body := []string{}
		keys := make([]string, 0, len(report.Logs))
		for k := range report.Logs {
			keys = append(keys, k)
		}
		sort.Strings(keys)
		for _, k := range keys {
			v := report.Logs[k]
			if v == "" {
				continue
			}
			v = tailRunes(v, 2000)
			fence := codeFence(v)
			body = append(body, fmt.Sprintf("### %s\n\n%s\n%s\n%s", k, fence, v, fence))
		}
		if len(body) > 0 {
			title := "Recent logs (not redacted)"
			if report.Anonymized {
				title = "Recent logs (redacted)"
			}
			lines = append(lines, section(title, strings.Join(body, "\n\n")))
		}
	}

	errs := []model.CollectorStatus{}
	for _, s := range report.CollectorStatuses {
		if !s.OK || len(s.Errors) > 0 {
			errs = append(errs, s)
		}
	}
	if len(errs) > 0 {
		body := []string{}
		for _, s := range errs {
			body = append(body, fmt.Sprintf("- %s: ok=%t; errors=%v", s.Name, s.OK, s.Errors))
		}
		lines = append(lines, section("Collector notes", strings.Join(body, "\n")))
	}

	return printable(strings.TrimRight(strings.Join(lines, "\n"), "\n") + "\n")
}

func RenderMarkdown(report *model.ScanReport) string {
	return renderMarkdownBody(report)
}

func forumTitle(report *model.ScanReport) string {
	var primary *model.Finding
	for i := range report.Findings {
		if report.Findings[i].Severity == "critical" {
			primary = &report.Findings[i]
			break
		}
	}
	if primary == nil {
		for i := range report.Findings {
			if report.Findings[i].Severity == "warning" {
				primary = &report.Findings[i]
				break
			}
		}
	}
	if primary == nil {
		if report.Incomplete() {
			return "Strix Halo scan: Incomplete diagnosis"
		}
		return "Strix Halo scan: no issues detected"
	}
	return fmt.Sprintf("Strix Halo %s: %s", strings.ToLower(primary.Title), primary.RuleID)
}

func RenderForum(report *model.ScanReport) string {
	intro := []string{}
	intro = append(intro, "**Title suggestion:** "+forumTitle(report)+"\n")
	privacyNote := "Personal identifiers have not been redacted."
	if report.Anonymized {
		privacyNote = "Automatic redaction has been applied; review the report before sharing."
	}
	intro = append(intro, "This report was generated by Strix Halo Doctor, a local diagnostic CLI for AMD Strix Halo. "+
		"It does not change system state. "+privacyNote+"\n")
	intro = append(intro, "**Overall: "+report.OverallStatus()+"**\n")
	tldr := []string{"## TL;DR\n"}
	if len(report.Findings) == 0 {
		summary := "No issues detected by Strix Halo Doctor."
		if report.Incomplete() {
			summary = "Diagnosis is incomplete; some checks could not finish."
		}
		tldr = append(tldr, "- "+summary+"\n")
	} else {
		for _, f := range report.Findings {
			tldr = append(tldr, fmt.Sprintf("- **%s** — %s (`%s`)", strings.ToUpper(f.Severity), f.Title, f.RuleID))
			if len(f.RecommendedActions) > 0 {
				tldr = append(tldr, "  - Next: "+f.RecommendedActions[0])
			}
		}
		tldr = append(tldr, "")
	}
	body := strings.Replace(renderMarkdownBody(report), "# Strix Halo Doctor Report\n", "", 1)
	return printable(strings.Join(append(intro, tldr...), "\n") + "\n" + body)
}

func RenderGitHub(report *model.ScanReport) string {
	header := []string{
		"### Environment\n",
		"- Overall status: **" + report.OverallStatus() + "**",
		"- Strix Halo Doctor: `" + report.Version + "`",
	}
	osRel := mapOf(report.OS["os_release"])
	if v := stringVal(osRel["PRETTY_NAME"]); v != "" {
		header = append(header, "- OS: `"+v+"`")
	}
	if v := stringVal(report.OS["arch"]); v != "" {
		header = append(header, "- arch: `"+v+"`")
	}
	if v := stringVal(report.GPU["name"]); v != "" {
		header = append(header, "- GPU: `"+v+"`")
	}
	if v := stringVal(report.GPU["driver_version"]); v != "" {
		header = append(header, "- driver: `"+v+"`")
	}
	steps := []string{"\n### Steps to reproduce\n", "_(fill in)_"}
	expected := []string{"\n### Expected vs actual\n", "_(fill in)_"}
	body := strings.Replace(renderMarkdownBody(report), "# Strix Halo Doctor Report\n", "", 1)
	return printable(strings.Join(header, "\n") + "\n" + strings.Join(steps, "\n") + "\n" + strings.Join(expected, "\n") + "\n\n" + body)
}
