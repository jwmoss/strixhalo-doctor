//go:build e2e

package e2e

import (
	"bytes"
	"encoding/json"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"strings"
	"testing"
)

var (
	e2eTarget      string
	e2eRemoteDir   string
	e2eBinary      string
	e2eScanPath    string
	e2eRawScanPath string
	e2eScanCode    int
	e2eScanStdout  string
	e2eScanStderr  string
	e2eScanText    string
	e2eScanJSON    map[string]any
	e2eRawCode     int
	e2eRawText     string
	e2eSetupErr    string
)

func q(s string) string {
	return "'" + strings.ReplaceAll(s, "'", `'"'"'`) + "'"
}

func sshRun(target, script string) (string, string, int) {
	cmd := exec.Command("ssh", target, script)
	var stdout, stderr bytes.Buffer
	cmd.Stdout = &stdout
	cmd.Stderr = &stderr
	err := cmd.Run()
	code := 0
	if err != nil {
		if exitErr, ok := err.(*exec.ExitError); ok {
			code = exitErr.ExitCode()
		} else {
			code = 255
			if stderr.Len() == 0 {
				stderr.WriteString(err.Error())
			}
		}
	}
	return stdout.String(), stderr.String(), code
}

func scpTo(target, local, remote string) error {
	cmd := exec.Command("scp", "-q", local, target+":"+remote)
	out, err := cmd.CombinedOutput()
	if err != nil {
		return fmt.Errorf("scp %s: %v: %s", local, err, string(out))
	}
	return nil
}

func writeRemoteFile(target, remote, content string) error {
	cmd := exec.Command("ssh", target, "cat > "+q(remote))
	cmd.Stdin = strings.NewReader(content)
	out, err := cmd.CombinedOutput()
	if err != nil {
		return fmt.Errorf("write remote %s: %v: %s", remote, err, string(out))
	}
	return nil
}

func TestMain(m *testing.M) {
	e2eTarget = os.Getenv("STRIXHALO_E2E_TARGET")
	if e2eTarget == "" {
		e2eTarget = "owl"
	}
	if os.Getenv("STRIXHALO_E2E_SKIP") == "1" {
		os.Exit(0)
	}
	repoRoot, err := filepath.Abs("..")
	if err != nil {
		fmt.Fprintln(os.Stderr, "resolve repo root:", err)
		os.Exit(1)
	}
	localTmp, err := os.MkdirTemp("", "strixhalo-e2e-bin-")
	if err != nil {
		fmt.Fprintln(os.Stderr, "create local temp dir:", err)
		os.Exit(1)
	}
	defer os.RemoveAll(localTmp)
	localBin := filepath.Join(localTmp, "strixhalo-doctor")
	build := exec.Command("go", "build", "-trimpath", "-ldflags", "-s -w", "-o", localBin, "./cmd/strixhalo-doctor")
	build.Dir = repoRoot
	build.Env = append(os.Environ(), "CGO_ENABLED=0")
	if out, err := build.CombinedOutput(); err != nil {
		fmt.Fprintf(os.Stderr, "build binary: %v\n%s\n", err, string(out))
		os.Exit(1)
	}
	out, errOut, code := sshRun(e2eTarget, "mktemp -d /tmp/strixhalo-e2e-XXXXXX")
	if code != 0 {
		fmt.Fprintf(os.Stderr, "create remote temp dir on %s: exit %d: %s%s\n", e2eTarget, code, out, errOut)
		os.Exit(1)
	}
	e2eRemoteDir = strings.TrimSpace(out)
	e2eBinary = filepath.Join(e2eRemoteDir, "strixhalo-doctor")
	if err := scpTo(e2eTarget, localBin, e2eBinary); err != nil {
		fmt.Fprintln(os.Stderr, err)
		os.Exit(1)
	}
	if out, errOut, code := sshRun(e2eTarget, "chmod 755 "+q(e2eBinary)); code != 0 {
		fmt.Fprintf(os.Stderr, "chmod remote binary: exit %d: %s%s\n", code, out, errOut)
		os.Exit(1)
	}

	e2eScanPath = filepath.Join(e2eRemoteDir, "scan.json")
	e2eRawScanPath = filepath.Join(e2eRemoteDir, "raw-scan.json")
	scanCmd := q(e2eBinary) + " scan --no-save --sample-seconds 1 --json " + q(e2eScanPath)
	e2eScanStdout, e2eScanStderr, e2eScanCode = sshRun(e2eTarget, scanCmd)
	if data, err := readRemoteFile(e2eTarget, e2eScanPath); err == nil {
		e2eScanText = data
		if err := json.Unmarshal([]byte(data), &e2eScanJSON); err != nil {
			e2eSetupErr = "scan JSON is invalid: " + err.Error()
		}
	} else {
		e2eSetupErr = err.Error()
	}
	rawCmd := q(e2eBinary) + " scan --no-save --sample-seconds 1 --include-sensitive-data --json " + q(e2eRawScanPath)
	_, _, e2eRawCode = sshRun(e2eTarget, rawCmd)
	if data, err := readRemoteFile(e2eTarget, e2eRawScanPath); err == nil {
		e2eRawText = data
	} else if e2eSetupErr == "" {
		e2eSetupErr = err.Error()
	}

	code = m.Run()

	// Clean up only the files this test created; never use rm -rf.
	cleanup := "rm -f " + q(filepath.Join(e2eRemoteDir, "strixhalo-doctor")) +
		" " + q(filepath.Join(e2eRemoteDir, "scan.json")) +
		" " + q(filepath.Join(e2eRemoteDir, "raw-scan.json")) +
		" " + q(filepath.Join(e2eRemoteDir, "redacted.json")) +
		" " + q(filepath.Join(e2eRemoteDir, "report.md")) +
		" " + q(filepath.Join(e2eRemoteDir, "recipe-ok.yaml")) +
		" " + q(filepath.Join(e2eRemoteDir, "recipe-bad.yaml")) +
		" " + q(filepath.Join(e2eRemoteDir, "recipe-fail.yaml")) +
		" " + q(filepath.Join(e2eRemoteDir, "recipe-invalid.yaml")) +
		" " + q(filepath.Join(e2eRemoteDir, "recipe-zero.yaml")) +
		" " + q(filepath.Join(e2eRemoteDir, "privacy-scan.json")) +
		" " + q(filepath.Join(e2eRemoteDir, "oom-scan.json")) +
		" " + q(filepath.Join(e2eRemoteDir, "rocminfo-scan.json")) +
		" " + q(filepath.Join(e2eRemoteDir, "runtime-scan.json")) +
		" " + q(filepath.Join(e2eRemoteDir, "existing.md")) +
		" " + q(filepath.Join(e2eRemoteDir, "link.md")) +
		" " + q(filepath.Join(e2eRemoteDir, "link-target.txt")) +
		" " + q(filepath.Join(e2eRemoteDir, "bad.json"))
	_, _, _ = sshRun(e2eTarget, cleanup+"; rmdir "+q(e2eRemoteDir)+" 2>/dev/null || true")
	os.Exit(code)
}

func readRemoteFile(target, path string) (string, error) {
	cmd := exec.Command("ssh", target, "cat "+q(path))
	var stdout, stderr bytes.Buffer
	cmd.Stdout = &stdout
	cmd.Stderr = &stderr
	if err := cmd.Run(); err != nil {
		return "", fmt.Errorf("read remote %s: %v: %s", path, err, stderr.String())
	}
	return stdout.String(), nil
}

func requireSetup(t *testing.T) {
	t.Helper()
	if e2eSetupErr != "" {
		t.Fatalf("e2e setup failed: %s", e2eSetupErr)
	}
	if e2eScanJSON == nil {
		t.Fatalf("e2e scan JSON missing; scan exit=%d stdout=%s stderr=%s", e2eScanCode, e2eScanStdout, e2eScanStderr)
	}
	if e2eScanCode == 3 {
		t.Fatalf("scan on %s exited 3 (incomplete):\n%s\n%s", e2eTarget, e2eScanStdout, e2eScanStderr)
	}
}

func mapOf(v any) map[string]any {
	if m, ok := v.(map[string]any); ok {
		return m
	}
	return map[string]any{}
}

func sliceOf(v any) []any {
	if s, ok := v.([]any); ok {
		return s
	}
	return nil
}

func str(v any) string {
	if s, ok := v.(string); ok {
		return s
	}
	return ""
}

func num(v any) (float64, bool) {
	if f, ok := v.(float64); ok {
		return f, true
	}
	return 0, false
}

func boolOf(v any) bool {
	if b, ok := v.(bool); ok {
		return b
	}
	return false
}

func findingIDs(r map[string]any) map[string]string {
	out := map[string]string{}
	for _, item := range sliceOf(r["findings"]) {
		f := mapOf(item)
		out[str(f["rule_id"])] = str(f["severity"])
	}
	return out
}

func containsString(v any, needle string) bool {
	switch x := v.(type) {
	case string:
		return strings.Contains(x, needle)
	case []any:
		for _, item := range x {
			if containsString(item, needle) {
				return true
			}
		}
	case map[string]any:
		for _, item := range x {
			if containsString(item, needle) {
				return true
			}
		}
	}
	return false
}

func remoteMode(t *testing.T, path string) string {
	t.Helper()
	out, errOut, code := sshRun(e2eTarget, "stat -c %a "+q(path))
	if code != 0 {
		t.Fatalf("stat %s failed: %s%s", path, out, errOut)
	}
	return strings.TrimSpace(out)
}

func TestScanOnOwl(t *testing.T) {
	requireSetup(t)
	t.Logf("target=%s scan_exit=%d", e2eTarget, e2eScanCode)
	if e2eScanCode != 0 && e2eScanCode != 1 && e2eScanCode != 2 {
		t.Fatalf("unexpected scan exit code %d\nstdout:\n%s\nstderr:\n%s", e2eScanCode, e2eScanStdout, e2eScanStderr)
	}
	if got := str(e2eScanJSON["schema_version"]); got != "0.1" {
		t.Fatalf("schema_version = %q, want 0.1", got)
	}
	if !boolOf(e2eScanJSON["anonymized"]) {
		t.Fatalf("default scan is not marked anonymized")
	}
	if strings.Contains(e2eScanText, "jwmoss") || strings.Contains(e2eScanText, "/home/jwmoss") {
		t.Fatalf("default scan leaked local user or home path")
	}
	if uname := str(mapOf(e2eScanJSON["os"])["uname"]); !strings.Contains(uname, "<redacted:host>") {
		t.Fatalf("default scan did not redact the hostname in uname: %q", uname)
	}

	statuses := sliceOf(e2eScanJSON["collector_statuses"])
	if len(statuses) == 0 {
		t.Fatalf("no collector statuses in scan")
	}
	for _, item := range statuses {
		s := mapOf(item)
		name := str(s["name"])
		ok := boolOf(s["ok"])
		optional := boolOf(s["optional"])
		errs := sliceOf(s["errors"])
		if !ok && !optional {
			t.Fatalf("collector %s failed: %v", name, errs)
		}
		if len(errs) > 0 && !optional {
			t.Fatalf("collector %s has errors: %v", name, errs)
		}
	}

	gpu := mapOf(e2eScanJSON["gpu"])
	if !boolOf(gpu["available"]) {
		t.Fatalf("GPU not detected in owl scan")
	}
	amdgpu := mapOf(gpu["amdgpu"])
	if got := str(amdgpu["gfx_target"]); got != "gfx1151" {
		t.Fatalf("gfx_target = %q, want gfx1151 (amdgpu=%v)", got, amdgpu)
	}
	if !strings.Contains(str(gpu["name"]), "Strix Halo") {
		t.Fatalf("unexpected GPU name %q", str(gpu["name"]))
	}
	npu := mapOf(gpu["npu"])
	if !boolOf(npu["present"]) {
		t.Fatalf("NPU not detected on owl")
	}
	devices := mapOf(gpu["devices"])
	for _, path := range []string{"/dev/kfd", "/dev/dri/renderD128"} {
		d := mapOf(devices[path])
		if !boolOf(d["exists"]) || !boolOf(d["accessible"]) {
			t.Fatalf("device %s not ready: %v", path, d)
		}
	}
	if len(sliceOf(gpu["gpus"])) == 0 {
		t.Fatalf("GPU list missing")
	}
	firstGPU := mapOf(sliceOf(gpu["gpus"])[0])
	if gttTotal, ok := num(firstGPU["gtt_total_bytes"]); !ok || gttTotal <= 0 {
		t.Fatalf("GTT total missing: %v", firstGPU["gtt_total_bytes"])
	}

	osInfo := mapOf(e2eScanJSON["os"])
	if cpu := str(osInfo["cpu_model"]); !strings.Contains(strings.ToLower(cpu), "amd") && !strings.Contains(strings.ToLower(cpu), "ryzen") {
		t.Fatalf("cpu_model not parsed from /proc/cpuinfo: %q", cpu)
	}
	if cores, ok := num(osInfo["cpu_cores"]); !ok || cores <= 0 {
		t.Fatalf("cpu_cores not parsed from /proc/cpuinfo: %v", osInfo["cpu_cores"])
	}

	mem := mapOf(e2eScanJSON["memory"])
	memTotal, _ := num(mem["mem_total_kb"])
	memAvail, _ := num(mem["mem_available_kb"])
	if memTotal <= 0 || memAvail <= 0 {
		t.Fatalf("memory snapshot incomplete: total=%v avail=%v", memTotal, memAvail)
	}
	findings := findingIDs(e2eScanJSON)
	for id := range findings {
		if strings.HasPrefix(id, "rule.error.") {
			t.Fatalf("rule error finding present: %s", id)
		}
	}
	availGB := memAvail / (1024 * 1024)
	totalGB := memTotal / (1024 * 1024)
	expectPressure := availGB < 16 || (totalGB > 0 && availGB/totalGB < 0.15)
	if expectPressure {
		if _, ok := findings["memory.uma_pressure"]; !ok {
			t.Fatalf("expected memory.uma_pressure for %.1f GB available of %.1f GB", availGB, totalGB)
		}
	}

	container := mapOf(e2eScanJSON["container"])
	if !boolOf(container["podman_installed"]) && !boolOf(container["docker_installed"]) {
		t.Fatalf("no container runtime detected: %v", container)
	}
	if !boolOf(container["daemon_reachable"]) {
		t.Fatalf("container runtime not reachable: %v", container)
	}
	backendSeen := false
	for _, item := range sliceOf(container["containers"]) {
		c := mapOf(item)
		if str(c["backend"]) != "" && str(c["state"]) != "" {
			backendSeen = true
			if str(c["backend"]) == "halogen" && (!boolOf(c["gpu_access"]) || !boolOf(c["npu_access"])) {
				t.Fatalf("halogen container lacks device access: %v", c)
			}
		}
	}
	for _, item := range sliceOf(e2eScanJSON["processes"]) {
		p := mapOf(item)
		if str(p["detected_backend"]) != "" {
			backendSeen = true
		}
	}
	if !backendSeen {
		t.Fatalf("no running model backend or container detected on owl")
	}

	if logs := mapOf(e2eScanJSON["logs"]); len(logs) != 0 {
		t.Fatalf("default scan saved raw logs: %v", logs)
	}
	if _, ok := e2eScanJSON["log_evidence"]; !ok {
		t.Fatalf("log_evidence missing from scan JSON")
	}
	if mode := remoteMode(t, e2eScanPath); mode != "600" {
		t.Fatalf("scan JSON mode = %s, want 600", mode)
	}

	// The tool must report version and self-test cleanly on the real host.
	if out, errOut, code := sshRun(e2eTarget, q(e2eBinary)+" version"); code != 0 || !strings.Contains(out, "strixhalo-doctor") {
		t.Fatalf("version failed: exit=%d out=%s err=%s", code, out, errOut)
	}
	if out, errOut, code := sshRun(e2eTarget, q(e2eBinary)+" self-test"); code != 0 || !strings.Contains(out, "self-test ok") {
		t.Fatalf("self-test failed: exit=%d out=%s err=%s", code, out, errOut)
	}
}

func TestDoctorReproducesFindings(t *testing.T) {
	requireSetup(t)
	out, errOut, code := sshRun(e2eTarget, q(e2eBinary)+" doctor --from "+q(e2eScanPath))
	if code != e2eScanCode {
		t.Fatalf("doctor exit=%d, scan exit=%d\nout:\n%s\nerr:\n%s", code, e2eScanCode, out, errOut)
	}
	if !strings.Contains(out, "Overall:") {
		t.Fatalf("doctor output missing Overall status:\n%s", out)
	}
	scanFindings := findingIDs(e2eScanJSON)
	for id := range scanFindings {
		if !strings.Contains(out, id) {
			t.Fatalf("doctor output missing finding %s:\n%s", id, out)
		}
	}
	doctorIDs := map[string]bool{}
	ruleIDRE := regexp.MustCompile(`\(([a-z][a-z0-9_]*\.[a-z0-9_]+)\)`)
	for _, m := range ruleIDRE.FindAllStringSubmatch(out, -1) {
		doctorIDs[m[1]] = true
	}
	if len(doctorIDs) != len(scanFindings) {
		t.Fatalf("live scan findings %v differ from doctor findings %v", scanFindings, doctorIDs)
	}
	for id := range scanFindings {
		if !doctorIDs[id] {
			t.Fatalf("live scan finding %s missing after doctor re-run", id)
		}
	}

	oomPath := filepath.Join(e2eRemoteDir, "oom-scan.json")
	oomJSON := `{"anonymized":false,"logs":{"journal_tail":"Dec 27 00:00:00 owl kernel: Memory cgroup out of memory: Killed process 123 (ollama)"},"findings":[]}`
	if err := writeRemoteFile(e2eTarget, oomPath, oomJSON); err != nil {
		t.Fatalf("write oom scan: %v", err)
	}
	oomOut, oomErr, oomCode := sshRun(e2eTarget, q(e2eBinary)+" doctor --from "+q(oomPath))
	if oomCode != 1 || !strings.Contains(oomOut, "memory.oom_killer") || strings.Contains(oomOut, "backend.hip_oom") {
		t.Fatalf("cgroup OOM classification failed: exit=%d out=%s err=%s", oomCode, oomOut, oomErr)
	}
	rocPath := filepath.Join(e2eRemoteDir, "rocminfo-scan.json")
	rocJSON := `{"anonymized":false,"gpu":{"amdgpu":{"gfx_target":"gfx1151"}},"rocm":{"rocminfo_ok":true,"rocminfo_gfx_targets":[]},"findings":[]}`
	if err := writeRemoteFile(e2eTarget, rocPath, rocJSON); err != nil {
		t.Fatalf("write rocminfo scan: %v", err)
	}
	rocOut, rocErr, rocCode := sshRun(e2eTarget, q(e2eBinary)+" doctor --from "+q(rocPath))
	if rocCode != 1 || !strings.Contains(rocOut, "rocm.toolkit_gfx_mismatch") {
		t.Fatalf("empty rocminfo targets not flagged: exit=%d out=%s err=%s", rocCode, rocOut, rocErr)
	}
	runtimePath := filepath.Join(e2eRemoteDir, "runtime-scan.json")
	runtimeJSON := `{"anonymized":false,"container":{"containers":[{"name":"ui","image":"ghcr.io/open-webui/open-webui","backend":"open-webui","state":"running","devices":[],"gpu_access":false},{"name":"llama-vk","image":"ghcr.io/ggml-org/llama.cpp:server-vulkan","backend":"llama.cpp","state":"running","devices":["/dev/dri"],"kfd_access":false,"dri_access":true,"vulkan":true,"gpu_access":true},{"name":"vllm-bad","image":"rocm/vllm","backend":"vllm","state":"running","devices":["/dev/dri"],"kfd_access":false,"dri_access":true,"vulkan":false,"gpu_access":false}]},"findings":[]}`
	if err := writeRemoteFile(e2eTarget, runtimePath, runtimeJSON); err != nil {
		t.Fatalf("write runtime scan: %v", err)
	}
	runtimeOut, runtimeErr, runtimeCode := sshRun(e2eTarget, q(e2eBinary)+" doctor --from "+q(runtimePath))
	if runtimeCode != 1 || !strings.Contains(runtimeOut, "runtime.container_gpu_access") || !strings.Contains(runtimeOut, "vllm-bad") || strings.Contains(runtimeOut, "Container ui") || strings.Contains(runtimeOut, "Container llama-vk") {
		t.Fatalf("container GPU access classification failed: exit=%d out=%s err=%s", runtimeCode, runtimeOut, runtimeErr)
	}

	if e2eRawText == "" {
		t.Fatalf("raw scan missing")
	}
	if !strings.Contains(e2eRawText, "jwmoss") && !strings.Contains(e2eRawText, "/home/") {
		t.Fatalf("raw sensitive scan did not contain the local identity; cannot test redaction")
	}
	redactedOut, redactedErr, redactedCode := sshRun(e2eTarget, q(e2eBinary)+" doctor --from "+q(e2eRawScanPath))
	if redactedCode != e2eRawCode {
		t.Fatalf("doctor raw exit=%d, raw scan exit=%d err=%s", redactedCode, e2eRawCode, redactedErr)
	}
	if strings.Contains(redactedOut, "jwmoss") || strings.Contains(redactedOut, "/home/jwmoss") {
		t.Fatalf("doctor leaked identity from raw scan:\n%s", redactedOut)
	}
	if _, rawErr, rawCode := sshRun(e2eTarget, q(e2eBinary)+" doctor --from "+q(e2eRawScanPath)+" --include-sensitive-data"); rawCode != e2eRawCode {
		t.Fatalf("doctor --include-sensitive-data exit=%d, raw scan exit=%d err=%s", rawCode, e2eRawCode, rawErr)
	}

	privacyPath := filepath.Join(e2eRemoteDir, "privacy-scan.json")
	privacyJSON := `{"anonymized":false,"logs":{"journal_tail":"user jwmoss home /home/jwmoss host owl peer 100.102.76.9 token hf_abcdefghijklmnopqrstuvwxyz123456 Authorization: Bearer CANARY_BEARER_TOKEN_123456 Authorization: Opaque CANARY_OPAQUE_123456 --api-key 'canary!secret value' --api-key=EQ_CANARY_123456 DB_PASSWORD=DB_CANARY_123456 password: COLON_CANARY_123456 ?token=URL_CANARY_123456 ROCR_VISIBLE_DEVICES=abcdef0123456789"},"findings":[]}`
	if err := writeRemoteFile(e2eTarget, privacyPath, privacyJSON); err != nil {
		t.Fatalf("write privacy scan: %v", err)
	}
	defaultOut, defaultErr, defaultCode := sshRun(e2eTarget, q(e2eBinary)+" report --from "+q(privacyPath)+" --format markdown")
	if defaultCode != 0 {
		t.Fatalf("privacy report exit=%d err=%s", defaultCode, defaultErr)
	}
	for _, leaked := range []string{"jwmoss", "/home/jwmoss", "100.102.76.9", "hf_abcdefghijklmnopqrstuvwxyz123456", "CANARY_BEARER_TOKEN_123456", "CANARY_OPAQUE_123456", "canary!secret value", "EQ_CANARY_123456", "DB_CANARY_123456", "COLON_CANARY_123456", "URL_CANARY_123456", "abcdef0123456789"} {
		if strings.Contains(defaultOut, leaked) {
			t.Fatalf("default report leaked %q:\n%s", leaked, defaultOut)
		}
	}
	networkOut, networkErr, networkCode := sshRun(e2eTarget, q(e2eBinary)+" report --from "+q(privacyPath)+" --format markdown --include-network-identifiers")
	if networkCode != 0 {
		t.Fatalf("network report exit=%d err=%s", networkCode, networkErr)
	}
	if !strings.Contains(networkOut, "100.102.76.9") || strings.Contains(networkOut, "jwmoss") || strings.Contains(networkOut, "CANARY_BEARER_TOKEN_123456") || strings.Contains(networkOut, "EQ_CANARY_123456") || strings.Contains(networkOut, "DB_CANARY_123456") || strings.Contains(networkOut, "abcdef0123456789") {
		t.Fatalf("network identifier flag did not keep only network identifiers:\n%s", networkOut)
	}
	sensitiveOut, sensitiveErr, sensitiveCode := sshRun(e2eTarget, q(e2eBinary)+" report --from "+q(privacyPath)+" --format markdown --include-sensitive-data")
	if sensitiveCode != 0 {
		t.Fatalf("sensitive report exit=%d err=%s", sensitiveCode, sensitiveErr)
	}
	if !strings.Contains(sensitiveOut, "jwmoss") || !strings.Contains(sensitiveOut, "100.102.76.9") || !strings.Contains(sensitiveOut, "CANARY_BEARER_TOKEN_123456") || !strings.Contains(sensitiveOut, "EQ_CANARY_123456") || !strings.Contains(sensitiveOut, "DB_CANARY_123456") {
		t.Fatalf("--include-sensitive-data did not keep raw identifiers:\n%s", sensitiveOut)
	}
}

func TestReportsOnOwl(t *testing.T) {
	requireSetup(t)
	for _, tc := range []struct {
		format string
		needle string
	}{
		{"markdown", "# Strix Halo Doctor Report"},
		{"forum", "Title suggestion"},
		{"github", "### Environment"},
	} {
		out, errOut, code := sshRun(e2eTarget, q(e2eBinary)+" report --from "+q(e2eScanPath)+" --format "+tc.format)
		if code != 0 {
			t.Fatalf("report %s exit=%d err=%s", tc.format, code, errOut)
		}
		if !strings.Contains(out, tc.needle) {
			t.Fatalf("report %s missing %q:\n%s", tc.format, tc.needle, out)
		}
	}
	reportPath := filepath.Join(e2eRemoteDir, "report.md")
	out, errOut, code := sshRun(e2eTarget, q(e2eBinary)+" report --from "+q(e2eScanPath)+" --format markdown --out "+q(reportPath))
	if code != 0 {
		t.Fatalf("report --out exit=%d out=%s err=%s", code, out, errOut)
	}
	if mode := remoteMode(t, reportPath); mode != "600" {
		t.Fatalf("report file mode = %s, want 600", mode)
	}
	if data, err := readRemoteFile(e2eTarget, reportPath); err != nil || !strings.Contains(data, "# Strix Halo Doctor Report") {
		t.Fatalf("report --out content missing header: err=%v", err)
	}
	if _, errOut, code := sshRun(e2eTarget, q(e2eBinary)+" report --from "+q(e2eScanPath)+" --format bogus"); code != 2 {
		t.Fatalf("invalid format exit=%d err=%s, want 2", code, errOut)
	}
	existingPath := filepath.Join(e2eRemoteDir, "existing.md")
	if err := writeRemoteFile(e2eTarget, existingPath, "old content"); err != nil {
		t.Fatalf("write existing report: %v", err)
	}
	if _, errOut, code := sshRun(e2eTarget, "chmod 644 "+q(existingPath)+" && "+q(e2eBinary)+" report --from "+q(e2eScanPath)+" --format markdown --out "+q(existingPath)); code != 0 {
		t.Fatalf("overwrite existing report exit=%d err=%s", code, errOut)
	}
	if mode := remoteMode(t, existingPath); mode != "600" {
		t.Fatalf("overwritten report mode = %s, want 600", mode)
	}
	linkPath := filepath.Join(e2eRemoteDir, "link.md")
	targetPath := filepath.Join(e2eRemoteDir, "link-target.txt")
	if err := writeRemoteFile(e2eTarget, targetPath, "keep me"); err != nil {
		t.Fatalf("write link target: %v", err)
	}
	if out, errOut, code := sshRun(e2eTarget, "ln -sf "+q(targetPath)+" "+q(linkPath)+" && "+q(e2eBinary)+" report --from "+q(e2eScanPath)+" --format markdown --out "+q(linkPath)); code != 0 {
		t.Fatalf("symlink report exit=%d out=%s err=%s", code, out, errOut)
	}
	if out, _, _ := sshRun(e2eTarget, "test -L "+q(linkPath)+" && echo symlink || echo regular; cat "+q(targetPath)); strings.TrimSpace(out) != "regular\nkeep me" {
		t.Fatalf("symlink output handling failed: %q", out)
	}
}

func TestAnonymizeOnOwl(t *testing.T) {
	requireSetup(t)
	redactedPath := filepath.Join(e2eRemoteDir, "redacted.json")
	out, errOut, code := sshRun(e2eTarget, q(e2eBinary)+" anonymize "+q(e2eRawScanPath)+" --out "+q(redactedPath))
	if code != 0 {
		t.Fatalf("anonymize exit=%d out=%s err=%s", code, out, errOut)
	}
	if mode := remoteMode(t, redactedPath); mode != "600" {
		t.Fatalf("redacted file mode = %s, want 600", mode)
	}
	data, err := readRemoteFile(e2eTarget, redactedPath)
	if err != nil {
		t.Fatalf("read redacted file: %v", err)
	}
	if strings.Contains(data, "jwmoss") || strings.Contains(data, "/home/jwmoss") {
		t.Fatalf("anonymized scan leaked identity")
	}
	var parsed map[string]any
	if err := json.Unmarshal([]byte(data), &parsed); err != nil {
		t.Fatalf("redacted scan is invalid JSON: %v", err)
	}
	if !containsString(parsed, "<redacted:home>") {
		t.Fatalf("anonymized scan did not redact a home path in process arguments")
	}
	if !boolOf(parsed["anonymized"]) {
		t.Fatalf("redacted scan anonymized=false")
	}
	if _, errOut, code := sshRun(e2eTarget, q(e2eBinary)+" doctor --from "+q(redactedPath)); code != e2eRawCode {
		t.Fatalf("doctor on redacted scan exit=%d, raw exit=%d err=%s", code, e2eRawCode, errOut)
	}
}

func TestRecipeCheckOnOwl(t *testing.T) {
	requireSetup(t)
	okRecipe := filepath.Join(e2eRemoteDir, "recipe-ok.yaml")
	badRecipe := filepath.Join(e2eRemoteDir, "recipe-bad.yaml")
	failRecipe := filepath.Join(e2eRemoteDir, "recipe-fail.yaml")
	okYAML := `name: vllm-qwen
backend: vllm
model: Qwen3-32B
hardware:
  nodes: 1
  gpus_per_node: 1
runtime:
  container_image: rocm/vllm:latest
  tensor_parallel_size: 1
  gpu_memory_utilization: 0.80
  max_model_len: 32768
  command: vllm serve /models/qwen --max-model-len 32768
expectations:
  requires_container: true
  min_mem_available_gb_before_start: 8
notes:
  - e2e recipe
`
	badYAML := `name: bad
backend: vllm
model: Qwen3-32B
runtime:
  container_image: vllm/vllm-openai:latest
  tensor_parallel_size: 2
  gpu_memory_utilization: 0.95
  max_model_len: 262144
`
	failYAML := `name: bad-image
backend: vllm
model: Qwen3-32B
runtime:
  container_image: nvcr.io/nvidia/vllm:latest
  tensor_parallel_size: 1
`
	for path, content := range map[string]string{okRecipe: okYAML, badRecipe: badYAML, failRecipe: failYAML} {
		if err := writeRemoteFile(e2eTarget, path, content); err != nil {
			t.Fatalf("write recipe: %v", err)
		}
	}
	out, errOut, code := sshRun(e2eTarget, q(e2eBinary)+" recipe check "+q(okRecipe))
	if code != 0 || !strings.Contains(out, "Status: PASS") {
		t.Fatalf("valid recipe exit=%d out=%s err=%s", code, out, errOut)
	}
	out, errOut, code = sshRun(e2eTarget, q(e2eBinary)+" recipe check "+q(okRecipe)+" --mem-available-gb 1")
	if code != 2 || !strings.Contains(out, "insufficient_memory_available") {
		t.Fatalf("low-memory recipe exit=%d out=%s err=%s", code, out, errOut)
	}
	out, errOut, code = sshRun(e2eTarget, q(e2eBinary)+" recipe check "+q(badRecipe))
	if code != 2 || !strings.Contains(out, "tensor_parallel_exceeds_gpu_count") || !strings.Contains(out, "vllm_cuda_image_on_amd") {
		t.Fatalf("bad recipe exit=%d out=%s err=%s", code, out, errOut)
	}
	out, errOut, code = sshRun(e2eTarget, q(e2eBinary)+" recipe check "+q(failRecipe))
	if code != 2 || !strings.Contains(out, "nvidia_image_on_amd") {
		t.Fatalf("nvidia image recipe exit=%d out=%s err=%s", code, out, errOut)
	}
	invalidPath := filepath.Join(e2eRemoteDir, "recipe-invalid.yaml")
	if err := writeRemoteFile(e2eTarget, invalidPath, "name: [broken\n"); err != nil {
		t.Fatalf("write invalid recipe: %v", err)
	}
	out, errOut, code = sshRun(e2eTarget, q(e2eBinary)+" recipe check "+q(invalidPath))
	if code != 2 || !strings.Contains(errOut, "Invalid recipe") {
		t.Fatalf("invalid recipe exit=%d out=%s err=%s", code, out, errOut)
	}
	zeroPath := filepath.Join(e2eRemoteDir, "recipe-zero.yaml")
	if err := writeRemoteFile(e2eTarget, zeroPath, "name: zero\nbackend: vllm\nmodel: x\nhardware:\n  nodes: 0\n"); err != nil {
		t.Fatalf("write zero recipe: %v", err)
	}
	out, errOut, code = sshRun(e2eTarget, q(e2eBinary)+" recipe check "+q(zeroPath))
	if code != 2 || !strings.Contains(errOut, "Invalid recipe") || !strings.Contains(errOut, "hardware.nodes") {
		t.Fatalf("zero hardware recipe exit=%d out=%s err=%s", code, out, errOut)
	}
}

func TestFailureModesOnOwl(t *testing.T) {
	requireSetup(t)
	if _, errOut, code := sshRun(e2eTarget, q(e2eBinary)+" doctor --from "+q(filepath.Join(e2eRemoteDir, "missing.json"))); code != 3 || !strings.Contains(errOut, "Invalid scan") {
		t.Fatalf("missing scan exit=%d err=%s, want 3", code, errOut)
	}
	if _, errOut, code := sshRun(e2eTarget, q(e2eBinary)+" scan --no-save --sample-seconds 0"); code != 2 {
		t.Fatalf("sample-seconds 0 exit=%d err=%s, want 2", code, errOut)
	}
	if _, errOut, code := sshRun(e2eTarget, q(e2eBinary)+" anonymize"); code != 2 {
		t.Fatalf("anonymize missing args exit=%d err=%s, want 2", code, errOut)
	}
	badPath := filepath.Join(e2eRemoteDir, "bad.json")
	secret := "CANARY_SECRET_VALUE_123456"
	if err := writeRemoteFile(e2eTarget, badPath, `{"memory":{"mem_total_kb":"`+secret+`"}}`); err != nil {
		t.Fatalf("write bad scan: %v", err)
	}
	out, errOut, code := sshRun(e2eTarget, q(e2eBinary)+" doctor --from "+q(badPath))
	if code != 3 || !strings.Contains(errOut, "Invalid scan") {
		t.Fatalf("bad scan exit=%d out=%s err=%s, want 3", code, out, errOut)
	}
	if strings.Contains(out+errOut, secret) {
		t.Fatalf("bad scan error echoed the secret value")
	}
	for _, empty := range []string{"{}", "null", `{"unrelated":1}`} {
		if err := writeRemoteFile(e2eTarget, badPath, empty); err != nil {
			t.Fatalf("write empty scan: %v", err)
		}
		if _, errOut, code := sshRun(e2eTarget, q(e2eBinary)+" doctor --from "+q(badPath)); code != 3 || !strings.Contains(errOut, "Invalid scan") {
			t.Fatalf("empty scan %s exit=%d err=%s, want 3", empty, code, errOut)
		}
	}
	out, errOut, code = sshRun(e2eTarget, "CONTAINER_HOST=tcp://127.0.0.1:1 "+q(e2eBinary)+" scan --no-save --sample-seconds 1")
	if code != 3 || !strings.Contains(out+errOut, "podman endpoint skipped") {
		t.Fatalf("remote podman config not skipped: exit=%d out=%s err=%s", code, out, errOut)
	}
	for _, path := range []string{"/dev/null", "/dev/stdout"} {
		out, errOut, code = sshRun(e2eTarget, q(e2eBinary)+" scan --no-save --sample-seconds 1 --json "+path)
		if code == 3 {
			t.Fatalf("scan --json %s failed: out=%s err=%s", path, out, errOut)
		}
	}
	if out, _, _ := sshRun(e2eTarget, "test -L /dev/stdout && echo stdout-symlink; test -c /dev/null && echo null-device"); !strings.Contains(out, "stdout-symlink") || !strings.Contains(out, "null-device") {
		t.Fatalf("device paths were replaced: %q", out)
	}
}
