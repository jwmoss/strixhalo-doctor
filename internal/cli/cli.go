package cli

import (
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"io"
	"math"
	"os"
	"path/filepath"
	"strconv"
	"strings"

	"github.com/jwmoss/strixhalo-doctor/internal/collect"
	"github.com/jwmoss/strixhalo-doctor/internal/model"
	"github.com/jwmoss/strixhalo-doctor/internal/privacy"
	"github.com/jwmoss/strixhalo-doctor/internal/recipe"
	reportpkg "github.com/jwmoss/strixhalo-doctor/internal/report"
	"github.com/jwmoss/strixhalo-doctor/internal/rules"
)

const (
	stateDirName   = ".strixhalo-doctor"
	reportsDirName = "reports"
)

func usage() string {
	return `strixhalo-doctor - local diagnostic CLI for AMD Strix Halo

Usage:
  strixhalo-doctor scan [flags]
  strixhalo-doctor doctor --from scan.json [flags]
  strixhalo-doctor report --from scan.json [--format markdown|forum|github] [--out file]
  strixhalo-doctor anonymize scan.json --out redacted.json [flags]
  strixhalo-doctor recipe check recipe.yaml [flags]
  strixhalo-doctor self-test
  strixhalo-doctor version

Scan flags:
  --sample-seconds N        GPU sampling duration (default 5)
  --python PATH             Python interpreter for the ROCm/PyTorch probe (default python3)
  --json PATH               Write JSON report
  --markdown PATH           Write Markdown report
  --no-logs                 Do not read kernel or system logs
  --include-logs            Keep raw log tails in saved reports
  --sudo                    Allow sudo for optional firmware collection
  --include-sensitive-data  Keep raw identifiers and credentials in outputs
  --include-network-identifiers  Keep IP and MAC addresses; hardware stays redacted
  --save / --no-save        Save a timestamped report under .strixhalo-doctor/reports/ (default save)
`
}

func printUsageError(stderr io.Writer, message string) int {
	fmt.Fprintln(stderr, "strixhalo-doctor: "+message)
	return 2
}

func redactError(message string) string {
	return privacy.RedactText(message)
}

func isDirectDevicePath(path string) bool {
	clean := filepath.Clean(path)
	switch clean {
	case "/dev/stdout", "/dev/stderr", "/dev/stdin", "/dev/null":
		return true
	}
	return strings.HasPrefix(clean, "/dev/fd/") || strings.HasPrefix(clean, "/proc/self/fd/")
}

func writeDirect(path string, data []byte) error {
	f, err := os.OpenFile(path, os.O_WRONLY, 0)
	if err != nil {
		return err
	}
	if _, err := f.Write(data); err != nil {
		f.Close()
		return err
	}
	return f.Close()
}

func writePrivateFile(path string, data []byte) error {
	// Stdio/fd paths and existing device/FIFO nodes must not be replaced by a
	// regular file. Do not follow symlinks here; symlinks to regular files use
	// the atomic replace path below.
	if isDirectDevicePath(path) {
		return writeDirect(path, data)
	}
	if st, err := os.Lstat(path); err == nil && st.Mode()&os.ModeSymlink == 0 && !st.Mode().IsRegular() {
		if st.IsDir() {
			return fmt.Errorf("is a directory")
		}
		return writeDirect(path, data)
	}
	parent := filepath.Dir(path)
	if parent == "" {
		parent = "."
	}
	if err := os.MkdirAll(parent, 0o755); err != nil {
		return err
	}
	tmp, err := os.CreateTemp(parent, ".strixhalo-doctor-*")
	if err != nil {
		return err
	}
	tmpName := tmp.Name()
	defer func() {
		if tmpName != "" {
			_ = os.Remove(tmpName)
		}
	}()
	if err := tmp.Chmod(0o600); err != nil {
		tmp.Close()
		return err
	}
	if _, err := tmp.Write(data); err != nil {
		tmp.Close()
		return err
	}
	if err := tmp.Close(); err != nil {
		return err
	}
	if err := os.Rename(tmpName, path); err != nil {
		return err
	}
	tmpName = ""
	return nil
}

func saveDefault(report *model.ScanReport) (string, error) {
	stateDir := stateDirName
	reportsDir := filepath.Join(stateDir, reportsDirName)
	if err := os.MkdirAll(stateDir, 0o700); err != nil {
		return "", err
	}
	if err := os.MkdirAll(reportsDir, 0o700); err != nil {
		return "", err
	}
	data, err := json.MarshalIndent(report, "", "  ")
	if err != nil {
		return "", err
	}
	stamp := report.CreatedAt.UTC().Format("2006-01-02T150405")
	for suffix := 0; ; suffix++ {
		name := stamp + ".json"
		if suffix > 0 {
			name = fmt.Sprintf("%s-%d.json", stamp, suffix)
		}
		path := filepath.Join(reportsDir, name)
		f, err := os.OpenFile(path, os.O_WRONLY|os.O_CREATE|os.O_EXCL, 0o600)
		if err != nil {
			if errors.Is(err, os.ErrExist) {
				continue
			}
			return "", err
		}
		if _, err := f.Write(data); err != nil {
			f.Close()
			return "", err
		}
		if err := f.Close(); err != nil {
			return "", err
		}
		return path, nil
	}
}

func normalizeReport(r *model.ScanReport) {
	if r.OS == nil {
		r.OS = map[string]any{}
	}
	if r.Firmware == nil {
		r.Firmware = map[string]any{}
	}
	if r.GPU == nil {
		r.GPU = map[string]any{}
	}
	if r.ROCm == nil {
		r.ROCm = map[string]any{}
	}
	if r.Container == nil {
		r.Container = map[string]any{}
	}
	if r.Network == nil {
		r.Network = map[string]any{}
	}
	if r.Logs == nil {
		r.Logs = map[string]string{}
	}
	if r.Processes == nil {
		r.Processes = []model.ProcessInfo{}
	}
	if r.GPUSamples == nil {
		r.GPUSamples = []model.MetricSample{}
	}
	if r.CollectorStatuses == nil {
		r.CollectorStatuses = []model.CollectorStatus{}
	}
	if r.Findings == nil {
		r.Findings = []model.Finding{}
	}
}

func loadScan(path string) (*model.ScanReport, error) {
	data, err := os.ReadFile(path)
	if err != nil {
		return nil, fmt.Errorf("Cannot read the input file; check its path and permissions.")
	}
	var raw map[string]json.RawMessage
	if err := json.Unmarshal(data, &raw); err != nil || raw == nil {
		return nil, fmt.Errorf("expected a valid JSON scan")
	}
	recognized := []string{
		"schema_version", "created_at", "strixhalo_doctor_version", "anonymized",
		"os", "firmware", "gpu", "gpu_samples", "memory", "rocm", "container",
		"network", "processes", "logs", "log_evidence", "collector_statuses", "findings",
	}
	hasKnownField := false
	for _, key := range recognized {
		if _, ok := raw[key]; ok {
			hasKnownField = true
			break
		}
	}
	if !hasKnownField {
		return nil, fmt.Errorf("expected a valid JSON scan")
	}
	var r model.ScanReport
	if err := json.Unmarshal(data, &r); err != nil {
		return nil, fmt.Errorf("expected a valid JSON scan")
	}
	normalizeReport(&r)
	// Reject malformed nested shapes that map[string]any would otherwise accept.
	for _, key := range []string{"os", "gpu", "network", "container", "rocm"} {
		var m map[string]any
		switch key {
		case "os":
			m = r.OS
		case "gpu":
			m = r.GPU
		case "network":
			m = r.Network
		case "container":
			m = r.Container
		case "rocm":
			m = r.ROCm
		}
		if m == nil {
			return nil, fmt.Errorf("expected a valid JSON scan")
		}
	}
	if peak, ok := r.GPU["peak"]; ok && peak != nil {
		if _, ok := peak.(map[string]any); !ok {
			return nil, fmt.Errorf("expected a valid JSON scan")
		}
	}
	if gpus, ok := r.GPU["gpus"]; ok && gpus != nil {
		if list, ok := gpus.([]any); !ok {
			return nil, fmt.Errorf("expected a valid JSON scan")
		} else {
			for _, item := range list {
				if _, ok := item.(map[string]any); !ok {
					return nil, fmt.Errorf("expected a valid JSON scan")
				}
			}
		}
	}
	if ifaces, ok := r.Network["interfaces"]; ok && ifaces != nil {
		if list, ok := ifaces.([]any); !ok {
			return nil, fmt.Errorf("expected a valid JSON scan")
		} else {
			for _, item := range list {
				if _, ok := item.(map[string]any); !ok {
					return nil, fmt.Errorf("expected a valid JSON scan")
				}
			}
		}
	}
	if containers, ok := r.Container["containers"]; ok && containers != nil {
		if list, ok := containers.([]any); !ok {
			return nil, fmt.Errorf("expected a valid JSON scan")
		} else {
			for _, item := range list {
				if _, ok := item.(map[string]any); !ok {
					return nil, fmt.Errorf("expected a valid JSON scan")
				}
			}
		}
	}
	if r.Memory != nil && r.Memory.PSIMemory != nil {
		for scope, values := range r.Memory.PSIMemory {
			if values == nil {
				return nil, fmt.Errorf("expected a valid JSON scan")
			}
			for k, v := range values {
				if math.IsNaN(v) || math.IsInf(v, 0) || v < 0 {
					return nil, fmt.Errorf("expected a valid JSON scan")
				}
				_ = scope
				_ = k
			}
		}
	}
	return &r, nil
}

func Run(args []string, stdout, stderr io.Writer) int {
	if len(args) == 0 {
		fmt.Fprint(stdout, usage())
		return 0
	}
	switch args[0] {
	case "help", "-h", "--help":
		fmt.Fprint(stdout, usage())
		return 0
	case "version", "--version":
		fmt.Fprintf(stdout, "strixhalo-doctor %s\n", model.Version)
		return 0
	case "self-test":
		return runSelfTest(stdout, stderr, args[1:])
	case "scan":
		return runScan(args[1:], stdout, stderr)
	case "doctor":
		return runDoctor(args[1:], stdout, stderr)
	case "report":
		return runReport(args[1:], stdout, stderr)
	case "anonymize":
		return runAnonymize(args[1:], stdout, stderr)
	case "recipe":
		return runRecipe(args[1:], stdout, stderr)
	default:
		return printUsageError(stderr, "unknown command "+args[0]+"; run strixhalo-doctor --help")
	}
}

func runSelfTest(stdout, stderr io.Writer, args []string) int {
	if len(args) > 0 {
		return printUsageError(stderr, "self-test takes no arguments")
	}
	report := model.NewScanReport()
	report.Findings = rules.RunRules(report)
	for _, f := range report.Findings {
		if strings.HasPrefix(f.RuleID, "rule.error.") {
			reportpkg.RenderConsole(stdout, report)
			return 3
		}
	}
	if report.Incomplete() {
		reportpkg.RenderConsole(stdout, report)
		return 3
	}
	fmt.Fprintln(stdout, "self-test ok")
	fmt.Fprintf(stdout, "rules registered: %d\n", rules.RuleCount())
	return 0
}

func runScan(args []string, stdout, stderr io.Writer) int {
	fs := flag.NewFlagSet("scan", flag.ContinueOnError)
	fs.SetOutput(stderr)
	sampleSeconds := fs.Int("sample-seconds", 5, "GPU sampling duration")
	pythonExecutable := fs.String("python", "python3", "Python interpreter")
	jsonOut := fs.String("json", "", "Write JSON report")
	markdownOut := fs.String("markdown", "", "Write Markdown report")
	noLogs := fs.Bool("no-logs", false, "Do not read logs")
	includeLogs := fs.Bool("include-logs", false, "Include raw log tails")
	useSudo := fs.Bool("sudo", false, "Allow sudo for firmware collection")
	includeSensitive := fs.Bool("include-sensitive-data", false, "Keep raw identifiers and credentials")
	includeNetwork := fs.Bool("include-network-identifiers", false, "Keep network identifiers")
	save := fs.Bool("save", true, "Save report")
	noSave := fs.Bool("no-save", false, "Do not save report")
	if err := fs.Parse(args); err != nil {
		return 2
	}
	if fs.NArg() > 0 {
		return printUsageError(stderr, "scan takes no positional arguments")
	}
	if *sampleSeconds < 1 {
		return printUsageError(stderr, "--sample-seconds must be at least 1")
	}
	if *noSave {
		*save = false
	}
	report := collect.BuildReport(collect.Options{
		SampleSeconds:             *sampleSeconds,
		ReadLogs:                  !*noLogs,
		IncludeLogs:               *includeLogs,
		UseSudo:                   *useSudo,
		Anonymize:                 !*includeSensitive,
		IncludeNetworkIdentifiers: *includeNetwork,
		PythonExecutable:          *pythonExecutable,
	})
	reportpkg.RenderConsole(stdout, report)
	exitCode := report.ExitCode()

	writeFailed := false
	if *save {
		path, err := saveDefault(report)
		if err != nil {
			fmt.Fprintln(stderr, redactError(fmt.Sprintf("Cannot write %s: %v", filepath.Join(stateDirName, reportsDirName), err)))
			writeFailed = true
		} else {
			fmt.Fprintf(stdout, "\nReport saved: %s\n", redactError(path))
		}
	}
	if *jsonOut != "" {
		data, err := json.MarshalIndent(report, "", "  ")
		if err == nil {
			err = writePrivateFile(*jsonOut, data)
		}
		if err != nil {
			fmt.Fprintln(stderr, redactError(fmt.Sprintf("Cannot write %s: %v", *jsonOut, err)))
			writeFailed = true
		}
	}
	if *markdownOut != "" {
		text := reportpkg.RenderMarkdown(report)
		if err := writePrivateFile(*markdownOut, []byte(text)); err != nil {
			fmt.Fprintln(stderr, redactError(fmt.Sprintf("Cannot write %s: %v", *markdownOut, err)))
			writeFailed = true
		}
	}
	if writeFailed {
		exitCode = 3
	}
	return exitCode
}

func runDoctor(args []string, stdout, stderr io.Writer) int {
	fs := flag.NewFlagSet("doctor", flag.ContinueOnError)
	fs.SetOutput(stderr)
	from := fs.String("from", "", "Load a scan JSON file")
	includeSensitive := fs.Bool("include-sensitive-data", false, "Keep raw identifiers and credentials")
	includeNetwork := fs.Bool("include-network-identifiers", false, "Keep network identifiers")
	if err := fs.Parse(args); err != nil {
		return 2
	}
	if fs.NArg() > 0 || *from == "" {
		return printUsageError(stderr, "doctor requires --from <scan.json>")
	}
	report, err := loadScan(*from)
	if err != nil {
		fmt.Fprintln(stderr, redactError("Invalid scan: "+err.Error()))
		return 3
	}
	report.Findings = rules.RunRules(report)
	if !*includeSensitive {
		privacy.RedactReport(report, *includeNetwork)
	}
	reportpkg.RenderConsole(stdout, report)
	return report.ExitCode()
}

func runReport(args []string, stdout, stderr io.Writer) int {
	fs := flag.NewFlagSet("report", flag.ContinueOnError)
	fs.SetOutput(stderr)
	from := fs.String("from", "", "Path to scan JSON")
	format := fs.String("format", "markdown", "Output format")
	out := fs.String("out", "", "Write to path instead of stdout")
	includeSensitive := fs.Bool("include-sensitive-data", false, "Keep raw identifiers and credentials")
	includeNetwork := fs.Bool("include-network-identifiers", false, "Keep network identifiers")
	if err := fs.Parse(args); err != nil {
		return 2
	}
	if fs.NArg() > 0 || *from == "" {
		return printUsageError(stderr, "report requires --from <scan.json>")
	}
	formatLower := strings.ToLower(*format)
	if formatLower != "markdown" && formatLower != "forum" && formatLower != "github" {
		return printUsageError(stderr, "invalid --format "+*format+"; expected markdown, forum, or github")
	}
	report, err := loadScan(*from)
	if err != nil {
		fmt.Fprintln(stderr, redactError("Invalid scan: "+err.Error()))
		return 3
	}
	if len(report.Findings) == 0 {
		report.Findings = rules.RunRules(report)
	}
	if !*includeSensitive {
		privacy.RedactReport(report, *includeNetwork)
	}
	var text string
	switch formatLower {
	case "markdown":
		text = reportpkg.RenderMarkdown(report)
	case "forum":
		text = reportpkg.RenderForum(report)
	case "github":
		text = reportpkg.RenderGitHub(report)
	}
	if *out != "" {
		if err := writePrivateFile(*out, []byte(text)); err != nil {
			fmt.Fprintln(stderr, redactError(fmt.Sprintf("Cannot write %s: %v", *out, err)))
			return 3
		}
		fmt.Fprintf(stdout, "Wrote %s\n", redactError(*out))
		return 0
	}
	fmt.Fprint(stdout, text)
	return 0
}

func runAnonymize(args []string, stdout, stderr io.Writer) int {
	scanFile := ""
	out := ""
	includeNetwork := false
	for i := 0; i < len(args); i++ {
		a := args[i]
		switch {
		case a == "--out" && i+1 < len(args):
			out = args[i+1]
			i++
		case strings.HasPrefix(a, "--out="):
			out = strings.TrimPrefix(a, "--out=")
		case a == "--include-network-identifiers":
			includeNetwork = true
		case strings.HasPrefix(a, "-"):
			return printUsageError(stderr, "unknown anonymize flag "+a)
		default:
			if scanFile != "" {
				return printUsageError(stderr, "anonymize takes one scan file")
			}
			scanFile = a
		}
	}
	if scanFile == "" || out == "" {
		return printUsageError(stderr, "anonymize requires <scan.json> --out <redacted.json>")
	}
	report, err := loadScan(scanFile)
	if err != nil {
		fmt.Fprintln(stderr, redactError("Invalid scan: "+err.Error()))
		return 3
	}
	privacy.RedactReport(report, includeNetwork)
	data, err := json.MarshalIndent(report, "", "  ")
	if err != nil {
		fmt.Fprintln(stderr, redactError(fmt.Sprintf("Cannot write %s: %v", out, err)))
		return 3
	}
	if err := writePrivateFile(out, data); err != nil {
		fmt.Fprintln(stderr, redactError(fmt.Sprintf("Cannot write %s: %v", out, err)))
		return 3
	}
	fmt.Fprintf(stdout, "Wrote redacted report: %s\n", redactError(out))
	return 0
}

func runRecipe(args []string, stdout, stderr io.Writer) int {
	if len(args) == 0 || args[0] != "check" {
		return printUsageError(stderr, "recipe requires the check subcommand")
	}
	args = args[1:]
	recipeFile := ""
	gpus := 1
	arch := ""
	memAvailable := (*float64)(nil)
	for i := 0; i < len(args); i++ {
		a := args[i]
		switch {
		case a == "--gpus" && i+1 < len(args):
			v, err := strconv.Atoi(args[i+1])
			if err != nil {
				return printUsageError(stderr, "--gpus must be a positive integer")
			}
			gpus = v
			i++
		case strings.HasPrefix(a, "--gpus="):
			v, err := strconv.Atoi(strings.TrimPrefix(a, "--gpus="))
			if err != nil {
				return printUsageError(stderr, "--gpus must be a positive integer")
			}
			gpus = v
		case a == "--arch" && i+1 < len(args):
			arch = args[i+1]
			i++
		case strings.HasPrefix(a, "--arch="):
			arch = strings.TrimPrefix(a, "--arch=")
		case a == "--mem-available-gb" && i+1 < len(args):
			v, err := strconv.ParseFloat(args[i+1], 64)
			if err != nil || math.IsNaN(v) || math.IsInf(v, 0) || v < 0 {
				return printUsageError(stderr, "--mem-available-gb must be a finite non-negative number")
			}
			memAvailable = &v
			i++
		case strings.HasPrefix(a, "--mem-available-gb="):
			v, err := strconv.ParseFloat(strings.TrimPrefix(a, "--mem-available-gb="), 64)
			if err != nil || math.IsNaN(v) || math.IsInf(v, 0) || v < 0 {
				return printUsageError(stderr, "--mem-available-gb must be a finite non-negative number")
			}
			memAvailable = &v
		case strings.HasPrefix(a, "-"):
			return printUsageError(stderr, "unknown recipe check flag "+a)
		default:
			if recipeFile != "" {
				return printUsageError(stderr, "recipe check takes one recipe file")
			}
			recipeFile = a
		}
	}
	if recipeFile == "" {
		return printUsageError(stderr, "recipe check requires a recipe file")
	}
	if gpus < 1 {
		return printUsageError(stderr, "--gpus must be at least 1")
	}
	r, err := recipe.LoadRecipe(recipeFile)
	if err != nil {
		fmt.Fprintln(stderr, redactError("Invalid recipe: "+err.Error()))
		return 2
	}
	result := recipe.Validate(r, gpus, arch, memAvailable)
	fmt.Fprintf(stdout, "\nRecipe Check: %s\n\n", filepath.Base(recipeFile))
	fmt.Fprintf(stdout, "Status: %s\n\n", strings.ToUpper(result.Status))
	for i, issue := range result.Issues {
		fmt.Fprintf(stdout, "%d. %s %s  (%s)\n", i+1, issue.Severity, issue.Title, issue.ID)
		fmt.Fprintf(stdout, "   %s\n", issue.Detail)
		fmt.Fprintf(stdout, "   Suggested fix: %s\n\n", issue.SuggestedFix)
	}
	switch result.Status {
	case "pass":
		return 0
	case "warn":
		return 1
	default:
		return 2
	}
}
