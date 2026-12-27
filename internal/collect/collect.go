package collect

import (
	"encoding/json"
	"fmt"

	"github.com/jwmoss/strixhalo-doctor/internal/model"
	"github.com/jwmoss/strixhalo-doctor/internal/privacy"
	"github.com/jwmoss/strixhalo-doctor/internal/rules"
)

type Options struct {
	SampleSeconds             int
	ReadLogs                  bool
	IncludeLogs               bool
	UseSudo                   bool
	Anonymize                 bool
	IncludeNetworkIdentifiers bool
	PythonExecutable          string
}

type gpuResult struct {
	Data    map[string]any
	Samples []model.MetricSample
}

func safeCollect[T any](report *model.ScanReport, name string, optional bool, fn func() (T, model.CollectorStatus)) (result T) {
	defer func() {
		if r := recover(); r != nil {
			var zero T
			result = zero
			report.AddStatus(model.CollectorStatus{
				Name:     name,
				OK:       false,
				Optional: optional,
				Errors:   []string{fmt.Sprintf("panic: %v", r)},
			})
		}
	}()
	value, status := fn()
	status.Optional = status.Optional || optional
	report.AddStatus(status)
	return value
}

func BuildReport(opts Options) *model.ScanReport {
	report := model.NewScanReport()
	report.Anonymized = opts.Anonymize

	report.OS = safeCollect(report, "os", false, CollectOS)
	report.Firmware = safeCollect(report, "firmware", true, func() (map[string]any, model.CollectorStatus) {
		return CollectFirmware(opts.UseSudo)
	})
	gpu := safeCollect(report, "gpu", false, func() (gpuResult, model.CollectorStatus) {
		data, samples, status := CollectGPU(opts.SampleSeconds)
		return gpuResult{Data: data, Samples: samples}, status
	})
	report.GPU = gpu.Data
	if report.GPU == nil {
		report.GPU = map[string]any{"available": false}
	}
	report.GPUSamples = gpu.Samples
	if report.GPUSamples == nil {
		report.GPUSamples = []model.MetricSample{}
	}
	report.Memory = safeCollect(report, "memory", false, CollectMemory)
	report.ROCm = safeCollect(report, "rocm_env", false, func() (map[string]any, model.CollectorStatus) {
		return CollectROCmEnv(opts.PythonExecutable)
	})
	report.Container = safeCollect(report, "container", false, CollectContainer)
	report.Processes = safeCollect(report, "processes", false, CollectProcesses)
	report.Network = safeCollect(report, "network", false, CollectNetwork)

	if opts.ReadLogs {
		type logResult struct {
			logs     map[string]string
			evidence []model.LogEvidence
		}
		res := safeCollect(report, "logs", !opts.IncludeLogs, func() (logResult, model.CollectorStatus) {
			logs, evidence, status := CollectLogs()
			return logResult{logs: logs, evidence: evidence}, status
		})
		report.Logs = res.logs
		if report.Logs == nil {
			report.Logs = map[string]string{}
		}
		ev := res.evidence
		if ev == nil {
			ev = []model.LogEvidence{}
		}
		report.LogEvidence = &ev
	}

	// Rules and report renderers use JSON-shaped maps and slices. Round-trip once so
	// live scans and saved scans present identical data shapes to every rule.
	if data, err := json.Marshal(report); err == nil {
		var normalized model.ScanReport
		if err := json.Unmarshal(data, &normalized); err == nil {
			report = &normalized
		}
	}

	report.Findings = rules.RunRules(report)
	if !opts.IncludeLogs {
		report.Logs = map[string]string{}
	}
	if opts.Anonymize {
		privacy.RedactReport(report, opts.IncludeNetworkIdentifiers)
	}
	return report
}
