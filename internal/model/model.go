package model

import (
	"sort"
	"strings"
	"time"
)

const Version = "0.1.0"

type MetricSample struct {
	Timestamp             *time.Time `json:"timestamp"`
	GPUUtilizationPercent *float64   `json:"gpu_utilization_percent"`
	GPUPowerDrawWatts     *float64   `json:"gpu_power_draw_watts"`
	GPUClockMHz           *float64   `json:"gpu_clock_mhz"`
	GPUTemperatureC       *float64   `json:"gpu_temperature_c"`
}

type MemorySnapshot struct {
	MemTotalKB     *int64                        `json:"mem_total_kb"`
	MemAvailableKB *int64                        `json:"mem_available_kb"`
	SwapTotalKB    *int64                        `json:"swap_total_kb"`
	SwapFreeKB     *int64                        `json:"swap_free_kb"`
	PSIMemory      map[string]map[string]float64 `json:"psi_memory"`
	PSIIO          map[string]map[string]float64 `json:"psi_io"`
}

type ProcessInfo struct {
	PID             int      `json:"pid"`
	PPID            *int     `json:"ppid"`
	Command         string   `json:"command"`
	Args            string   `json:"args"`
	Argv            []string `json:"argv,omitempty"`
	RSSKB           *int64   `json:"rss_kb"`
	CPUPercent      *float64 `json:"cpu_percent"`
	MemPercent      *float64 `json:"mem_percent"`
	DetectedBackend *string  `json:"detected_backend"`
	Cgroup          string   `json:"cgroup,omitempty"`
}

type CollectorStatus struct {
	Name     string   `json:"name"`
	OK       bool     `json:"ok"`
	Errors   []string `json:"errors"`
	Optional bool     `json:"optional"`
}

type Finding struct {
	RuleID             string   `json:"rule_id"`
	Title              string   `json:"title"`
	Severity           string   `json:"severity"`
	Confidence         string   `json:"confidence"`
	Evidence           []string `json:"evidence"`
	Explanation        string   `json:"explanation"`
	RecommendedActions []string `json:"recommended_actions"`
	FixCommands        []string `json:"fix_commands"`
	EscalationActions  []string `json:"escalation_actions"`
	SourceNote         string   `json:"source_note"`
}

type LogEvidence struct {
	Source string `json:"source"`
	Signal string `json:"signal"`
	Line   string `json:"line"`
}

type ScanReport struct {
	SchemaVersion     string            `json:"schema_version"`
	CreatedAt         time.Time         `json:"created_at"`
	Version           string            `json:"strixhalo_doctor_version"`
	Anonymized        bool              `json:"anonymized"`
	OS                map[string]any    `json:"os"`
	Firmware          map[string]any    `json:"firmware"`
	GPU               map[string]any    `json:"gpu"`
	GPUSamples        []MetricSample    `json:"gpu_samples"`
	Memory            *MemorySnapshot   `json:"memory"`
	ROCm              map[string]any    `json:"rocm"`
	Container         map[string]any    `json:"container"`
	Network           map[string]any    `json:"network"`
	Processes         []ProcessInfo     `json:"processes"`
	Logs              map[string]string `json:"logs"`
	LogEvidence       *[]LogEvidence    `json:"log_evidence"`
	CollectorStatuses []CollectorStatus `json:"collector_statuses"`
	Findings          []Finding         `json:"findings"`
}

func NewScanReport() *ScanReport {
	return &ScanReport{
		SchemaVersion:     "0.1",
		CreatedAt:         time.Now().UTC(),
		Version:           Version,
		OS:                map[string]any{},
		Firmware:          map[string]any{},
		GPU:               map[string]any{},
		ROCm:              map[string]any{},
		Container:         map[string]any{},
		Network:           map[string]any{},
		Logs:              map[string]string{},
		CollectorStatuses: []CollectorStatus{},
		Findings:          []Finding{},
	}
}

func (r *ScanReport) AddStatus(status CollectorStatus) {
	if status.Errors == nil {
		status.Errors = []string{}
	}
	r.CollectorStatuses = append(r.CollectorStatuses, status)
}

func (r *ScanReport) Incomplete() bool {
	for _, s := range r.CollectorStatuses {
		if (!s.OK || len(s.Errors) > 0) && !s.Optional {
			return true
		}
	}
	for _, f := range r.Findings {
		if strings.HasPrefix(f.RuleID, "rule.error.") {
			return true
		}
	}
	return false
}

func (r *ScanReport) OverallStatus() string {
	sev := map[string]bool{}
	for _, f := range r.Findings {
		sev[f.Severity] = true
	}
	incomplete := r.Incomplete()
	if sev["critical"] {
		if incomplete {
			return "Critical (Incomplete)"
		}
		return "Critical"
	}
	if sev["warning"] {
		if incomplete {
			return "Warning (Incomplete)"
		}
		return "Warning"
	}
	if incomplete {
		return "Incomplete"
	}
	if sev["info"] {
		return "Info"
	}
	return "OK"
}

func (r *ScanReport) ExitCode() int {
	if r.Incomplete() {
		return 3
	}
	sev := map[string]bool{}
	for _, f := range r.Findings {
		sev[f.Severity] = true
	}
	if sev["critical"] {
		return 2
	}
	if sev["warning"] {
		return 1
	}
	return 0
}

func SortFindings(findings []Finding) {
	order := map[string]int{"critical": 0, "warning": 1, "info": 2}
	sort.SliceStable(findings, func(i, j int) bool {
		return order[findings[i].Severity] < order[findings[j].Severity]
	})
}
