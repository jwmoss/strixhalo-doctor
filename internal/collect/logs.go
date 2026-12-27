package collect

import (
	"strings"
	"time"

	"github.com/jwmoss/strixhalo-doctor/internal/logevidence"
	"github.com/jwmoss/strixhalo-doctor/internal/model"
	"github.com/jwmoss/strixhalo-doctor/internal/shell"
)

const (
	dmesgTailLines   = 200
	journalTailLines = 300
)

func tailLines(text string, n int) string {
	lines := strings.Split(text, "\n")
	if len(lines) > n {
		lines = lines[len(lines)-n:]
	}
	return strings.Join(lines, "\n")
}

func hasJournalEntries(text string) bool {
	for _, line := range strings.Split(text, "\n") {
		trimmed := strings.TrimSpace(line)
		if trimmed != "" && !strings.HasPrefix(line, "-- ") {
			return true
		}
	}
	return false
}

func CollectLogs() (map[string]string, []model.LogEvidence, model.CollectorStatus) {
	status := model.CollectorStatus{Name: "logs", OK: true, Errors: []string{}}
	out := map[string]string{}
	kernelTexts := []string{}
	kernelErrors := []string{}

	dmesg := shell.Run([]string{"dmesg", "-T"}, 8*time.Second)
	if dmesg.Stdout != "" {
		out["dmesg_tail"] = tailLines(dmesg.Stdout, dmesgTailLines)
		kernelTexts = append(kernelTexts, dmesg.Stdout)
	}
	if !dmesg.OK {
		kernelErrors = append(kernelErrors, dmesg.Failure("dmesg"))
	}

	kernelJournal := shell.Run([]string{"journalctl", "-k", "-b", "--no-pager"}, 15*time.Second)
	hasEntries := hasJournalEntries(kernelJournal.Stdout)
	if hasEntries {
		kernelTexts = append(kernelTexts, kernelJournal.Stdout)
	}
	if !kernelJournal.OK {
		kernelErrors = append(kernelErrors, kernelJournal.Failure("journalctl -k"))
	} else if !hasEntries {
		kernelErrors = append(kernelErrors, "journalctl -k: no readable kernel entries for this boot")
	}
	kernelRead := (dmesg.OK && strings.TrimSpace(dmesg.Stdout) != "") || (kernelJournal.OK && hasEntries)
	if dmesg.Truncated || kernelJournal.Truncated {
		status.Errors = append(status.Errors, "kernel log output exceeded 16 MiB; later events may be missed")
	}
	if !kernelRead {
		problem := "kernel log unreadable; OOM, GPU, and thermal log checks did not run"
		if len(kernelTexts) > 0 {
			problem = "kernel log only partly read; OOM, GPU, and thermal log checks may have missed events"
		}
		status.Errors = append(status.Errors, problem+" ("+strings.Join(kernelErrors, "; ")+")")
	} else if kernelJournal.Error == "timeout" {
		status.Errors = append(status.Errors, "journalctl -k: timeout; kernel events older than the dmesg buffer may be missed")
	}

	journal := shell.Run([]string{"journalctl", "-b", "--no-pager", "-n", "300"}, 10*time.Second)
	journalHasEntries := hasJournalEntries(journal.Stdout)
	if journalHasEntries {
		out["journal_tail"] = tailLines(journal.Stdout, journalTailLines)
	}
	if !journal.OK {
		status.Errors = append(status.Errors, journal.Failure("journalctl"))
	}
	if journal.Truncated {
		status.Errors = append(status.Errors, "journal output exceeded 16 MiB; later entries may be missed")
	}

	evidence := append(logevidence.ExtractKernel(kernelTexts), logevidence.ExtractJournal(journal.Stdout)...)
	status.OK = kernelRead || journalHasEntries
	if !status.OK && len(status.Errors) == 0 {
		status.Errors = append(status.Errors, "no readable kernel or journal entries for this boot")
	}
	return out, evidence, status
}
