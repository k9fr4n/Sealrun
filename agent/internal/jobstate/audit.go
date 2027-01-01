package jobstate

import (
	"bufio"
	"encoding/json"
	"os"
	"strconv"

	"github.com/sealrun/sealrun-agent/agent/internal/rejection"
)

// DeliveryAudit is one delivery audit entry as the store needs
// it for recovery reconstruction. It mirrors the v0.1 14-field
// audit schema field-for-field; the caller converts it to the
// audit package's Event (jobstate does not import audit).
type DeliveryAudit struct {
	SchemaVersion    int      `json:"schema_version"`
	TS               string   `json:"ts"`
	JobID            string   `json:"job_id"`
	Event            string   `json:"event"`
	CommandID        string   `json:"command_id"`
	CatalogueVersion uint64   `json:"catalogue_version"`
	SignerKeyID      string   `json:"signer_key_id"`
	ParameterNames   []string `json:"parameter_names"`
	ParametersSHA256 string   `json:"parameters_sha256"`
	Status           string   `json:"status"`
	ReasonCode       string   `json:"reason_code"`
	ExitCode         int      `json:"exit_code"`
	DurationMs       int64    `json:"duration_ms"`
	AgentVersion     string   `json:"agent_version"`
}

// AuditLogPaths returns the audit log file and its rotations to
// scan at recovery: the active file plus .1.. .maxFiles.
func AuditLogPaths(logPath string, maxFiles int) []string {
	if maxFiles < 0 {
		maxFiles = 0
	}
	paths := []string{logPath}
	for i := 1; i <= maxFiles; i++ {
		paths = append(paths, logPath+"."+strconv.Itoa(i))
	}
	return paths
}

// ScanAuditJobIDs scans the given audit files for delivery
// entries (event execution or rejection) and returns the set of
// job_ids present. An unreadable rotated file that does not
// exist is skipped; an unreadable active file or any
// unparseable line is audit_unavailable, fail-closed.
func ScanAuditJobIDs(paths []string) (map[string]bool, error) {
	found := map[string]bool{}
	for i, path := range paths {
		f, err := os.Open(path)
		if err != nil {
			if os.IsNotExist(err) {
				continue
			}
			return nil, rejection.New(rejection.CodeAuditUnavailable,
				"audit log %s cannot be scanned", path)
		}
		scanner := bufio.NewScanner(f)
		scanner.Buffer(make([]byte, 0, 64<<10), 1<<20)
		lineNo := 0
		for scanner.Scan() {
			lineNo++
			line := scanner.Bytes()
			if len(line) == 0 {
				continue
			}
			var probe struct {
				JobID *string `json:"job_id"`
				Event *string `json:"event"`
			}
			if err := json.Unmarshal(line, &probe); err != nil || probe.JobID == nil || probe.Event == nil {
				_ = f.Close()
				return nil, rejection.New(rejection.CodeAuditUnavailable,
					"audit log %s line %d is unparseable", path, lineNo)
			}
			if *probe.JobID != "" && (*probe.Event == "execution" || *probe.Event == "rejection") {
				found[*probe.JobID] = true
			}
		}
		scanErr := scanner.Err()
		_ = f.Close()
		if scanErr != nil {
			return nil, rejection.New(rejection.CodeAuditUnavailable,
				"audit log %s cannot be scanned", path)
		}
		_ = i
	}
	return found, nil
}
