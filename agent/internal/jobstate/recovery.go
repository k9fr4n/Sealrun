package jobstate

import (
	"errors"
	"sort"
	"time"

	"github.com/sealrun/sealrun-agent/agent/internal/auditchain"
	"github.com/sealrun/sealrun-agent/agent/internal/rejection"
)

// RecoveryConfig carries the startup-recovery audit inputs. Append
// appends one reconstructed delivery entry to the audit log
// (supplied by the caller, which owns the audit package).
type RecoveryConfig struct {
	AuditLogPath  string
	AuditMaxFiles int
	AgentVersion  string
	Append        func(DeliveryAudit) error
}

// Recover completes startup recovery. It must run to completion
// before the first heartbeat or job poll, and is idempotent:
// crashing during recovery and restarting converges to the same
// terminal records and, via the audit scan, one audit entry per
// job.
//
// Steps, in order:
//  1. Scan the audit log (current file plus rotations) for
//     existing delivery entries, before this process appends
//     anything. An unparseable audit line is audit_unavailable.
//  2. Every received or running record becomes interrupted with a
//     synthesised failure result (never resumed, never
//     re-executed), persisted, audited once, and flagged.
//  3. Every terminal record with audit_recorded=false either
//     gains the flag (scan found its entry; append nothing) or
//     has its entry reconstructed from the record, appended, and
//     flagged.
//
// Residual window, documented honestly: if rotation by a previous
// process already deleted an entry before a crash in the
// append-then-flag window, step 3 appends a second entry for that
// job_id. It is detectable by job_id correlation and never
// affects at-most-once execution. No transactional audit is
// claimed.
//
// Reconstructed entries carry parameter_names [] and
// parameters_sha256 "" because records deliberately store no
// parameter data (only the whole-payload SHA-256).
func (s *Store) Recover(cfg RecoveryConfig) error {
	if cfg.Append == nil {
		return invalid("recovery audit append function is nil")
	}
	found, err := ScanAuditJobIDs(AuditLogPaths(cfg.AuditLogPath, cfg.AuditMaxFiles))
	if err != nil {
		return err
	}
	s.mu.Lock()
	defer s.mu.Unlock()

	var nonTerminal []*Record
	var terminalUnaudited []*Record
	for _, rec := range s.byID {
		switch {
		case rec.State == StateReceived || rec.State == StateRunning:
			nonTerminal = append(nonTerminal, rec.clone())
		case Terminal(rec.State) && !rec.AuditRecorded:
			terminalUnaudited = append(terminalUnaudited, rec.clone())
		}
	}
	sort.Slice(nonTerminal, func(i, j int) bool {
		if nonTerminal[i].ReceivedAt != nonTerminal[j].ReceivedAt {
			return nonTerminal[i].ReceivedAt < nonTerminal[j].ReceivedAt
		}
		return nonTerminal[i].JobID < nonTerminal[j].JobID
	})
	sort.Slice(terminalUnaudited, func(i, j int) bool {
		fi, fj := "", ""
		if terminalUnaudited[i].FinishedAt != nil {
			fi = *terminalUnaudited[i].FinishedAt
		}
		if terminalUnaudited[j].FinishedAt != nil {
			fj = *terminalUnaudited[j].FinishedAt
		}
		if fi != fj {
			return fi < fj
		}
		return terminalUnaudited[i].JobID < terminalUnaudited[j].JobID
	})

	// Step 2: interrupt every non-terminal record.
	for _, rec := range nonTerminal {
		nowRaw := s.now()
		nowStr := formatRecordTime(nowRaw.UTC().Truncate(time.Second))
		startedStr := rec.ReceivedAt
		if rec.StartedAt != nil {
			startedStr = *rec.StartedAt
		}
		clone := rec.clone()
		clone.State = StateInterrupted
		clone.FinishedAt = strPtr(nowStr)
		clone.UpdatedAt = nowStr
		clone.RejectionCode = ""
		clone.AuditRecorded = false
		// Issue #41: a record interrupted after its dispatch
		// intent was persisted has an unknown outcome (the
		// restart may or may not have happened); the message
		// records that, under the same execution_failed code.
		message := InterruptedResultMessage
		if rec.DispatchIntentAt != nil {
			message = OutcomeUnknownResultMessage
		}
		clone.Result = &Result{
			JobID:        clone.JobID,
			Status:       "failed",
			ExitCode:     1,
			StartedAt:    startedStr,
			FinishedAt:   nowStr,
			Stdout:       "",
			Stderr:       "",
			Data:         nil,
			AgentVersion: cfg.AgentVersion,
			Error: &ResultError{
				Code:    rejection.CodeExecutionFailed,
				Message: message,
			},
		}
		if verr := validateRecord(clone, clone.JobID, s.machineID); verr != nil {
			return verr
		}
		size, perr := s.persistLocked(clone)
		if perr != nil {
			if errors.Is(perr, errCrashSimulated) {
				return perr
			}
			return invalid("interrupted record for job %s cannot be persisted", clone.JobID)
		}
		s.replaceLocked(clone, size)
		entry := DeliveryAudit{
			SchemaVersion:    2,
			TS:               nowRaw.UTC().Format(time.RFC3339Nano),
			JobID:            clone.JobID,
			Event:            "execution",
			CommandID:        clone.CommandID,
			CatalogueVersion: clone.CatalogueVersion,
			SignerKeyID:      clone.SignerKeyID,
			ParameterNames:   []string{},
			ParametersSHA256: "",
			Status:           "failed",
			ReasonCode:       rejection.CodeExecutionFailed,
			ExitCode:         1,
			DurationMs:       durationBetween(startedStr, nowStr),
			AgentVersion:     cfg.AgentVersion,
		}
		if aerr := cfg.Append(entry); aerr != nil {
			// Phase 3: a broken audit chain propagates
			// typed so startup refuses
			// audit_chain_invalid and never appends
			// onto it; other failures keep the merged
			// audit_unavailable mapping.
			if auditchain.IsInvalid(aerr) {
				return aerr
			}
			return rejection.New(rejection.CodeAuditUnavailable, "audit log is unavailable")
		}
		if ferr := s.markAuditRecordedLocked(clone.JobID); ferr != nil {
			return ferr
		}
	}

	// Step 3: discharge terminal records with audit_recorded=false.
	for _, rec := range terminalUnaudited {
		current, ok := s.byID[rec.JobID]
		if !ok || current.AuditRecorded {
			continue
		}
		if !found[current.JobID] {
			entry := reconstructEntry(current, s.now(), cfg.AgentVersion)
			if aerr := cfg.Append(entry); aerr != nil {
				if auditchain.IsInvalid(aerr) {
					return aerr
				}
				return rejection.New(rejection.CodeAuditUnavailable, "audit log is unavailable")
			}
		}
		if ferr := s.markAuditRecordedLocked(current.JobID); ferr != nil {
			return ferr
		}
	}
	return nil
}

// markAuditRecordedLocked flags a record; caller holds s.mu.
func (s *Store) markAuditRecordedLocked(jobID string) error {
	rec, ok := s.byID[jobID]
	if !ok {
		return invalid("job %s is not known", jobID)
	}
	if rec.AuditRecorded {
		return nil
	}
	clone := rec.clone()
	clone.AuditRecorded = true
	clone.UpdatedAt = formatRecordTime(s.nowTrunc())
	if verr := validateRecord(clone, jobID, s.machineID); verr != nil {
		return verr
	}
	size, err := s.persistLocked(clone)
	if err != nil {
		if errors.Is(err, errCrashSimulated) {
			return err
		}
		s.reloadLocked(jobID)
		return invalid("audit flag for job %s cannot be persisted", jobID)
	}
	s.replaceLocked(clone, size)
	return nil
}

func reconstructEntry(rec *Record, nowRaw time.Time, agentVersion string) DeliveryAudit {
	event := "execution"
	status := "failed"
	reason := ""
	exit := 1
	var startedStr, finishedStr string
	if rec.Result != nil {
		status = rec.Result.Status
		exit = rec.Result.ExitCode
		startedStr = rec.Result.StartedAt
		finishedStr = rec.Result.FinishedAt
		if rec.Result.Error != nil {
			reason = rec.Result.Error.Code
		}
		if status == "rejected" {
			event = "rejection"
		}
	}
	if startedStr == "" && rec.StartedAt != nil {
		startedStr = *rec.StartedAt
	}
	if startedStr == "" {
		startedStr = rec.ReceivedAt
	}
	if finishedStr == "" && rec.FinishedAt != nil {
		finishedStr = *rec.FinishedAt
	}
	return DeliveryAudit{
		SchemaVersion:    2,
		TS:               nowRaw.UTC().Format(time.RFC3339Nano),
		JobID:            rec.JobID,
		Event:            event,
		CommandID:        rec.CommandID,
		CatalogueVersion: rec.CatalogueVersion,
		SignerKeyID:      rec.SignerKeyID,
		ParameterNames:   []string{},
		ParametersSHA256: "",
		Status:           status,
		ReasonCode:       reason,
		ExitCode:         exit,
		DurationMs:       durationBetween(startedStr, finishedStr),
		AgentVersion:     agentVersion,
	}
}

func durationBetween(startStr, finishStr string) int64 {
	start, ok1 := parseRecordTime(startStr)
	finish, ok2 := parseRecordTime(finishStr)
	if !ok1 || !ok2 {
		return 0
	}
	d := finish.Sub(start).Milliseconds()
	if d < 0 {
		return 0
	}
	return d
}
