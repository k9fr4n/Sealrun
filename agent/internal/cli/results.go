// Result-transmission wiring for managed mode: the adapters that
// mediate between the results package and the merged siblings
// (jobstate records, the mTLS transport client, the audit log).
// The results package itself imports none of them; every boundary
// value is converted here in the cli mediator, exactly as the
// jobstate wiring does. See docs/result-transmission.md.
package cli

import (
	"context"
	"fmt"
	"net/http"
	"path/filepath"
	"time"

	"github.com/sealrun/sealrun-agent/agent/internal/audit"
	"github.com/sealrun/sealrun-agent/agent/internal/buildinfo"
	"github.com/sealrun/sealrun-agent/agent/internal/jobstate"
	"github.com/sealrun/sealrun-agent/agent/internal/rejection"
	"github.com/sealrun/sealrun-agent/agent/internal/results"
	"github.com/sealrun/sealrun-agent/agent/internal/runner"
	"github.com/sealrun/sealrun-agent/agent/internal/transport"
)

// managedDataCapBytes re-exports the pinned protocol cap for the
// managed-mode output transform below.
const managedDataCapBytes = results.MaxDataBytes

// applyManagedOutputCap enforces the protocol data cap in managed
// mode: the effective output cap is min(policy max_output_bytes,
// 512 KiB). The runner already enforces the pure policy cap; a
// successful outcome whose serialised data exceeds 512 KiB becomes
// the v0.1 output_too_large outcome (failed, exit 1, data null)
// before the terminal record is persisted, so the stored result
// and the transmitted payload agree. Standalone sealrun run is
// untouched and keeps the pure policy cap (up to 64 MiB).
func applyManagedOutputCap(outcome *runner.JobOutcome) {
	if outcome.Result.Status != "success" {
		return
	}
	if len(outcome.Result.Data) <= managedDataCapBytes {
		return
	}
	outcome.Result.Status = "failed"
	outcome.Result.ExitCode = 1
	outcome.Result.Data = nil
	outcome.Result.Error = &runner.ResultError{
		Code:    rejection.CodeOutputTooLarge,
		Message: "command output exceeds the local policy limit",
	}
}

// recordViewFromRecord converts one jobstate record clone into
// the results package's record snapshot.
func recordViewFromRecord(rec *jobstate.Record) results.RecordView {
	view := results.RecordView{
		JobID:            rec.JobID,
		MachineID:        rec.MachineID,
		CommandID:        rec.CommandID,
		CatalogueVersion: rec.CatalogueVersion,
		State:            rec.State,
		ResultAcked:      rec.ResultAckedAt != nil,
	}
	if rec.Result != nil {
		view.Result = results.StoredResult{
			JobID:        rec.Result.JobID,
			Status:       rec.Result.Status,
			ExitCode:     rec.Result.ExitCode,
			StartedAt:    rec.Result.StartedAt,
			FinishedAt:   rec.Result.FinishedAt,
			Stdout:       rec.Result.Stdout,
			Stderr:       rec.Result.Stderr,
			Data:         append([]byte(nil), rec.Result.Data...),
			AgentVersion: rec.Result.AgentVersion,
		}
		if rec.Result.Error != nil {
			view.Result.Error = &results.StoredError{
				Code:    rec.Result.Error.Code,
				Message: rec.Result.Error.Message,
			}
		}
	}
	return view
}

// resultRecordSource adapts the jobstate store to
// results.RecordSource for reconciliation and pending retries.
type resultRecordSource struct {
	store *jobstate.Store
}

func (s *resultRecordSource) GetRecord(jobID string) (results.RecordView, bool, error) {
	rec, ok := s.store.Get(jobID)
	if !ok {
		return results.RecordView{}, false, nil
	}
	return recordViewFromRecord(rec), true, nil
}

func (s *resultRecordSource) ListUnacknowledged() ([]results.RecordView, error) {
	records := s.store.ListUnacknowledged()
	out := make([]results.RecordView, 0, len(records))
	for _, rec := range records {
		out = append(out, recordViewFromRecord(rec))
	}
	return out, nil
}

// transportResultPoster adapts the pinned mTLS transport client
// to results.Poster. The 30s whole-attempt timeout is imposed by
// both the caller's context and the transport call. TLS
// verification failures map onto results.ErrUntrusted (the
// authentication-failure row); every other transport error —
// including an oversized response body, which the transport
// refuses unparsed at the 4 KiB cap — stays a retryable failure.
// HTTP error statuses are returned as responses for the results
// response table to classify.
type transportResultPoster struct {
	client transport.ClientOps
}

func (p *transportResultPoster) PostResult(ctx context.Context, jobID string, envelope []byte) (results.Response, error) {
	res, err := p.client.Do(ctx, transport.Call{
		Method:      http.MethodPost,
		Path:        "/v1/jobs/" + jobID + "/result",
		Body:        envelope,
		RequestCap:  results.MaxEnvelopeBytes,
		ResponseCap: results.MaxResponseBytes,
		Timeout:     30 * time.Second,
	})
	if err != nil {
		if kind, _ := transport.KindOf(err); kind == transport.KindUntrusted {
			return results.Response{}, fmt.Errorf("%w", results.ErrUntrusted)
		}
		return results.Response{}, err
	}
	return results.Response{
		StatusCode: res.StatusCode,
		Body:       res.Body,
		RetryAfter: res.Header.Get("Retry-After"),
	}, nil
}

// resultAuditAppender converts results audit events onto the real
// audit log (the transport AuditWriter shape Serve supplies).
// A chain-invalid append additionally signals the managed
// loop's chain-break stop (phase 3); the error still returns
// so the transmitter pauses as merged.
func resultAuditAppender(w transport.AuditWriter, onChainBroken func()) results.AuditAppend {
	return func(ev results.AuditEvent) error {
		names := ev.ParameterNames
		if names == nil {
			names = []string{}
		}
		err := w.Write(audit.Event{
			SchemaVersion:    ev.SchemaVersion,
			TS:               ev.TS,
			JobID:            ev.JobID,
			Event:            ev.Event,
			CommandID:        ev.CommandID,
			CatalogueVersion: ev.CatalogueVersion,
			SignerKeyID:      ev.SignerKeyID,
			ParameterNames:   append([]string{}, names...),
			ParametersSHA256: ev.ParametersSHA256,
			Status:           ev.Status,
			ReasonCode:       ev.ReasonCode,
			ExitCode:         ev.ExitCode,
			DurationMs:       ev.DurationMs,
			AgentVersion:     ev.AgentVersion,
		})
		if err != nil && audit.IsChainInvalid(err) && onChainBroken != nil {
			onChainBroken()
		}
		return err
	}
}

// buildTransmitter assembles the result transmitter from the
// Serve factory dependencies and the preflight identity/store.
// The signing key is the machine identity key validated in
// preflight; a key that cannot sign fails construction here as
// defence in depth (the pinned exit-3 path is preflight).
func buildTransmitter(deps transport.ServeDeps, pre *managedPreflight, onFetchPause func(bool), onChainBroken func()) (*results.Transmitter, error) {
	// Amendment I: signing key and queue signer keys come
	// from the atomic holder per operation when wired.
	wiring := newRotationWiring(deps, pre)
	return results.NewTransmitter(results.Config{
		QueueDir:         filepath.Join(deps.StateDir, results.DirName),
		MachineID:        pre.machineID,
		SigningKey:       pre.identity.PrivateKey,
		SignerProvider:   wiring.signerProvider,
		QueuePubProvider: wiring.queuePubProvider,
		Poster:           &transportResultPoster{client: deps.Client},
		Source:           &resultRecordSource{store: pre.store},
		Ack:              pre.store.MarkResultAcked,
		AuditAppend:      resultAuditAppender(deps.Audit, onChainBroken),
		AgentVersion:     buildinfo.Version,
		Stderr:           deps.Stderr,
		Now:              deps.Now,
		BackoffRand:      deps.BackoffRand,
		OnFetchPause:     onFetchPause,
	})
}
