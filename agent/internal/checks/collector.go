package checks

import (
	"context"
	"encoding/json"
	"errors"

	"github.com/sealrun/sealrun-agent/agent/internal/commands/certificatesinventory"
	"github.com/sealrun/sealrun-agent/agent/internal/commands/securityposture"
	"github.com/sealrun/sealrun-agent/agent/internal/commands/serviceinventory"
	"github.com/sealrun/sealrun-agent/agent/internal/commands/storagevolumes"
	"github.com/sealrun/sealrun-agent/agent/internal/commands/systemresources"
	"github.com/sealrun/sealrun-agent/agent/internal/commands/updatespending"
	"github.com/sealrun/sealrun-agent/agent/internal/datacontract"
	"github.com/sealrun/sealrun-agent/agent/internal/rejection"
)

// Collector is the internal, job-free seam the evaluator reads
// through. Calls pass only the check's typed parameters: no job
// pipeline, no allowed_commands consultation, no S10 budget, and
// no operator authorisation are involved. Updates and
// certificates are returned aggregated across cursor pages; the
// boolean reports truncation at the collector's own caps.
type Collector interface {
	Volumes(ctx context.Context) ([]storagevolumes.Volume, bool, error)
	Resources(ctx context.Context) (systemresources.Data, error)
	CPUSample(ctx context.Context) (busy, total uint64, ok bool)
	ServiceStatus(ctx context.Context, name string) (serviceinventory.StatusData, error)
	Posture(ctx context.Context) (securityposture.Data, error)
	Updates(ctx context.Context, category string) ([]updatespending.Item, bool, error)
	Certificates(ctx context.Context, store string, expiringDays *int64) ([]certificatesinventory.Item, bool, error)
}

// ProductionCollector wires the merged commands directly.
type ProductionCollector struct {
	volumes      *storagevolumes.Command
	resources    *systemresources.Command
	services     *serviceinventory.Inventory
	posture      *securityposture.Command
	updates      *updatespending.Command
	certificates *certificatesinventory.Command
}

// NewProductionCollector builds the collector over the host
// platform backends. identityFingerprint supplies the machine
// identity certificate fingerprint the certificates collector
// excludes (its merged fail-closed rule); a nil provider fails
// certificate evaluations closed as unavailable.
func NewProductionCollector(identityFingerprint func() (string, error)) *ProductionCollector {
	return &ProductionCollector{
		volumes:      storagevolumes.New(),
		resources:    systemresources.New(),
		services:     serviceinventory.New(),
		posture:      securityposture.New(),
		updates:      updatespending.New(),
		certificates: certificatesinventory.New(identityFingerprint),
	}
}

func truncatedIn(env datacontract.Envelope, field string) bool {
	for _, u := range env.Unavailable {
		if u.Field == field && u.Reason == datacontract.ReasonTruncated {
			return true
		}
	}
	return env.Partial && len(env.Unavailable) > 0 && env.Unavailable[0].Reason == datacontract.ReasonTruncated
}

func (c *ProductionCollector) Volumes(ctx context.Context) ([]storagevolumes.Volume, bool, error) {
	out, err := c.volumes.Execute(ctx, json.RawMessage(`{}`))
	if err != nil {
		return nil, false, err
	}
	data, ok := out.(storagevolumes.Data)
	if !ok {
		return nil, false, errors.New("checks: unexpected volumes result")
	}
	return data.Volumes, truncatedIn(data.Envelope, "volumes"), nil
}

func (c *ProductionCollector) Resources(ctx context.Context) (systemresources.Data, error) {
	// Memory only: a zero sampling window makes the collector
	// report its CPU field unavailable without sleeping; the
	// cpu check reads cumulative counters through CPUSample.
	out, err := c.resources.Execute(ctx, json.RawMessage(`{"sample_window_ms":0}`))
	if err != nil {
		return systemresources.Data{}, err
	}
	data, ok := out.(systemresources.Data)
	if !ok {
		return systemresources.Data{}, errors.New("checks: unexpected resources result")
	}
	return data, nil
}

func (c *ProductionCollector) CPUSample(ctx context.Context) (uint64, uint64, bool) {
	if ctx.Err() != nil {
		return 0, 0, false
	}
	return c.resources.CPUSample()
}

func (c *ProductionCollector) ServiceStatus(ctx context.Context, name string) (serviceinventory.StatusData, error) {
	raw, err := json.Marshal(map[string]string{"service_name": name})
	if err != nil {
		return serviceinventory.StatusData{}, err
	}
	out, err := c.services.StatusCommand().Execute(ctx, raw)
	if err != nil {
		return serviceinventory.StatusData{}, err
	}
	data, ok := out.(serviceinventory.StatusData)
	if !ok {
		return serviceinventory.StatusData{}, errors.New("checks: unexpected service status result")
	}
	return data, nil
}

func (c *ProductionCollector) Posture(ctx context.Context) (securityposture.Data, error) {
	// Product names are never needed by a check and never read.
	out, err := c.posture.Execute(ctx, json.RawMessage(`{"include_product_names":false}`))
	if err != nil {
		return securityposture.Data{}, err
	}
	data, ok := out.(securityposture.Data)
	if !ok {
		return securityposture.Data{}, errors.New("checks: unexpected posture result")
	}
	return data, nil
}

const (
	collectorPageLimit = 500
	maxCollectorPages  = 40
)

// pageParams builds one collector page request. Halving the limit
// is the adapter's answer to the collector's wholesale output cap.
func pageParams(base map[string]any, limit int, cursor string) json.RawMessage {
	params := make(map[string]any, len(base)+2)
	for k, v := range base {
		params[k] = v
	}
	params["limit"] = limit
	if cursor != "" {
		params["cursor"] = cursor
	}
	raw, _ := json.Marshal(params)
	return raw
}

func outputTooLarge(err error) bool {
	return err != nil && rejection.CodeOf(err) == rejection.CodeOutputTooLarge
}

func (c *ProductionCollector) Updates(ctx context.Context, category string) ([]updatespending.Item, bool, error) {
	base := map[string]any{"category": category, "include_titles": false}
	for limit := collectorPageLimit; limit >= 25; limit /= 2 {
		items, truncated, err := c.updatesPages(ctx, base, limit)
		if outputTooLarge(err) {
			continue
		}
		return items, truncated, err
	}
	return nil, false, rejection.New(rejection.CodeOutputTooLarge, "command output exceeds the local limit")
}

func (c *ProductionCollector) updatesPages(ctx context.Context, base map[string]any, limit int) ([]updatespending.Item, bool, error) {
	var all []updatespending.Item
	cursor := ""
	truncated := false
	for page := 0; page < maxCollectorPages; page++ {
		out, err := c.updates.Execute(ctx, pageParams(base, limit, cursor))
		if err != nil {
			return nil, false, err
		}
		data, ok := out.(updatespending.Data)
		if !ok {
			return nil, false, errors.New("checks: unexpected updates result")
		}
		if data.Items == nil {
			return nil, truncatedIn(data.Envelope, "items"), errors.New("checks: updates source unavailable")
		}
		all = append(all, data.Items...)
		if !data.Page.Truncated {
			return all, truncated, nil
		}
		truncated = true
		if data.Page.NextCursor == nil {
			return all, true, nil
		}
		cursor = *data.Page.NextCursor
	}
	return all, true, nil
}

func (c *ProductionCollector) Certificates(ctx context.Context, store string, expiringDays *int64) ([]certificatesinventory.Item, bool, error) {
	base := map[string]any{"store": store}
	if expiringDays != nil {
		base["expiring_within_days"] = *expiringDays
	}
	for limit := collectorPageLimit; limit >= 25; limit /= 2 {
		items, truncated, err := c.certificatesPages(ctx, base, limit)
		if outputTooLarge(err) {
			continue
		}
		return items, truncated, err
	}
	return nil, false, rejection.New(rejection.CodeOutputTooLarge, "command output exceeds the local limit")
}

func (c *ProductionCollector) certificatesPages(ctx context.Context, base map[string]any, limit int) ([]certificatesinventory.Item, bool, error) {
	var all []certificatesinventory.Item
	cursor := ""
	truncated := false
	for page := 0; page < maxCollectorPages; page++ {
		out, err := c.certificates.Execute(ctx, pageParams(base, limit, cursor))
		if err != nil {
			return nil, false, err
		}
		data, ok := out.(certificatesinventory.Data)
		if !ok {
			return nil, false, errors.New("checks: unexpected certificates result")
		}
		if data.Items == nil {
			return nil, truncatedIn(data.Envelope, "items"), errors.New("checks: certificates source unavailable")
		}
		all = append(all, data.Items...)
		if !data.Page.Truncated {
			return all, truncated, nil
		}
		truncated = true
		if data.Page.NextCursor == nil {
			return all, true, nil
		}
		cursor = *data.Page.NextCursor
	}
	return all, true, nil
}
