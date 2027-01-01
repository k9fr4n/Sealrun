// Package storagevolumes implements the native storage.volumes command:
// a bounded list of volume capacities. No file names, no traversal, no
// mounting, no device path, label, serial or UUID. Both platform
// enumerations carry no build tag so both CI systems test them; the
// per-OS files only wire the native calls.
package storagevolumes

import (
	"bytes"
	"cmp"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"io"
	"math/bits"
	"slices"
	"strings"
	"sync"
	"time"
	"unicode"
	"unicode/utf8"

	"github.com/sealrun/sealrun-agent/agent/internal/catalogue"
	"github.com/sealrun/sealrun-agent/agent/internal/datacontract"
	"github.com/sealrun/sealrun-agent/agent/internal/rejection"
)

const (
	schemaVersion  = 1
	maxVolumes     = 256
	maxMountPoint  = 1024
	maxFilesystem  = 64
	identityDomain = "sealrun-volume-v1"
	// callTimeout bounds one capacity call, so a stale volume does not
	// consume the budget of the others.
	callTimeout = 2 * time.Second
	// collectionMargin is kept free to return the result before the
	// job deadline.
	collectionMargin = 500 * time.Millisecond
)

// Volume kinds.
const (
	kindLocal     = "local"
	kindNetwork   = "network"
	kindRemovable = "removable"
	kindUnknown   = "unknown"
)

// Data is the storage.volumes result.
type Data struct {
	datacontract.Envelope
	Volumes []Volume `json:"volumes"`
}

// Volume is one item. Field order is the pinned JSON order.
type Volume struct {
	ID         string  `json:"volume_id"`
	MountPoint *string `json:"mount_point"`
	Filesystem *string `json:"filesystem"`
	TotalBytes *uint64 `json:"total_bytes"`
	UsedBytes  *uint64 `json:"used_bytes"`
	FreeBytes  *uint64 `json:"free_bytes"`
	ReadOnly   *bool   `json:"read_only"`
	Kind       string  `json:"kind"`
}

type options struct {
	mountPaths, network, removable bool
}

func (o options) includes(kind string) bool {
	switch kind {
	case kindNetwork:
		return o.network
	case kindRemovable:
		return o.removable
	}
	return true
}

type capacity struct {
	total, used, free uint64
	reason            datacontract.Reason
}

// found is one enumerated volume before rendering. An empty reason on a
// nil field means the field is withheld on purpose.
type found struct {
	identity         string
	mountPoint       string
	filesystem       string
	filesystemReason datacontract.Reason
	readOnly         bool
	readOnlyReason   datacontract.Reason
	kind             string
	capacity         capacity
}

// enumerator is the platform listing. An error means the primary source
// failed; partial reports the aggregate problems of the list itself.
type enumerator func(context.Context, options, *bounded) (volumes []found, partial []datacontract.Reason, err error)

// Command is the storage.volumes implementation.
type Command struct {
	platform  string
	enumerate enumerator
	calls     *bounded
	now       func() time.Time
}

// New returns the command wired for the host platform.
func New() *Command {
	platform, enumerate := hostEnumerator()
	return newCommand(platform, enumerate)
}

func newCommand(platform string, enumerate enumerator) *Command {
	return &Command{platform: platform, enumerate: enumerate, calls: newBounded(callTimeout), now: time.Now}
}

// ID returns the command identifier.
func (c *Command) ID() string { return catalogue.StorageVolumesCommandID }

func parseParams(raw json.RawMessage) (options, error) {
	params := struct {
		MountPaths bool `json:"include_mount_paths"`
		Network    bool `json:"include_network_volumes"`
		Removable  bool `json:"include_removable_volumes"`
	}{}
	invalid := rejection.New(rejection.CodeParametersInvalid, "parameters do not match the declared schema")
	decoder := json.NewDecoder(bytes.NewReader(raw))
	decoder.DisallowUnknownFields()
	if err := decoder.Decode(&params); err != nil {
		return options{}, invalid
	}
	if _, err := decoder.Token(); err != io.EOF {
		return options{}, invalid
	}
	return options{mountPaths: params.MountPaths, network: params.Network, removable: params.Removable}, nil
}

// Execute lists the volumes. A volume that cannot answer keeps its item
// with null fields.
func (c *Command) Execute(ctx context.Context, raw json.RawMessage) (any, error) {
	opts, err := parseParams(raw)
	if err != nil {
		return nil, err
	}
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	failed := rejection.New(rejection.CodeExecutionFailed, "command execution failed")
	if c.enumerate == nil {
		return nil, failed
	}
	collectCtx := ctx
	if deadline, ok := ctx.Deadline(); ok {
		var cancel context.CancelFunc
		collectCtx, cancel = context.WithDeadline(ctx, deadline.Add(-collectionMargin))
		defer cancel()
	}
	volumes, partial, err := c.enumerate(collectCtx, opts, c.calls)
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	if err != nil {
		return nil, failed
	}
	return c.render(opts, volumes, partial), nil
}

func volumeID(platform, identity string) string {
	sum := sha256.Sum256([]byte(identityDomain + "\x00" + platform + "\x00" + identity))
	return hex.EncodeToString(sum[:16])
}

func validText(s string, max int) bool {
	return s != "" && utf8.ValidString(s) && utf8.RuneCountInString(s) <= max &&
		strings.IndexFunc(s, unicode.IsControl) < 0
}

// render sorts by volume_id, keeps the first 256 and reports every
// missing field of the kept items.
func (c *Command) render(opts options, volumes []found, partial []datacontract.Reason) Data {
	type identified struct {
		id string
		found
	}
	list := make([]identified, 0, len(volumes))
	for _, v := range volumes {
		list = append(list, identified{volumeID(c.platform, v.identity), v})
	}
	slices.SortFunc(list, func(a, b identified) int { return cmp.Compare(a.id, b.id) })
	list = slices.CompactFunc(list, func(a, b identified) bool { return a.id == b.id })

	var unavailable []datacontract.Unavailable
	for _, reason := range partial {
		unavailable = append(unavailable, datacontract.Unavailable{Field: "volumes", Reason: reason})
	}
	if len(list) > maxVolumes {
		list = list[:maxVolumes]
		unavailable = append(unavailable, datacontract.Unavailable{Field: "volumes", Reason: datacontract.ReasonTruncated})
	}
	out := make([]Volume, 0, len(list))
	for _, v := range list {
		lack := func(field string, reason datacontract.Reason) {
			unavailable = append(unavailable, datacontract.Unavailable{Field: "volumes." + v.id + "." + field, Reason: reason})
		}
		item := Volume{ID: v.id, Kind: v.kind}
		if opts.mountPaths {
			if validText(v.mountPoint, maxMountPoint) {
				item.MountPoint = &v.mountPoint
			} else {
				lack("mount_point", datacontract.ReasonInvalidSourceData)
			}
		}
		switch filesystem := strings.ToLower(v.filesystem); {
		case v.filesystemReason != "":
			lack("filesystem", v.filesystemReason)
		case validText(filesystem, maxFilesystem):
			item.Filesystem = &filesystem
		default:
			lack("filesystem", datacontract.ReasonInvalidSourceData)
		}
		if v.readOnlyReason != "" {
			lack("read_only", v.readOnlyReason)
		} else {
			item.ReadOnly = &v.readOnly
		}
		if v.capacity.reason != "" {
			for _, field := range []string{"total_bytes", "used_bytes", "free_bytes"} {
				lack(field, v.capacity.reason)
			}
		} else {
			item.TotalBytes, item.UsedBytes, item.FreeBytes = &v.capacity.total, &v.capacity.used, &v.capacity.free
		}
		out = append(out, item)
	}
	return Data{Envelope: datacontract.NewEnvelope(schemaVersion, c.now(), unavailable), Volumes: out}
}

// capacityOf applies the invariants to block counts: free is what an
// unprivileged caller may use, used is everything that is not free.
func capacityOf(unit, total, totalFree, callerFree uint64) capacity {
	invalid := capacity{reason: datacontract.ReasonInvalidSourceData}
	if totalFree > total || callerFree > total {
		return invalid
	}
	high, totalBytes := bits.Mul64(total, unit)
	if high != 0 {
		return invalid
	}
	return capacity{total: totalBytes, used: (total - totalFree) * unit, free: callerFree * unit}
}

// bounded runs blocking OS calls that cannot be interrupted. A call
// still pending is not started again, so a stale mount holds one
// thread at most.
type bounded struct {
	mu      sync.Mutex
	pending map[string]bool
	timeout time.Duration
}

func newBounded(timeout time.Duration) *bounded {
	return &bounded{pending: map[string]bool{}, timeout: timeout}
}

func (b *bounded) capacity(ctx context.Context, key string, call func() capacity) capacity {
	late := capacity{reason: datacontract.ReasonTimeout}
	if ctx.Err() != nil {
		return late
	}
	b.mu.Lock()
	busy := b.pending[key]
	b.pending[key] = true
	b.mu.Unlock()
	if busy {
		return late
	}
	result := make(chan capacity, 1)
	go func() {
		defer func() {
			if recover() != nil {
				result <- capacity{reason: datacontract.ReasonSourceUnavailable}
			}
			b.mu.Lock()
			delete(b.pending, key)
			b.mu.Unlock()
		}()
		result <- call()
	}()
	timer := time.NewTimer(b.timeout)
	defer timer.Stop()
	select {
	case c := <-result:
		return c
	case <-timer.C:
	case <-ctx.Done():
	}
	return late
}
