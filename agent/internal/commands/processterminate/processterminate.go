// Package processterminate is the compiled-in registry entry
// for the sensitive process.terminate command (issue #71)
// plus the unprivileged agent-side identity checker the jobs
// pipeline consults at admission.
//
// The registry entry is inert and fails closed: the agent
// process never acts on a process itself. Managed dispatch
// goes only through the step-21 long-operation executor,
// which presents the typed intention to the privileged
// helper, and the standalone runner refuses operation-family
// commands before execution, so Execute is unreachable in
// production wiring.
//
// The checker only reads identity: it re-reads the target
// process natively, compares the full identity tuple, and
// proves the target disjoint from the agent process and its
// ancestors. It never sends any mechanism to any process,
// never reads a command line, owner, path or environment,
// and touches no privileged surface. Where a field cannot be
// read, the classification is mismatch (fail closed), never a
// deferral to the helper.
package processterminate

import (
	"context"
	"encoding/json"
	"os"
	"runtime"
	"time"

	"github.com/sealrun/sealrun-agent/agent/internal/helperipc"
	"github.com/sealrun/sealrun-agent/agent/internal/rejection"
)

// CommandID is the catalogue identifier of this command.
const CommandID = "process.terminate"

// Command is the inert registry entry.
type Command struct{}

// New returns the registry entry.
func New() *Command { return &Command{} }

// ID returns the command identifier.
func (c *Command) ID() string { return CommandID }

// Execute always fails closed.
func (c *Command) Execute(_ context.Context, _ json.RawMessage) (any, error) {
	return nil, rejection.New(rejection.CodeExecutionFailed, "command execution failed")
}

// Classification is the agent identity checker's verdict.
type Classification int

const (
	// ClassificationOK means the identity tuple matched and
	// the target is neither critical nor protected.
	ClassificationOK Classification = iota
	// ClassificationMismatch means the identity could not be
	// proven: absent process, unreadable field, or a tuple
	// component that differs.
	ClassificationMismatch
	// ClassificationCritical means the target is critical or
	// protected (enumerated name, kernel thread, PID 1, or
	// the agent process or one of its ancestors).
	ClassificationCritical
)

// Identity is one native identity re-read of a process. A
// field with its Known flag false was not established by the
// platform reader; callers must not guess it.
type Identity struct {
	Present      bool
	Err          bool
	Zombie       bool
	Name         string
	StartedAt    time.Time
	StartedKnown bool
	SessionID    uint64
	SessionKnown bool
	ParentPID    int64
	KernelThread bool
}

// Source is the platform identity-read seam. Production
// wiring (host_linux.go / host_windows.go) reads exactly the
// pinned native sources; tests inject fakes or a fake root.
type Source interface {
	ReadIdentity(pid int64) Identity
	ParentOf(pid int64) (int64, bool)
}

// Checker verifies a terminate identity tuple against a
// native re-read. The zero value is not usable: NewChecker
// wires the production source, and a nil source fails closed.
type Checker struct {
	Source  Source
	SelfPID int64
	GOOS    string
	Now     func() time.Time
}

// NewChecker returns the production agent checker for the
// running platform: the agent process itself is the root of
// the ancestry walk.
func NewChecker() *Checker {
	return &Checker{
		Source:  newHostSource(),
		SelfPID: int64(os.Getpid()),
		GOOS:    runtime.GOOS,
		Now:     time.Now,
	}
}

// Check classifies params against a fresh native re-read.
// Critical and protected targets classify critical even when
// allowlisted or validly authorised; anything unverifiable
// classifies mismatch.
func (c *Checker) Check(params helperipc.TerminateParams) Classification {
	if c == nil || c.Source == nil {
		return ClassificationMismatch
	}
	if params.PID <= 1 {
		return ClassificationCritical
	}
	goos := c.GOOS
	if goos == "" {
		goos = runtime.GOOS
	}
	// Compiled critical names, judged on the requested name
	// and on the re-read name alike.
	if helperipc.ProcessNameDeniedFor(goos, params.ProcessName) {
		return ClassificationCritical
	}
	identity := c.Source.ReadIdentity(params.PID)
	if identity.Present && helperipc.ProcessNameDeniedFor(goos, identity.Name) {
		return ClassificationCritical
	}
	if identity.KernelThread {
		return ClassificationCritical
	}
	// Ancestry: the target must be proven disjoint from the
	// agent process and every agent ancestor (at most 64
	// steps). A cycle, an unreadable link or an overlong
	// walk fails closed as critical overlap.
	if overlaps, failed := helperipc.AncestorOverlaps(c.Source.ParentOf, c.SelfPID, params.PID); failed || overlaps {
		return ClassificationCritical
	}
	if !identity.Present || identity.Err || identity.Zombie {
		return ClassificationMismatch
	}
	if identity.Name != params.ProcessName {
		return ClassificationMismatch
	}
	if !identity.StartedKnown {
		return ClassificationMismatch
	}
	expected, ok := helperipc.ParseStartedAt(params.StartedAt)
	if !ok || !identity.StartedAt.UTC().Truncate(time.Second).Equal(expected) {
		return ClassificationMismatch
	}
	if params.HasSession {
		if !identity.SessionKnown || identity.SessionID != params.SessionID {
			return ClassificationMismatch
		}
	}
	return ClassificationOK
}
