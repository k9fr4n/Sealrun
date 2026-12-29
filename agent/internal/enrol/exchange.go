package enrol

import (
	"context"

	"github.com/k9fr4n/sealrun/agent/internal/identity"
	"github.com/k9fr4n/sealrun/agent/internal/rejection"
)

// exchangeInput carries the prepared attempt into the network
// exchange and persistence steps.
type exchangeInput struct {
	stateDir       string
	id             identity.Identity
	token          string
	csrPEM         []byte
	platform       string
	arch           string
	existingExists bool
	sess           *auditSession
	finishFailure  func(failure) Result
}

// runExchangeAndPersist is implemented in the TLS/exchange and
// persistence steps; the skeleton returns a local failure without
// any network attempt.
func runExchangeAndPersist(ctx context.Context, opts Options, in exchangeInput) Result {
	return in.finishFailure(failedFailure(rejection.CodeEnrolmentRejected, msgLocalPrepare))
}
