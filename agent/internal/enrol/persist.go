package enrol

import "github.com/k9fr4n/sealrun/agent/internal/rejection"

// persistAndFinish is completed by the persistence step; until
// then a validated response still cannot be persisted.
func persistAndFinish(opts Options, in exchangeInput, validated validatedResponse) Result {
	return in.finishFailure(failedFailure(rejection.CodeEnrolmentRejected, msgPersistFailed))
}
