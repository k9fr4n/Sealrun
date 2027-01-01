package datacontract

import "context"

// outputCapContextKey carries the effective output ceiling
// for one execution. The runner computes the tightest of
// the policy limit, the catalogue declaration and the
// registry cap (min with the managed-mode protocol cap in
// job mode) and attaches it to the execution context so a
// command can budget its result to that ceiling instead of
// only to its registry cap. Commands that do not read it
// are unaffected.
type outputCapContextKey struct{}

// WithOutputCap returns a context carrying the effective
// output ceiling in bytes for the execution. A
// non-positive ceiling carries no value (the command's
// registry fallback applies).
func WithOutputCap(ctx context.Context, capBytes int) context.Context {
	if capBytes <= 0 {
		return ctx
	}
	return context.WithValue(ctx, outputCapContextKey{}, capBytes)
}

// OutputCapFromContext returns the carried effective
// output ceiling, or fallback when the context carries
// none (standalone command tests and direct Execute calls).
func OutputCapFromContext(ctx context.Context, fallback int) int {
	if ctx == nil {
		return fallback
	}
	if capBytes, ok := ctx.Value(outputCapContextKey{}).(int); ok && capBytes > 0 {
		return capBytes
	}
	return fallback
}
