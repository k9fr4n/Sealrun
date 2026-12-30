// Package packaging holds no runtime code. Its tests pin the
// Linux packaging sources under packaging/linux (units,
// fragments, polkit rule, and examples) against the merged
// agent, policy, helper, and operator-authorisation
// validators, so an example that no longer parses or a unit
// that drifts from the pinned hardening fails the ordinary
// test suite on every platform.
package packaging
