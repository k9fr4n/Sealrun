// Package e2e contains black-box end-to-end tests for Sealrun's trust
// chain. TestMain builds the real sealrun binary once and every
// scenario runs that binary as a subprocess against fresh keys,
// catalogues, policies and audit logs generated in temporary
// directories. The package has no exported API; all of its code is
// test code.
package e2e
