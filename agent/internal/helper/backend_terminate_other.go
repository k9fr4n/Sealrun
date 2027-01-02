//go:build !linux && !windows

package helper

// newTerminateDriver fails closed on unsupported platforms:
// production_other fails closed at config load and no
// terminate backend is installed there, so
// terminate_process stays unavailable (Available false).
func newTerminateDriver() terminateDriver { return nil }
