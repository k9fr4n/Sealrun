//go:build !linux

package updatesinstall

import "context"

// packageKitPresent is only consulted on Linux (see
// Checker.packageKitOK): on Windows the snapshot source
// itself is the presence evidence.
func packageKitPresent(_ context.Context) bool { return true }
