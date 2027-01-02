//go:build !linux && !windows

package helper

import "context"

// updatesNativeSource is the install_updates source
// recorded off Linux/Windows (the driver refuses every
// collection there, so it is never persisted by a real
// registration on those platforms).
const updatesNativeSource = "packagekit"

type unsupportedUpdatesDriver struct{}

func newNativeUpdatesDriver() updatesDriver { return &unsupportedUpdatesDriver{} }

func (d *unsupportedUpdatesDriver) Source() string { return updatesNativeSource }

func (d *unsupportedUpdatesDriver) CollectPending(_ context.Context) ([]updatesNativeItem, bool) {
	return nil, false
}

func (d *unsupportedUpdatesDriver) InstalledEvidence(_ context.Context, _ []updatesNativeItem) (map[string]updatesInstalledEvidence, bool) {
	return nil, false
}

func (d *unsupportedUpdatesDriver) InstallBatch(_ context.Context, _ []updatesNativeItem, _ func(phase string)) (map[string]string, bool, bool) {
	return nil, false, false
}
