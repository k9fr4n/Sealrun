//go:build linux

package enrol

import "os"

func syncDirPlatform(dir string) {
	d, err := os.Open(dir)
	if err != nil {
		return
	}
	_ = d.Sync()
	_ = d.Close()
}
