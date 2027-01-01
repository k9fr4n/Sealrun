package storagevolumes

import (
	"errors"
	"io"
	"os"
	"syscall"

	"github.com/sealrun/sealrun-agent/agent/internal/datacontract"
)

func hostEnumerator() (string, enumerator) {
	return "linux", linuxEnumerator(linuxAPI{
		readMountinfo: func() ([]byte, error) { return readCapped(mountinfoPath, maxMountinfoBytes) },
		readSys:       func(path string) ([]byte, error) { return readCapped(path, 16) },
		statfs:        statfs,
	})
}

func readCapped(path string, max int64) ([]byte, error) {
	file, err := os.Open(path)
	if err != nil {
		return nil, err
	}
	defer file.Close()
	return io.ReadAll(io.LimitReader(file, max+1))
}

func statfs(mountPoint string) capacity {
	var st syscall.Statfs_t
	if err := syscall.Statfs(mountPoint, &st); err != nil {
		switch {
		case errors.Is(err, syscall.EACCES), errors.Is(err, syscall.EPERM):
			return capacity{reason: datacontract.ReasonPermissionDenied}
		case errors.Is(err, syscall.ENOENT):
			return capacity{reason: datacontract.ReasonNotFound}
		}
		return capacity{reason: datacontract.ReasonSourceUnavailable}
	}
	unit := int64(st.Frsize)
	if unit == 0 {
		unit = int64(st.Bsize)
	}
	if unit <= 0 {
		return capacity{reason: datacontract.ReasonInvalidSourceData}
	}
	return capacityOf(uint64(unit), uint64(st.Blocks), uint64(st.Bfree), uint64(st.Bavail))
}
