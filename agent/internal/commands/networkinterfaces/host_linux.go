package networkinterfaces

import (
	"io"
	"net"
	"os"
)

func hostEnumerator() (string, enumerator) {
	return "linux", linuxEnumerator(linuxAPI{
		interfaces: net.Interfaces,
		addrs:      func(iface net.Interface) ([]net.Addr, error) { return iface.Addrs() },
		readSys:    func(path string) ([]byte, error) { return readCapped(path, maxSysTextBytes) },
		sysExists: func(path string) bool {
			_, err := os.Stat(path)
			return err == nil
		},
		readRoute:  func() ([]byte, error) { return readCapped(routePath, maxRouteBytes) },
		readRoute6: func() ([]byte, error) { return readCapped(route6Path, maxRouteBytes) },
		readResolv: func() ([]byte, error) { return readCapped(resolvConfPath, maxResolvBytes) },
	})
}

// readCapped reads at most one byte past the cap, so an oversized
// source is seen as such by the parsers.
func readCapped(path string, max int64) ([]byte, error) {
	file, err := os.Open(path)
	if err != nil {
		return nil, err
	}
	defer file.Close()
	return io.ReadAll(io.LimitReader(file, max+1))
}
