// Linux enumeration from net.Interfaces, sysfs, the default
// routes in /proc/net and the system resolver list. All of it is
// local, passive and untrusted input: bounded sizes, strict
// parsers, and interface names validated before any of them is
// used as a path component. Apart from the native calls in
// host_linux.go this file also defines the parsers the fixtures
// and fuzz targets exercise.
package networkinterfaces

import (
	"context"
	"errors"
	"io/fs"
	"net"
	"net/netip"
	"strconv"
	"strings"
	"syscall"
	"unicode"
	"unicode/utf8"

	"github.com/sealrun/sealrun-agent/agent/internal/datacontract"
)

const (
	routePath       = "/proc/net/route"
	route6Path      = "/proc/net/ipv6_route"
	resolvConfPath  = "/etc/resolv.conf"
	sysClassNetPath = "/sys/class/net/"
	sysVirtualNet   = "/sys/devices/virtual/net/"
	maxRouteBytes   = 1 << 20
	maxResolvBytes  = 64 << 10
	maxRouteLines   = 8192
	maxResolvLines  = 1024
	maxSysNameBytes = 128
	maxSysTextBytes = 64
)

// linuxAPI is the native seam.
type linuxAPI struct {
	interfaces func() ([]net.Interface, error)
	addrs      func(net.Interface) ([]net.Addr, error)
	readSys    func(path string) ([]byte, error)
	sysExists  func(path string) bool
	readRoute  func() ([]byte, error)
	readRoute6 func() ([]byte, error)
	readResolv func() ([]byte, error)
}

var errInterfaces = errors.New("interface enumeration unavailable")

// validSysName reports whether an interface name may be used as
// a single sysfs path component: bounded, valid UTF-8, no path
// separators, no parent traversal, no control characters.
func validSysName(name string) bool {
	return len(name) >= 1 && len(name) <= maxSysNameBytes && utf8.ValidString(name) &&
		name != "." && name != ".." && !strings.Contains(name, "..") &&
		!strings.ContainsAny(name, "/\\") &&
		strings.IndexFunc(name, unicode.IsControl) < 0
}

// parseCounter parses a strict unsigned decimal sysfs counter.
func parseCounter(data []byte, err error) (uint64, datacontract.Reason) {
	if err != nil {
		if errors.Is(err, syscall.EACCES) || errors.Is(err, syscall.EPERM) {
			return 0, datacontract.ReasonPermissionDenied
		}
		return 0, datacontract.ReasonSourceUnavailable
	}
	text := strings.TrimSpace(string(data))
	if text == "" || len(text) > 20 {
		return 0, datacontract.ReasonInvalidSourceData
	}
	for i := 0; i < len(text); i++ {
		if text[i] < '0' || text[i] > '9' {
			return 0, datacontract.ReasonInvalidSourceData
		}
	}
	value, convErr := strconv.ParseUint(text, 10, 64)
	if convErr != nil {
		return 0, datacontract.ReasonInvalidSourceData
	}
	return value, ""
}

// classifyLinuxKind applies the pinned precedence: loopback,
// then wifi, then virtual, then ethernet.
func classifyLinuxKind(api linuxAPI, iface net.Interface, sysOK bool) string {
	switch {
	case iface.Flags&net.FlagLoopback != 0:
		return kindLoopback
	case sysOK && (api.sysExists(sysClassNetPath+iface.Name+"/wireless") ||
		api.sysExists(sysClassNetPath+iface.Name+"/phy80211")):
		return kindWiFi
	case sysOK && api.sysExists(sysVirtualNet+iface.Name):
		return kindVirtual
	case len(iface.HardwareAddr) == 6:
		return kindEthernet
	}
	return kindUnknown
}

// classifyLinuxState reads operstate. An absent sysfs entry
// falls back to the interface flags; a present but unreadable
// or unrecognised one is unknown.
func classifyLinuxState(api linuxAPI, iface net.Interface, sysOK bool) string {
	if sysOK {
		data, err := api.readSys(sysClassNetPath + iface.Name + "/operstate")
		if err == nil {
			switch strings.TrimSpace(string(data)) {
			case "up":
				return stateUp
			case "down", "lowerlayerdown", "notpresent":
				return stateDown
			}
			return stateUnknown
		}
		if !errors.Is(err, fs.ErrNotExist) {
			return stateUnknown
		}
	}
	if iface.Flags&net.FlagUp != 0 {
		return stateUp
	}
	return stateDown
}

func parseHex32(text string) (uint32, bool) {
	if len(text) != 8 {
		return 0, false
	}
	v, err := strconv.ParseUint(text, 16, 32)
	if err != nil {
		return 0, false
	}
	return uint32(v), true
}

func parseHex128(text string) (netip.Addr, bool) {
	if len(text) != 32 {
		return netip.Addr{}, false
	}
	var raw [16]byte
	for i := 0; i < 16; i++ {
		v, err := strconv.ParseUint(text[2*i:2*i+2], 16, 8)
		if err != nil {
			return netip.Addr{}, false
		}
		raw[i] = byte(v)
	}
	return netip.AddrFrom16(raw), true
}

// parseRouteV4 reads default gateways from /proc/net/route. Only
// the default destination is read; every other route is ignored
// without being stored.
func parseRouteV4(data []byte) (map[string][]netip.Addr, []datacontract.Reason) {
	out := map[string][]netip.Addr{}
	if len(data) > maxRouteBytes {
		return out, []datacontract.Reason{datacontract.ReasonInvalidSourceData}
	}
	lines := strings.Split(string(data), "\n")
	var reasons []datacontract.Reason
	if len(lines) > maxRouteLines {
		lines = lines[:maxRouteLines]
		reasons = append(reasons, datacontract.ReasonTruncated)
	}
	invalid := false
	for i, line := range lines {
		fields := strings.Fields(line)
		if len(fields) == 0 {
			continue
		}
		if i == 0 && fields[0] == "Iface" {
			continue
		}
		if len(fields) < 3 {
			invalid = true
			continue
		}
		if fields[1] != "00000000" {
			continue
		}
		gateway, ok := parseHex32(fields[2])
		if !ok {
			invalid = true
			continue
		}
		if gateway == 0 {
			continue // on-link default: no gateway address
		}
		addr := netip.AddrFrom4([4]byte{byte(gateway), byte(gateway >> 8), byte(gateway >> 16), byte(gateway >> 24)})
		out[fields[0]] = append(out[fields[0]], addr)
	}
	if invalid {
		reasons = append(reasons, datacontract.ReasonInvalidSourceData)
	}
	return out, reasons
}

// parseRouteV6 reads default gateways from /proc/net/ipv6_route:
// destination ::/0 only, everything else ignored.
func parseRouteV6(data []byte) (map[string][]netip.Addr, []datacontract.Reason) {
	out := map[string][]netip.Addr{}
	if len(data) > maxRouteBytes {
		return out, []datacontract.Reason{datacontract.ReasonInvalidSourceData}
	}
	lines := strings.Split(string(data), "\n")
	var reasons []datacontract.Reason
	if len(lines) > maxRouteLines {
		lines = lines[:maxRouteLines]
		reasons = append(reasons, datacontract.ReasonTruncated)
	}
	invalid := false
	for i, line := range lines {
		fields := strings.Fields(line)
		if len(fields) == 0 {
			continue
		}
		if i == 0 && fields[0] == "Destination" {
			continue
		}
		if len(fields) < 10 {
			invalid = true
			continue
		}
		if fields[0] != "00000000000000000000000000000000" || fields[1] != "00" {
			continue
		}
		gateway, ok := parseHex128(fields[4])
		if !ok {
			invalid = true
			continue
		}
		if gateway.IsUnspecified() {
			continue // on-link default
		}
		out[fields[9]] = append(out[fields[9]], gateway)
	}
	if invalid {
		reasons = append(reasons, datacontract.ReasonInvalidSourceData)
	}
	return out, reasons
}

// parseResolvConf reads nameserver lines only. Search domains
// and every other directive are ignored and never stored.
func parseResolvConf(data []byte) ([]netip.Addr, []datacontract.Reason) {
	if len(data) > maxResolvBytes {
		return nil, []datacontract.Reason{datacontract.ReasonInvalidSourceData}
	}
	lines := strings.Split(string(data), "\n")
	var reasons []datacontract.Reason
	if len(lines) > maxResolvLines {
		lines = lines[:maxResolvLines]
		reasons = append(reasons, datacontract.ReasonTruncated)
	}
	var out []netip.Addr
	malformed := false
	for _, line := range lines {
		for _, marker := range []string{"#", ";"} {
			if at := strings.Index(line, marker); at >= 0 {
				line = line[:at]
			}
		}
		fields := strings.Fields(line)
		if len(fields) < 2 || fields[0] != "nameserver" {
			continue
		}
		addr, err := netip.ParseAddr(fields[1])
		if err != nil || addr.Zone() != "" {
			malformed = true
			continue
		}
		out = append(out, addr)
	}
	if malformed {
		reasons = append(reasons, datacontract.ReasonInvalidSourceData)
	}
	return out, reasons
}

// sourceReason maps a file read error onto an unavailable reason.
func sourceReason(err error) datacontract.Reason {
	if errors.Is(err, syscall.EACCES) || errors.Is(err, syscall.EPERM) {
		return datacontract.ReasonPermissionDenied
	}
	return datacontract.ReasonSourceUnavailable
}

func linuxEnumerator(api linuxAPI) enumerator {
	return func(ctx context.Context, opts options) ([]found, []datacontract.Reason, error) {
		ifaces, err := api.interfaces()
		if err != nil {
			return nil, nil, errInterfaces
		}
		var partial []datacontract.Reason
		gateways := map[string][]netip.Addr{}
		var dnsList []netip.Addr
		if opts.ipData {
			if data, readErr := api.readRoute(); readErr != nil {
				partial = append(partial, sourceReason(readErr))
			} else {
				more, reasons := parseRouteV4(data)
				partial = append(partial, reasons...)
				for name, list := range more {
					gateways[name] = append(gateways[name], list...)
				}
			}
			if data, readErr := api.readRoute6(); readErr != nil {
				partial = append(partial, sourceReason(readErr))
			} else {
				more, reasons := parseRouteV6(data)
				partial = append(partial, reasons...)
				for name, list := range more {
					gateways[name] = append(gateways[name], list...)
				}
			}
			data, readErr := api.readResolv()
			if readErr != nil {
				partial = append(partial, sourceReason(readErr))
			} else {
				var reasons []datacontract.Reason
				dnsList, reasons = parseResolvConf(data)
				partial = append(partial, reasons...)
			}
		}
		out := make([]found, 0, len(ifaces))
		for _, iface := range ifaces {
			if err := ctx.Err(); err != nil {
				return nil, nil, err
			}
			f := found{
				identity: iface.Name + "\x00" + strconv.Itoa(iface.Index),
				name:     iface.Name,
				mac:      append([]byte(nil), iface.HardwareAddr...),
			}
			sysOK := validSysName(iface.Name)
			f.kind = classifyLinuxKind(api, iface, sysOK)
			f.state = classifyLinuxState(api, iface, sysOK)
			if iface.MTU == 0 {
				f.mtuReason = datacontract.ReasonNotSupported
			} else {
				f.mtu = iface.MTU
			}
			if opts.ipData {
				f.gateways = gateways[iface.Name]
				if f.kind != kindLoopback {
					f.dns = dnsList
				}
				addrs, addrErr := api.addrs(iface)
				if addrErr != nil {
					f.addressesNote = datacontract.ReasonSourceUnavailable
				} else {
					for _, addr := range addrs {
						f.addresses = append(f.addresses, linuxAddress(addr, &f.addressesNote))
					}
				}
			}
			if sysOK {
				stats := sysClassNetPath + iface.Name + "/statistics/"
				f.rx, f.rxReason = parseCounter(api.readSys(stats + "rx_bytes"))
				f.tx, f.txReason = parseCounter(api.readSys(stats + "tx_bytes"))
			} else {
				f.rxReason = datacontract.ReasonSourceUnavailable
				f.txReason = datacontract.ReasonSourceUnavailable
			}
			out = append(out, f)
		}
		return out, partial, nil
	}
}

// linuxAddress converts one net.Addr to the raw form. A prefix
// the mask cannot express (including a non-contiguous mask,
// whose Size is zero) stays present but unknown.
func linuxAddress(addr net.Addr, note *datacontract.Reason) foundAddress {
	ipnet, ok := addr.(*net.IPNet)
	if !ok || ipnet.IP == nil {
		*note = datacontract.ReasonInvalidSourceData
		return foundAddress{}
	}
	ones, bits := ipnet.Mask.Size()
	switch bits {
	case 32:
		ip4 := ipnet.IP.To4()
		if ip4 == nil {
			*note = datacontract.ReasonInvalidSourceData
			return foundAddress{}
		}
		var raw [4]byte
		copy(raw[:], ip4)
		return foundAddress{addr: netip.AddrFrom4(raw), prefix: ones, prefixKnown: true}
	case 128:
		ip16 := ipnet.IP.To16()
		if ip16 == nil {
			*note = datacontract.ReasonInvalidSourceData
			return foundAddress{}
		}
		var raw [16]byte
		copy(raw[:], ip16)
		return foundAddress{addr: netip.AddrFrom16(raw), prefix: ones, prefixKnown: true}
	}
	// Mask Size is (0, 0): either a zero mask of unknown width or
	// a non-contiguous mask. Neither guess is emitted; keep the
	// address with an unknown prefix when it parses at all.
	if ip4 := ipnet.IP.To4(); ip4 != nil && len(ipnet.IP) == net.IPv4len {
		var raw [4]byte
		copy(raw[:], ip4)
		return foundAddress{addr: netip.AddrFrom4(raw)}
	}
	if ip16 := ipnet.IP.To16(); ip16 != nil {
		var raw [16]byte
		copy(raw[:], ip16)
		return foundAddress{addr: netip.AddrFrom16(raw)}
	}
	*note = datacontract.ReasonInvalidSourceData
	return foundAddress{}
}
