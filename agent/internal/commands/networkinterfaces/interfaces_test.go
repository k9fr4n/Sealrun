package networkinterfaces

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io/fs"
	"net"
	"net/netip"
	"os"
	"reflect"
	"runtime"
	"strings"
	"syscall"
	"testing"
	"time"

	"github.com/sealrun/sealrun-agent/agent/internal/datacontract"
	"github.com/sealrun/sealrun-agent/agent/internal/rejection"
)

// --- conformance vectors (Linux fixtures) ---

type vectorInterface struct {
	Name       string   `json:"name"`
	Index      int      `json:"index"`
	MTU        int      `json:"mtu"`
	MAC        string   `json:"mac"`
	Flags      []string `json:"flags"`
	Addrs      []string `json:"addrs"`
	AddrsError bool     `json:"addrs_error"`
}

type linuxVectorFixture struct {
	Interfaces  []vectorInterface `json:"interfaces"`
	Sys         map[string]string `json:"sys"`
	SysBySuffix map[string]string `json:"sys_by_suffix"`
	SysErrors   map[string]string `json:"sys_errors"`
	SysExists   []string          `json:"sys_exists"`
	Route       string            `json:"route"`
	Route6      string            `json:"route6"`
	Resolv      string            `json:"resolv"`
	RouteError  string            `json:"route_error"`
	Route6Error string            `json:"route6_error"`
	ResolvError string            `json:"resolv_error"`
}

func fixtureError(kind string) error {
	switch kind {
	case "not_exist":
		return fmt.Errorf("fixture: %w", fs.ErrNotExist)
	case "denied":
		return fmt.Errorf("fixture: %w", syscall.EACCES)
	}
	return errors.New("fixture: unreadable")
}

func (f linuxVectorFixture) api() linuxAPI {
	byName := map[string]vectorInterface{}
	for _, iface := range f.Interfaces {
		byName[iface.Name] = iface
	}
	flagBits := map[string]net.Flags{
		"up": net.FlagUp, "loopback": net.FlagLoopback, "multicast": net.FlagMulticast,
		"broadcast": net.FlagBroadcast, "pointopoint": net.FlagPointToPoint,
	}
	exists := map[string]bool{}
	for _, path := range f.SysExists {
		exists[path] = true
	}
	file := func(content, errKind string) func() ([]byte, error) {
		return func() ([]byte, error) {
			if errKind != "" {
				return nil, fixtureError(errKind)
			}
			return []byte(content), nil
		}
	}
	return linuxAPI{
		interfaces: func() ([]net.Interface, error) {
			out := make([]net.Interface, 0, len(f.Interfaces))
			for _, e := range f.Interfaces {
				var flags net.Flags
				for _, name := range e.Flags {
					flags |= flagBits[name]
				}
				var mac net.HardwareAddr
				if e.MAC != "" {
					for _, part := range strings.Split(e.MAC, ":") {
						var b byte
						if _, err := fmt.Sscanf(part, "%02x", &b); err == nil {
							mac = append(mac, b)
						}
					}
				}
				out = append(out, net.Interface{Name: e.Name, Index: e.Index, MTU: e.MTU, HardwareAddr: mac, Flags: flags})
			}
			return out, nil
		},
		addrs: func(iface net.Interface) ([]net.Addr, error) {
			e := byName[iface.Name]
			if e.AddrsError {
				return nil, errors.New("fixture: address error")
			}
			out := make([]net.Addr, 0, len(e.Addrs))
			for _, text := range e.Addrs {
				prefix, err := netip.ParsePrefix(text)
				if err != nil {
					return nil, err
				}
				addr := prefix.Addr()
				out = append(out, &net.IPNet{
					IP:   net.IP(addr.AsSlice()),
					Mask: net.CIDRMask(prefix.Bits(), addr.BitLen()),
				})
			}
			return out, nil
		},
		readSys: func(path string) ([]byte, error) {
			if kind, ok := f.SysErrors[path]; ok {
				return nil, fixtureError(kind)
			}
			if value, ok := f.Sys[path]; ok {
				return []byte(value), nil
			}
			if strings.HasPrefix(path, sysClassNetPath) {
				rest := strings.TrimPrefix(path, sysClassNetPath)
				if at := strings.Index(rest, "/"); at >= 0 {
					if value, ok := f.SysBySuffix[rest[at+1:]]; ok {
						return []byte(value), nil
					}
				}
			}
			return nil, errors.New("fixture: no such sysfs entry")
		},
		sysExists:  func(path string) bool { return exists[path] },
		readRoute:  file(f.Route, f.RouteError),
		readRoute6: file(f.Route6, f.Route6Error),
		readResolv: file(f.Resolv, f.ResolvError),
	}
}

func fixedCommand(platform string, enumerate enumerator) *Command {
	c := &Command{platform: platform, enumerate: enumerate, now: func() time.Time {
		return time.Date(2026, 12, 30, 9, 0, 0, 0, time.UTC)
	}}
	return c
}

func executeData(t *testing.T, c *Command, params string) Data {
	t.Helper()
	data, err := c.Execute(context.Background(), json.RawMessage(params))
	if err != nil {
		t.Fatal(err)
	}
	return data.(Data)
}

func TestVectors(t *testing.T) {
	raw, err := os.ReadFile("../../../../spec/contracts/interfaces-vectors.json")
	if err != nil {
		t.Fatal(err)
	}
	var file struct {
		Vectors []struct {
			Name   string             `json:"name"`
			Params json.RawMessage    `json:"params"`
			Linux  linuxVectorFixture `json:"linux"`
			Data   map[string]any     `json:"data"`
		} `json:"vectors"`
	}
	if err := json.Unmarshal(raw, &file); err != nil || len(file.Vectors) == 0 {
		t.Fatalf("vectors: %v", err)
	}
	for _, v := range file.Vectors {
		t.Run(v.Name, func(t *testing.T) {
			c := fixedCommand("linux", linuxEnumerator(v.Linux.api()))
			encoded, err := json.Marshal(executeData(t, c, string(v.Params)))
			if err != nil {
				t.Fatal(err)
			}
			var got map[string]any
			if err := json.Unmarshal(encoded, &got); err != nil {
				t.Fatal(err)
			}
			if !reflect.DeepEqual(got, v.Data) {
				t.Errorf("data = %s\nwant %v", encoded, v.Data)
			}
			if len(encoded) > outputCapBytes {
				t.Errorf("serialised data = %d bytes, over the registry cap", len(encoded))
			}
		})
	}
}

// --- parameters ---

func TestParameters(t *testing.T) {
	var got options
	c := fixedCommand("linux", func(_ context.Context, opts options) ([]found, []datacontract.Reason, error) {
		got = opts
		return nil, nil, nil
	})
	for raw, want := range map[string]options{
		`{}`:                             {macAddress: false, ipData: true},
		`{"include_mac_address":true}`:   {macAddress: true, ipData: true},
		`{"include_ip_addresses":false}`: {macAddress: false, ipData: false},
		`{"include_mac_address":false,"include_ip_addresses":true}`: {macAddress: false, ipData: true},
	} {
		if _, err := c.Execute(context.Background(), json.RawMessage(raw)); err != nil {
			t.Errorf("%s: %v", raw, err)
			continue
		}
		if got != want {
			t.Errorf("%s: opts = %+v, want %+v", raw, got, want)
		}
	}
	for _, raw := range []string{
		`{"target_host":"192.0.2.1"}`,
		`{"interface_name":"eth0"}`,
		`{"family":"ipv6"}`,
		`{"include_mac_address":"true"}`,
		`{"include_mac_address":1}`,
		`{"include_mac_address":null}`,
		`{"include_ip_addresses":0}`,
		`[1]`,
		``,
		`{} {}`,
	} {
		_, err := c.Execute(context.Background(), json.RawMessage(raw))
		if rejection.CodeOf(err) != rejection.CodeParametersInvalid {
			t.Errorf("%q: err = %v, want parameters_invalid", raw, err)
		}
	}
}

// --- rendering rules driven by raw found items ---

func foundCommand(list []found) *Command {
	return fixedCommand("linux", func(context.Context, options) ([]found, []datacontract.Reason, error) {
		return list, nil, nil
	})
}

func baseFound(name string, index int) found {
	return found{
		identity: fmt.Sprintf("%s\x00%d", name, index),
		name:     name, kind: kindEthernet, state: stateUp,
		mac: []byte{0xaa, 0xbb, 0xcc, 0xdd, 0xee, 0xff},
		mtu: 1500, rx: 1, tx: 2,
	}
}

func TestAddressCanonicalisation(t *testing.T) {
	f := baseFound("eth0", 2)
	mapped, _ := netip.ParseAddr("::ffff:192.0.2.1")
	zoned, _ := netip.ParseAddr("fe80::1%eth0")
	f.addresses = []foundAddress{
		{addr: zoned, prefix: 64, prefixKnown: true},
		{addr: mapped, prefix: 120, prefixKnown: true},
		{addr: netip.MustParseAddr("192.0.2.20"), prefix: 24, prefixKnown: true},
		{addr: netip.MustParseAddr("192.0.2.20"), prefix: 24, prefixKnown: true},
		{addr: netip.MustParseAddr("192.0.2.20"), prefix: 25, prefixKnown: true},
		{addr: netip.MustParseAddr("10.0.0.1"), prefix: 8},
	}
	data := executeData(t, foundCommand([]found{f}), `{"include_mac_address":false,"include_ip_addresses":true}`)
	want := []Address{
		{Family: "ipv4", Address: "192.0.2.20", PrefixLength: 24},
		{Family: "ipv4", Address: "192.0.2.20", PrefixLength: 25},
		{Family: "ipv6", Address: "::ffff:192.0.2.1", PrefixLength: 120},
		{Family: "ipv6", Address: "fe80::1", PrefixLength: 64},
	}
	if !reflect.DeepEqual(data.Interfaces[0].Addresses, want) {
		t.Errorf("addresses = %+v, want %+v", data.Interfaces[0].Addresses, want)
	}
	id := data.Interfaces[0].ID
	foundEntry := false
	for _, u := range data.Unavailable {
		if u.Field == "interfaces."+id+".addresses" && u.Reason == datacontract.ReasonSourceUnavailable {
			foundEntry = true
		}
	}
	if !foundEntry || !data.Partial {
		t.Errorf("unavailable = %+v, want an addresses source_unavailable entry and partial", data.Unavailable)
	}
}

func TestMACRendering(t *testing.T) {
	cases := []struct {
		name       string
		mac        []byte
		malformed  bool
		want       *string
		wantReason datacontract.Reason
	}{
		{"six bytes", []byte{0xaa, 0xbb, 0xcc, 0xdd, 0xee, 0xff}, false, strptr("aa:bb:cc:dd:ee:ff"), ""},
		{"eight bytes", []byte{1, 2, 3, 4, 5, 6, 7, 8}, false, strptr("01:02:03:04:05:06:07:08"), ""},
		{"absent", nil, false, nil, datacontract.ReasonNotSupported},
		{"all zero", []byte{0, 0, 0, 0, 0, 0}, false, nil, datacontract.ReasonNotSupported},
		{"four bytes", []byte{1, 2, 3, 4}, false, nil, datacontract.ReasonInvalidSourceData},
		{"flagged malformed", []byte{1, 2, 3, 4, 5, 6}, true, nil, datacontract.ReasonInvalidSourceData},
	}
	for _, tc := range cases {
		f := baseFound("eth0", 2)
		f.mac, f.macMalformed = tc.mac, tc.malformed
		data := executeData(t, foundCommand([]found{f}), `{"include_mac_address":true,"include_ip_addresses":true}`)
		got := data.Interfaces[0]
		if !reflect.DeepEqual(got.MACAddress, tc.want) {
			t.Errorf("%s: mac = %v, want %v", tc.name, got.MACAddress, tc.want)
		}
		var reason datacontract.Reason
		for _, u := range data.Unavailable {
			if strings.HasSuffix(u.Field, ".mac_address") {
				reason = u.Reason
			}
		}
		if reason != tc.wantReason {
			t.Errorf("%s: mac reason = %q, want %q", tc.name, reason, tc.wantReason)
		}
		// Withheld by parameter: null and no entry.
		data = executeData(t, foundCommand([]found{f}), `{"include_mac_address":false,"include_ip_addresses":true}`)
		if data.Interfaces[0].MACAddress != nil || len(data.Unavailable) != 0 {
			t.Errorf("%s withheld: mac = %v unavailable = %+v", tc.name, data.Interfaces[0].MACAddress, data.Unavailable)
		}
	}
}

func strptr(s string) *string { return &s }

func TestGatewayAndDNSCaps(t *testing.T) {
	f := baseFound("eth0", 2)
	for i := 0; i < 17; i++ {
		f.gateways = append(f.gateways, netip.MustParseAddr(fmt.Sprintf("192.0.2.%d", 250-i)))
		f.dns = append(f.dns, netip.MustParseAddr(fmt.Sprintf("10.0.0.%d", i+1)))
	}
	// A duplicate and an invalid entry ride along.
	f.gateways = append(f.gateways, f.gateways[0], netip.Addr{})
	data := executeData(t, foundCommand([]found{f}), `{}`)
	item := data.Interfaces[0]
	if len(item.GatewayAddresses) != 16 || item.GatewayAddresses[0] != "192.0.2.234" || item.GatewayAddresses[15] != "192.0.2.249" {
		t.Errorf("gateways = %v", item.GatewayAddresses)
	}
	if len(item.DNSServers) != 16 || item.DNSServers[0] != "10.0.0.1" || item.DNSServers[15] != "10.0.0.16" {
		t.Errorf("dns = %v", item.DNSServers)
	}
	id := item.ID
	has := func(field string, reason datacontract.Reason) bool {
		for _, u := range data.Unavailable {
			if u.Field == "interfaces."+id+"."+field && u.Reason == reason {
				return true
			}
		}
		return false
	}
	if !has("gateway_addresses", datacontract.ReasonTruncated) {
		t.Errorf("gateway truncated entry missing: %+v", data.Unavailable)
	}
	if !has("dns_servers", datacontract.ReasonTruncated) {
		t.Errorf("dns truncated entry missing: %+v", data.Unavailable)
	}
}

func TestNameLengthAndControlsOmitted(t *testing.T) {
	good := baseFound("eth0", 2)
	long := baseFound(strings.Repeat("a", 129), 3)
	del := baseFound("bad\x7fname", 4)
	edge := baseFound(strings.Repeat("b", 128), 5)
	data := executeData(t, foundCommand([]found{good, long, del, edge}), `{}`)
	if len(data.Interfaces) != 2 {
		t.Fatalf("interfaces = %d, want 2 (good and 128-char edge)", len(data.Interfaces))
	}
	if !data.Partial {
		t.Error("partial = false, want true")
	}
}

func TestOutputTooLargeBackstop(t *testing.T) {
	var list []found
	for i := 0; i < maxInterfaces; i++ {
		f := baseFound(fmt.Sprintf("eth%d", i), i+2)
		for j := 0; j < maxAddresses; j++ {
			f.addresses = append(f.addresses, foundAddress{
				addr:   netip.MustParseAddr(fmt.Sprintf("2001:db8:ffff:ffff:ffff:ffff:ffff:%04x", j)),
				prefix: 64, prefixKnown: true,
			})
		}
		for j := 0; j < maxGateways; j++ {
			f.gateways = append(f.gateways, netip.MustParseAddr(fmt.Sprintf("fe80::ffff:%04x", j)))
			f.dns = append(f.dns, netip.MustParseAddr(fmt.Sprintf("fe80::eeee:%04x", j)))
		}
		list = append(list, f)
	}
	_, err := foundCommand(list).Execute(context.Background(), json.RawMessage(`{"include_mac_address":true,"include_ip_addresses":true}`))
	if rejection.CodeOf(err) != rejection.CodeOutputTooLarge {
		t.Errorf("err = %v, want output_too_large", err)
	}
}

func TestInterfaceIDDerivation(t *testing.T) {
	a := interfaceID("linux", "eth0\x002")
	b := interfaceID("linux", "eth0\x003")
	c := interfaceID("windows", "eth0\x002")
	if len(a) != 32 || a == b || a == c {
		t.Errorf("ids: %q %q %q", a, b, c)
	}
	for _, r := range a {
		if !(r >= '0' && r <= '9' || r >= 'a' && r <= 'f') {
			t.Errorf("id %q is not lowercase hex", a)
			break
		}
	}
}

// --- Linux parsers and classification ---

func TestParseRouteV4(t *testing.T) {
	data := "Iface\tDestination\tGateway\n" +
		"eth0\t00000000\t010200C0\t0003\n" +
		"eth0\t000200C0\t00000000\t0001\n" +
		"eth1\t00000000\tZZZZZZZZ\t0003\n" +
		"lo\t00000000\t00000000\t0001\n" +
		"short\n"
	got, reasons := parseRouteV4([]byte(data))
	if fmt.Sprint(got["eth0"]) != "[192.0.2.1]" || len(got["eth1"]) != 0 || len(got["lo"]) != 0 {
		t.Errorf("gateways = %v", got)
	}
	if len(reasons) != 1 || reasons[0] != datacontract.ReasonInvalidSourceData {
		t.Errorf("reasons = %v, want one invalid_source_data", reasons)
	}
}

func TestParseRouteV6(t *testing.T) {
	data := "Destination PrefixLen Src SrcPrefix NextHop Metric RefCnt Use Flags Iface\n" +
		"00000000000000000000000000000000 00 0 0 fe800000000000000000000000000001 400 3 0 3 eth0\n" +
		"00000000000000000000000000000000 00 0 0 00000000000000000000000000000000 400 3 0 3 eth1\n" +
		"20010db8000000000000000000000000 20 0 0 00000000000000000000000000000001 400 3 0 3 eth0\n"
	got, reasons := parseRouteV6([]byte(data))
	if fmt.Sprint(got["eth0"]) != "[fe80::1]" || len(got["eth1"]) != 0 || len(reasons) != 0 {
		t.Errorf("gateways = %v reasons = %v", got, reasons)
	}
}

func TestParseResolvConf(t *testing.T) {
	got, reasons := parseResolvConf([]byte(
		"# comment\nsearch example.com ; trailing\nnameserver 192.0.2.53 # primary\nnameserver fe80::1%eth0\nnameserver bogus\nnameserver 127.0.0.53\n"))
	if fmt.Sprint(got) != "[192.0.2.53 127.0.0.53]" {
		t.Errorf("dns = %v", got)
	}
	if len(reasons) != 1 || reasons[0] != datacontract.ReasonInvalidSourceData {
		t.Errorf("reasons = %v", reasons)
	}
}

func TestValidSysName(t *testing.T) {
	for name, want := range map[string]bool{
		"eth0": true, "eth0.100": true, "wlan0": true, "veth-a_b": true,
		"": false, ".": false, "..": false, "a..b": false, "../etc": false,
		"a/b": false, `a\b`: false, "a\x01b": false, strings.Repeat("a", 129): false,
		strings.Repeat("a", 128): true,
	} {
		if got := validSysName(name); got != want {
			t.Errorf("validSysName(%q) = %v, want %v", name, got, want)
		}
	}
}

func linuxClassifyAPI(sys map[string]string, exists []string, errs map[string]error) linuxAPI {
	existsSet := map[string]bool{}
	for _, p := range exists {
		existsSet[p] = true
	}
	return linuxAPI{
		readSys: func(path string) ([]byte, error) {
			if err, ok := errs[path]; ok {
				return nil, err
			}
			value, ok := sys[path]
			if !ok {
				return nil, fs.ErrNotExist
			}
			return []byte(value), nil
		},
		sysExists: func(path string) bool { return existsSet[path] },
	}
}

func TestLinuxKindPrecedence(t *testing.T) {
	api := linuxClassifyAPI(nil, []string{
		"/sys/class/net/wlan0/wireless", "/sys/devices/virtual/net/wlan0",
		"/sys/devices/virtual/net/eth0.100",
	}, nil)
	cases := []struct {
		iface net.Interface
		want  string
	}{
		{net.Interface{Name: "lo", Flags: net.FlagLoopback, HardwareAddr: net.HardwareAddr{0, 0}}, kindLoopback},
		{net.Interface{Name: "wlan0", HardwareAddr: make(net.HardwareAddr, 6)}, kindWiFi},
		{net.Interface{Name: "eth0.100", HardwareAddr: make(net.HardwareAddr, 6)}, kindVirtual},
		{net.Interface{Name: "eth0", HardwareAddr: make(net.HardwareAddr, 6)}, kindEthernet},
		{net.Interface{Name: "tun0"}, kindUnknown},
		{net.Interface{Name: "bad/name", HardwareAddr: make(net.HardwareAddr, 6)}, kindEthernet},
	}
	for _, tc := range cases {
		if got := classifyLinuxKind(api, tc.iface, validSysName(tc.iface.Name)); got != tc.want {
			t.Errorf("%s kind = %q, want %q", tc.iface.Name, got, tc.want)
		}
	}
}

func TestLinuxStateMapping(t *testing.T) {
	for value, want := range map[string]string{
		"up\n": stateUp, "down\n": stateDown, "lowerlayerdown\n": stateDown,
		"notpresent\n": stateDown, "dormant\n": stateUnknown, "testing\n": stateUnknown,
		"unknown\n": stateUnknown, "weird\n": stateUnknown,
	} {
		api := linuxClassifyAPI(map[string]string{"/sys/class/net/eth0/operstate": value}, nil, nil)
		iface := net.Interface{Name: "eth0", Flags: net.FlagUp}
		if got := classifyLinuxState(api, iface, true); got != want {
			t.Errorf("operstate %q = %q, want %q", value, got, want)
		}
	}
	// Absent sysfs falls back to flags; unreadable is unknown.
	absent := linuxClassifyAPI(nil, nil, nil)
	if got := classifyLinuxState(absent, net.Interface{Name: "eth0", Flags: net.FlagUp}, true); got != stateUp {
		t.Errorf("absent sysfs, up flag = %q, want up", got)
	}
	if got := classifyLinuxState(absent, net.Interface{Name: "eth0"}, true); got != stateDown {
		t.Errorf("absent sysfs, no flag = %q, want down", got)
	}
	broken := linuxClassifyAPI(nil, nil, map[string]error{
		"/sys/class/net/eth0/operstate": syscall.EACCES,
	})
	if got := classifyLinuxState(broken, net.Interface{Name: "eth0", Flags: net.FlagUp}, true); got != stateUnknown {
		t.Errorf("unreadable sysfs = %q, want unknown", got)
	}
	// An invalid name never reaches sysfs at all.
	guard := linuxClassifyAPI(nil, nil, nil)
	called := false
	guard.readSys = func(string) ([]byte, error) { called = true; return nil, nil }
	_ = classifyLinuxState(guard, net.Interface{Name: "../eth0"}, validSysName("../eth0"))
	if called {
		t.Error("readSys called for an invalid interface name")
	}
}

func TestLinuxCounterPermission(t *testing.T) {
	api := linuxVectorFixture{
		Interfaces: []vectorInterface{{Name: "eth0", Index: 2, MTU: 1500, MAC: "aa:bb:cc:dd:ee:ff", Flags: []string{"up"}, Addrs: []string{"192.0.2.10/24"}}},
		Sys: map[string]string{
			"/sys/class/net/eth0/operstate":           "up\n",
			"/sys/class/net/eth0/statistics/tx_bytes": "9\n",
		},
		SysErrors: map[string]string{"/sys/class/net/eth0/statistics/rx_bytes": "denied"},
	}
	data := executeData(t, fixedCommand("linux", linuxEnumerator(api.api())), `{}`)
	id := data.Interfaces[0].ID
	for _, u := range data.Unavailable {
		if u.Field == "interfaces."+id+".rx_bytes" && u.Reason == datacontract.ReasonPermissionDenied {
			return
		}
	}
	t.Errorf("unavailable = %+v, want rx permission_denied", data.Unavailable)
}

// --- forbidden Windows APIs and shell imports stay unreferenced ---

func TestForbiddenAPIsUnreferenced(t *testing.T) {
	_, thisFile, _, ok := runtime.Caller(0)
	if !ok {
		t.Fatal("runtime.Caller failed")
	}
	dir := thisFile[:strings.LastIndex(thisFile, "/")]
	// Built by concatenation so this test file does not itself
	// contain the forbidden names.
	forbidden := []string{
		"GetIpNet" + "Table", "GetIpForward" + "Table", "GetTcp" + "Table",
		"GetUdp" + "Table", "Wlan" + "OpenHandle", "Wlan" + "EnumInterfaces",
		"GetAdapters" + "Info", "os/" + "exec",
	}
	entries, err := os.ReadDir(dir)
	if err != nil {
		t.Fatal(err)
	}
	checked := 0
	for _, entry := range entries {
		name := entry.Name()
		if !strings.HasSuffix(name, ".go") || strings.HasSuffix(name, "_test.go") {
			continue
		}
		raw, err := os.ReadFile(dir + "/" + name)
		if err != nil {
			t.Fatal(err)
		}
		checked++
		for _, needle := range forbidden {
			if strings.Contains(string(raw), needle) {
				t.Errorf("%s references forbidden API %q", name, needle)
			}
		}
	}
	if checked == 0 {
		t.Fatal("no package files checked")
	}
}

func FuzzParseRoutes(f *testing.F) {
	f.Add("Iface\tDestination\tGateway\neth0\t00000000\t010200C0\t0003\n")
	f.Add("00000000000000000000000000000000 00 0 0 fe800000000000000000000000000001 400 3 0 3 eth0\n")
	f.Fuzz(func(t *testing.T, data string) {
		parseRouteV4([]byte(data))
		parseRouteV6([]byte(data))
	})
}

func FuzzParseResolvConf(f *testing.F) {
	f.Add("nameserver 192.0.2.53\nsearch example.com\n")
	f.Add("")
	f.Fuzz(func(t *testing.T, data string) {
		addrs, _ := parseResolvConf([]byte(data))
		for _, addr := range addrs {
			if !addr.IsValid() || addr.Zone() != "" {
				t.Fatalf("emitted unfit resolver %v", addr)
			}
		}
	})
}

func FuzzParseAdapters(f *testing.F) {
	f.Add([]byte{0, 0, 0, 0})
	f.Add([]byte{248, 1, 0, 0})
	f.Fuzz(func(t *testing.T, data []byte) {
		found, _ := parseAdapters(data, bufferBase(data), nil)
		renderFound(t, found)
	})
}

// renderFound runs the raw items through the shared render in
// both parameter modes; it must never panic.
func renderFound(t *testing.T, list []found) {
	t.Helper()
	c := fixedCommand("linux", func(context.Context, options) ([]found, []datacontract.Reason, error) {
		return list, nil, nil
	})
	for _, params := range []string{`{}`, `{"include_mac_address":true,"include_ip_addresses":false}`} {
		data, err := c.Execute(context.Background(), json.RawMessage(params))
		if err != nil {
			continue // output_too_large and friends are fine here
		}
		rendered := data.(Data)
		if rendered.Partial != (len(rendered.Unavailable) > 0) {
			t.Fatalf("partial inconsistent: %+v", rendered)
		}
	}
}

func TestMACWithheldNeverLeaksCanary(t *testing.T) {
	f := baseFound("eth0", 2)
	f.mac = []byte{0xde, 0xad, 0xbe, 0xef, 0x00, 0x01}
	data := executeData(t, foundCommand([]found{f}), `{"include_mac_address":false,"include_ip_addresses":true}`)
	raw, _ := json.Marshal(data)
	if strings.Contains(string(raw), "de:ad:be:ef:00:01") {
		t.Error("withheld MAC canary leaked into the serialised result")
	}
	if data.Interfaces[0].MACAddress != nil {
		t.Errorf("mac_address populated while not requested: %+v", data.Interfaces[0])
	}
}
