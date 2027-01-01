package networkinterfaces

import (
	"context"
	"encoding/binary"
	"errors"
	"fmt"
	"net/netip"
	"testing"
	"unicode/utf16"
	"unsafe"

	"github.com/sealrun/sealrun-agent/agent/internal/datacontract"
)

func bufferBase(buf []byte) uintptr {
	if len(buf) == 0 {
		return 0
	}
	return uintptr(unsafe.Pointer(&buf[0]))
}

type synthAddr struct {
	addr   netip.Addr
	prefix int
}

type synthAdapter struct {
	guid     string
	friendly string
}

// badFriendly replaces the friendly name units with a lone
// surrogate when set.
func buildSynthetic(corrupt int, tweak byte) ([]byte, uintptr) {
	buf := make([]byte, 16384)
	base := bufferBase(buf)
	cursor := 0
	alloc := func(n int) int {
		off := cursor
		cursor += (n + 7) &^ 7
		return off
	}
	put32 := func(off int, v uint32) { binary.LittleEndian.PutUint32(buf[off:], v) }
	put64 := func(off int, v uint64) { binary.LittleEndian.PutUint64(buf[off:], v) }
	puts := func(off int, b []byte) { copy(buf[off:], b) }
	sockaddr := func(addr netip.Addr) int {
		off := alloc(32)
		if addr.Is4() {
			put32(off, afInet)
			raw := addr.As4()
			copy(buf[off+4:], raw[:])
			return off
		}
		put32(off, afInet6)
		raw := addr.As16()
		copy(buf[off+8:], raw[:])
		return off
	}
	adapters := []synthAdapter{
		{guid: "{12345678-1234-1234-1234-1234567890AB}", friendly: "Ethernet 7"},
		{guid: "{ABCDEF00-0000-0000-0000-000000000001}", friendly: "Loopback Pseudo-Interface 1"},
	}
	var nodeOffs []int
	for ai, ad := range adapters {
		off := alloc(448)
		nodeOffs = append(nodeOffs, off)
		guidOff := alloc(len(ad.guid) + 1)
		puts(guidOff, append([]byte(ad.guid), 0))
		units := utf16.Encode([]rune(ad.friendly))
		units = append(units, 0)
		friendlyOff := alloc(2 * len(units))
		for i, u := range units {
			binary.LittleEndian.PutUint16(buf[friendlyOff+2*i:], u)
		}
		if corrupt == 4 && ai == 0 {
			binary.LittleEndian.PutUint16(buf[friendlyOff:], 0xD800)
		}
		unicastSpecs := []synthAddr{
			{addr: netip.MustParseAddr("192.0.2.10"), prefix: 24},
			{addr: netip.MustParseAddr("2001:db8::10"), prefix: 64},
		}
		if ai == 1 {
			unicastSpecs = []synthAddr{{addr: netip.MustParseAddr("127.0.0.1"), prefix: 8}}
		}
		unicastHead := 0
		{
			heads := 0
			prev := 0
			for i, spec := range unicastSpecs {
				sockOff := sockaddr(spec.addr)
				noff := alloc(64)
				if i == 0 {
					heads = noff
				}
				length := uint32(64)
				if corrupt == 2 && ai == 0 && i == 0 {
					length = 10
				}
				put32(noff+subLength, length)
				put64(noff+subSockaddr, uint64(base)+uint64(sockOff))
				sockLen := uint32(28)
				if spec.addr.Is4() {
					sockLen = 16
				}
				put32(noff+subSockLen, sockLen)
				prefix := spec.prefix
				if corrupt == 7 {
					prefix = 255
				}
				buf[noff+unicastPrefx] = byte(prefix)
				if prev != 0 {
					put64(prev+subNext, uint64(base)+uint64(noff))
				}
				prev = noff
			}
			unicastHead = heads
		}
		gwHead := 0
		if ai == 0 {
			sockOff := sockaddr(netip.MustParseAddr("192.0.2.1"))
			noff := alloc(32)
			gwHead = noff
			put32(noff+subLength, 32)
			put64(noff+subSockaddr, uint64(base)+uint64(sockOff))
			put32(noff+subSockLen, 16)
		}
		dnsHead := 0
		{
			sockOff := sockaddr(netip.MustParseAddr("192.0.2.53"))
			noff := alloc(32)
			dnsHead = noff
			put32(noff+subLength, 32)
			put64(noff+subSockaddr, uint64(base)+uint64(sockOff))
			put32(noff+subSockLen, 16)
		}
		// Adapter node fields.
		put32(off+adapterLength, 440)
		put64(off+adapterName, uint64(base)+uint64(guidOff))
		put64(off+adapterFriendly, uint64(base)+uint64(friendlyOff))
		put64(off+adapterUnicast, uint64(base)+uint64(unicastHead))
		if unicastHead == 0 {
			put64(off+adapterUnicast, 0)
		}
		if gwHead != 0 {
			put64(off+adapterGateway, uint64(base)+uint64(gwHead))
		}
		put64(off+adapterDNS, uint64(base)+uint64(dnsHead))
		if ai == 0 {
			ifType := uint32(ifTypeWiFi)
			if corrupt == 8 {
				ifType = uint32(999)
			}
			put32(off+adapterIfType, ifType)
			put32(off+adapterOper, operUp)
			put32(off+adapterMTU, 1500)
			put64(off+adapterLUID, 0xAABB)
			mac := []byte{0x00, 0x15, 0x5d, 0x01, 0x02, 0x03}
			copy(buf[off+adapterPhysical:], mac)
			put32(off+adapterPhysLen, 6)
			if corrupt == 6 {
				put32(off+adapterPhysLen, 12)
			}
		} else {
			put32(off+adapterIfType, ifTypeLoopback)
			put32(off+adapterOper, operUp)
			put32(off+adapterMTU, 4294967295)
			put64(off+adapterLUID, 0xCCDD)
			put32(off+adapterPhysLen, 0)
		}
	}
	// Link the adapter nodes.
	for i, off := range nodeOffs {
		if corrupt == 5 && i == len(nodeOffs)-1 {
			put64(off+adapterNext, uint64(base)+uint64(off))
			continue
		}
		if i+1 < len(nodeOffs) {
			if corrupt == 3 && i == 0 {
				put64(off+adapterNext, uint64(base)+999999)
				continue
			}
			put64(off+adapterNext, uint64(base)+uint64(nodeOffs[i+1]))
		}
	}
	if corrupt == 1 {
		put32(nodeOffs[0]+adapterLength, 999999)
	}
	return buf, base
}

func synthCounters(luid uint64) (uint64, uint64, bool) {
	if luid == 0xAABB {
		return 111, 222, true
	}
	return 0, 0, false
}

func TestSyntheticAdapters(t *testing.T) {
	buf, base := buildSynthetic(0, 0)
	out, partial := parseAdapters(buf, base, synthCounters)
	if len(partial) != 0 {
		t.Fatalf("partial = %v", partial)
	}
	if len(out) != 2 {
		t.Fatalf("found = %d, want 2", len(out))
	}
	first := out[0]
	if first.identityBroken || first.identity != "{12345678-1234-1234-1234-1234567890AB}" {
		t.Errorf("identity = %q broken=%v", first.identity, first.identityBroken)
	}
	if first.name != "Ethernet 7" || first.kind != kindWiFi || first.state != stateUp {
		t.Errorf("first = name %q kind %q state %q", first.name, first.kind, first.state)
	}
	if fmt.Sprint(first.mac) != "[0 21 93 1 2 3]" {
		t.Errorf("mac = %v", first.mac)
	}
	if first.mtu != 1500 || first.rx != 111 || first.tx != 222 || first.rxReason != "" {
		t.Errorf("mtu/counters = %d %d/%v %d/%v", first.mtu, first.rx, first.rxReason, first.tx, first.txReason)
	}
	if len(first.addresses) != 2 || first.addresses[0].prefix != 24 || !first.addresses[0].prefixKnown {
		t.Errorf("addresses = %+v", first.addresses)
	}
	if len(first.gateways) != 1 || first.gateways[0].String() != "192.0.2.1" {
		t.Errorf("gateways = %v", first.gateways)
	}
	if len(first.dns) != 1 || first.dns[0].String() != "192.0.2.53" {
		t.Errorf("dns = %v", first.dns)
	}
	second := out[1]
	if second.kind != kindLoopback || len(second.mac) != 0 {
		t.Errorf("second kind %q mac %v", second.kind, second.mac)
	}
	// Windows MTU max uint32 renders invalid_source_data downstream.
	if second.mtu != int(^uint32(0)) {
		t.Errorf("second mtu = %d", second.mtu)
	}
}

func TestSyntheticAdaptersCorrupt(t *testing.T) {
	cases := []struct {
		name       string
		corrupt    int
		wantFound  int
		wantReason bool
		check      func(t *testing.T, out []found)
	}{
		{"node length oversized", 1, 0, true, nil},
		{"unicast length corrupt", 2, 2, false, func(t *testing.T, out []found) {
			if out[0].addressesNote != datacontract.ReasonInvalidSourceData || len(out[0].addresses) != 0 {
				t.Errorf("addresses note = %v addrs = %+v", out[0].addressesNote, out[0].addresses)
			}
			if len(out[0].gateways) != 1 {
				t.Errorf("gateways lost: %v", out[0].gateways)
			}
		}},
		{"next pointer outside", 3, 1, true, nil},
		{"unpaired surrogate name", 4, 2, false, func(t *testing.T, out []found) {
			if out[0].name != "" {
				t.Errorf("name = %q, want empty (render omits)", out[0].name)
			}
		}},
		{"physical length oversized", 6, 2, false, func(t *testing.T, out []found) {
			if !out[0].macMalformed {
				t.Error("macMalformed = false")
			}
		}},
		{"sentinel prefix", 7, 2, false, func(t *testing.T, out []found) {
			if out[0].addresses[0].prefixKnown {
				t.Error("sentinel prefix 255 marked known")
			}
		}},
		{"unknown iftype", 8, 2, false, func(t *testing.T, out []found) {
			if out[0].kind != kindUnknown {
				t.Errorf("kind = %q", out[0].kind)
			}
		}},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			buf, base := buildSynthetic(tc.corrupt, 0)
			out, partial := parseAdapters(buf, base, synthCounters)
			if len(out) != tc.wantFound {
				t.Errorf("found = %d, want %d (%+v)", len(out), tc.wantFound, partial)
			}
			if tc.wantReason && len(partial) == 0 {
				t.Error("partial empty, want aggregate invalid_source_data")
			}
			if tc.check != nil && len(out) > 0 {
				tc.check(t, out)
			}
			renderFound(t, out)
		})
	}
	// A self-referencing Next terminates at the walk cap.
	buf, base := buildSynthetic(5, 0)
	out, partial := parseAdapters(buf, base, synthCounters)
	if len(out) != maxAdaptersWalk || len(partial) == 0 {
		t.Errorf("self-cycle: found = %d partial = %v, want cap + aggregate", len(out), partial)
	}
}

func TestSyntheticAdaptersTruncatedBuffer(t *testing.T) {
	buf, base := buildSynthetic(0, 0)
	for _, cut := range []int{0, 4, 100, 231, 500} {
		out, partial := parseAdapters(buf[:cut], base, synthCounters)
		_ = out
		_ = partial
	}
	out, partial := parseAdapters(buf[:100], base, synthCounters)
	if len(out) != 0 || len(partial) != 1 {
		t.Errorf("truncated: found = %d partial = %v", len(out), partial)
	}
}

func FuzzAdaptersStructured(f *testing.F) {
	f.Add([]byte{0})
	f.Add([]byte{1})
	f.Add([]byte{2})
	f.Add([]byte{6})
	f.Fuzz(func(t *testing.T, data []byte) {
		mode := 0
		var tweak byte
		if len(data) > 0 {
			mode = int(data[0]) % 9
		}
		if len(data) > 1 {
			tweak = data[1]
		}
		buf, base := buildSynthetic(mode, tweak)
		found, _ := parseAdapters(buf, base, synthCounters)
		if len(found) > maxAdaptersWalk {
			t.Fatalf("found = %d above walk cap", len(found))
		}
		renderFound(t, found)
	})
}

func TestWindowsEnumeratorSeam(t *testing.T) {
	buf, _ := buildSynthetic(0, 0)
	api := windowsAPI{
		adapters: func() ([]byte, error) { return buf, nil },
		counters: synthCounters,
	}
	out, partial, err := windowsEnumerator(api)(context.Background(), options{})
	if err != nil || len(out) != 2 || len(partial) != 0 {
		t.Errorf("out = %d partial = %v err = %v", len(out), partial, err)
	}
	broken := windowsAPI{
		adapters: func() ([]byte, error) { return nil, errors.New("fixture failure") },
		counters: synthCounters,
	}
	if _, _, err := windowsEnumerator(broken)(context.Background(), options{}); !errors.Is(err, errAdapters) {
		t.Errorf("err = %v, want errAdapters (whole-command failure)", err)
	}
	empty := windowsAPI{
		adapters: func() ([]byte, error) { return []byte{}, nil },
	}
	out, partial, err = windowsEnumerator(empty)(context.Background(), options{})
	if err != nil || len(out) != 0 || len(partial) != 0 {
		t.Errorf("empty buffer: out = %d partial = %v err = %v", len(out), partial, err)
	}
}

func TestWindowsKindStateMapping(t *testing.T) {
	for ifType, want := range map[uint32]string{
		ifTypeLoopback: kindLoopback, ifTypeWiFi: kindWiFi, ifTypeEthernet: kindEthernet,
		ifTypeTunnel: kindVirtual, ifTypePPP: kindVirtual, ifTypeWWANPP: kindVirtual,
		ifTypeWWANPP2: kindVirtual, ifTypeWiMAX: kindVirtual, ifTypeIEEE1394: kindVirtual,
		1: kindUnknown, 9: kindUnknown, 999: kindUnknown,
	} {
		if got := windowsKind(ifType); got != want {
			t.Errorf("iftype %d = %q, want %q", ifType, got, want)
		}
	}
	for oper, want := range map[uint32]string{
		operUp: stateUp, operDown: stateDown, operNotPresent: stateDown, operLowerDown: stateDown,
		operDormant: stateUnknown, operTesting: stateUnknown, operUnknown: stateUnknown, 99: stateUnknown,
	} {
		if got := windowsState(oper); got != want {
			t.Errorf("oper %d = %q, want %q", oper, got, want)
		}
	}
}
