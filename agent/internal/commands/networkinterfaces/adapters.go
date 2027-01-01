// Windows enumeration from GetAdaptersAddresses. The OS buffer
// is untrusted input: every pointer and length is bounds-checked
// against the buffer before it is followed, list walks are
// capped, and a corrupt node degrades its own list instead of
// failing the command. This logic carries no build tag so the
// synthetic-buffer fixtures run on every CI host; the native
// call lives in host_windows.go. Field offsets are the amd64 and
// arm64 layouts of the Vista-and-later structures (both are
// LP64 with 8-byte pointers); the windows test file asserts them
// against Go mirror structs.
package networkinterfaces

import (
	"context"
	"encoding/binary"
	"errors"
	"net/netip"
	"unicode/utf8"
	"unsafe"

	"github.com/sealrun/sealrun-agent/agent/internal/datacontract"
)

// Offsets within IP_ADAPTER_ADDRESSES (LH, 64-bit).
const (
	adapterLength    = 0
	adapterNext      = 8
	adapterName      = 16
	adapterUnicast   = 24
	adapterDNS       = 48
	adapterFriendly  = 72
	adapterPhysical  = 80
	adapterPhysLen   = 88
	adapterMTU       = 96
	adapterIfType    = 100
	adapterOper      = 104
	adapterGateway   = 208
	adapterLUID      = 224
	adapterNodeMin   = 232 // through the LUID field
	maxAdapterBuffer = 1 << 20
	maxAdaptersWalk  = 1024
	maxSublistWalk   = 1024
	maxAdapterName   = 512 // bytes scanned for a NUL
	maxFriendlyUnits = 512 // UTF-16 units scanned for a NUL
)

// Offsets within the address-list nodes, which share their head:
// Length, Reserved/Flags, Next, then the SOCKET_ADDRESS.
const (
	subLength    = 0
	subNext      = 8
	subSockaddr  = 16
	subSockLen   = 24
	subNodeMin   = 28
	unicastNode  = 57 // through OnLinkPrefixLength
	unicastPrefx = 56
)

// IANA ifTypes and IF_OPER_STATUS values (ipifcons.h / ifdef.h).
const (
	ifTypeEthernet = 6
	ifTypePPP      = 23
	ifTypeLoopback = 24
	ifTypeIEEE1394 = 144
	ifTypeTunnel   = 131
	ifTypeWiFi     = 71
	ifTypeWiMAX    = 237
	ifTypeWWANPP   = 243
	ifTypeWWANPP2  = 244
	operUp         = 1
	operDown       = 2
	operTesting    = 3
	operUnknown    = 4
	operDormant    = 5
	operNotPresent = 6
	operLowerDown  = 7
	afInet         = 2
	afInet6        = 23
	sockaddrInLen  = 16
	sockaddrIn6Len = 28
)

var errAdapters = errors.New("adapter enumeration unavailable")

// windowsAPI is the native seam. adapters returns the raw OS
// buffer; counters reads one interface by LUID and reports false
// when the call fails.
type windowsAPI struct {
	adapters func() ([]byte, error)
	counters func(luid uint64) (rx, tx uint64, ok bool)
}

func windowsEnumerator(api windowsAPI) enumerator {
	return func(ctx context.Context, opts options) ([]found, []datacontract.Reason, error) {
		if err := ctx.Err(); err != nil {
			return nil, nil, err
		}
		buffer, err := api.adapters()
		if err != nil {
			return nil, nil, errAdapters
		}
		var base uintptr
		if len(buffer) > 0 {
			base = uintptr(unsafe.Pointer(&buffer[0]))
		}
		list, partial := parseAdapters(buffer, base, api.counters)
		return list, partial, nil
	}
}

// walker resolves OS-buffer pointers against the buffer bounds.
type walker struct {
	buf  []byte
	base uintptr
}

func (w *walker) offset(p uintptr) (int, bool) {
	if p < w.base {
		return 0, false
	}
	off := int(p - w.base)
	if off < 0 || off >= len(w.buf) || off%8 != 0 {
		return 0, false
	}
	return off, true
}

func (w *walker) u32(off int) uint32 {
	return binary.LittleEndian.Uint32(w.buf[off:])
}

func (w *walker) u64(off int) uint64 {
	return binary.LittleEndian.Uint64(w.buf[off:])
}

func (w *walker) ptr(off int) uintptr {
	return uintptr(w.u64(off))
}

// parseAdapters walks the adapter list. A corrupt node stops
// the walk with one aggregate entry; the adapters collected so
// far are kept.
func parseAdapters(buf []byte, base uintptr, counters func(uint64) (uint64, uint64, bool)) ([]found, []datacontract.Reason) {
	if len(buf) == 0 {
		return nil, nil // known-none (the host maps ERROR_NO_DATA here)
	}
	w := &walker{buf: buf, base: base}
	var out []found
	var partial []datacontract.Reason
	off := 0
	for count := 0; ; count++ {
		if count >= maxAdaptersWalk {
			partial = append(partial, datacontract.ReasonInvalidSourceData)
			break
		}
		f, next, hasNext, ok := w.parseAdapter(off, counters)
		if !ok {
			partial = append(partial, datacontract.ReasonInvalidSourceData)
			break
		}
		out = append(out, f)
		if !hasNext {
			break
		}
		nextOff, resolved := w.offset(next)
		if !resolved {
			partial = append(partial, datacontract.ReasonInvalidSourceData)
			break
		}
		off = nextOff
	}
	return out, partial
}

// parseAdapter reads one adapter node; ok is false when the node
// itself is out of bounds or too short for the pinned fields.
func (w *walker) parseAdapter(off int, counters func(uint64) (uint64, uint64, bool)) (f found, next uintptr, hasNext, ok bool) {
	if off < 0 || off+adapterNodeMin > len(w.buf) {
		return f, 0, false, false
	}
	length := int(w.u32(off + adapterLength))
	if length < adapterNodeMin || off+length > len(w.buf) {
		return f, 0, false, false
	}
	f.identity, f.identityBroken = w.adapterName(off)
	f.name = w.friendlyName(off)
	f.kind = windowsKind(w.u32(off + adapterIfType))
	f.state = windowsState(w.u32(off + adapterOper))
	switch physLen := w.u32(off + adapterPhysLen); {
	case physLen == 0:
		// No hardware address reported.
	case physLen <= 8:
		f.mac = append([]byte(nil), w.buf[off+adapterPhysical:off+adapterPhysical+int(physLen)]...)
	default:
		f.macMalformed = true
	}
	if mtu := w.u32(off + adapterMTU); mtu == 0 {
		f.mtuReason = datacontract.ReasonNotSupported
	} else {
		f.mtu = int(mtu)
	}
	f.addresses, f.addressesNote = w.unicastList(off)
	f.gateways, f.gatewaysNote = w.addressList(off + adapterGateway)
	f.dns, f.dnsNote = w.addressList(off + adapterDNS)
	f.rxReason, f.txReason = datacontract.ReasonSourceUnavailable, datacontract.ReasonSourceUnavailable
	if luid := w.u64(off + adapterLUID); luid != 0 && counters != nil {
		if rx, tx, callOK := counters(luid); callOK {
			f.rx, f.tx = rx, tx
			f.rxReason, f.txReason = "", ""
		}
	}
	next = w.ptr(off + adapterNext)
	return f, next, next != 0, true
}

// adapterName reads the NUL-terminated ANSI GUID identity.
func (w *walker) adapterName(off int) (string, bool) {
	p := w.ptr(off + adapterName)
	if p == 0 {
		return "", true
	}
	start, resolved := w.offset(p)
	if !resolved {
		return "", true
	}
	end := min(start+maxAdapterName, len(w.buf))
	stop := -1
	for i := start; i < end; i++ {
		if w.buf[i] == 0 {
			stop = i
			break
		}
	}
	if stop < 0 {
		return "", true
	}
	return string(w.buf[start:stop]), false
}

// friendlyName strictly decodes the UTF-16 friendly name. Any
// defect (no pointer, no terminator in bound, unpaired
// surrogate) yields the empty name, which the render omits.
func (w *walker) friendlyName(off int) string {
	p := w.ptr(off + adapterFriendly)
	if p == 0 {
		return ""
	}
	start, resolved := w.offset(p)
	if !resolved {
		return ""
	}
	limit := min(start+2*maxFriendlyUnits, len(w.buf))
	var out []byte
	for i := start; i+2 <= limit; i += 2 {
		unit := binary.LittleEndian.Uint16(w.buf[i:])
		if unit == 0 {
			return string(out)
		}
		switch {
		case unit >= 0xD800 && unit <= 0xDBFF:
			if i+4 > limit {
				return ""
			}
			next := binary.LittleEndian.Uint16(w.buf[i+2:])
			if next < 0xDC00 || next > 0xDFFF {
				return ""
			}
			r := utf8.AppendRune(nil, rune(0x10000+((rune(unit-0xD800)<<10)|rune(next-0xDC00))))
			out = append(out, r...)
			i += 2
		case unit >= 0xDC00 && unit <= 0xDFFF:
			return ""
		default:
			out = utf8.AppendRune(out, rune(unit))
		}
	}
	return ""
}

// sockaddr parses the SOCKET_ADDRESS of one list node.
func (w *walker) sockaddr(nodeOff int) (netip.Addr, bool) {
	p := w.ptr(nodeOff + subSockaddr)
	sockLen := int(int32(w.u32(nodeOff + subSockLen)))
	if p == 0 || sockLen < 8 {
		return netip.Addr{}, false
	}
	off, resolved := w.offset(p)
	if !resolved || off+sockLen > len(w.buf) {
		return netip.Addr{}, false
	}
	switch binary.LittleEndian.Uint16(w.buf[off:]) {
	case afInet:
		if sockLen != sockaddrInLen {
			return netip.Addr{}, false
		}
		var raw [4]byte
		copy(raw[:], w.buf[off+4:off+8])
		return netip.AddrFrom4(raw), true
	case afInet6:
		if sockLen != sockaddrIn6Len {
			return netip.Addr{}, false
		}
		var raw [16]byte
		copy(raw[:], w.buf[off+8:off+24])
		return netip.AddrFrom16(raw), true
	}
	return netip.Addr{}, false
}

// sublistHead resolves the head pointer of a sublist, reporting
// corruption through ok=false (a null head is a known-none list).
func (w *walker) sublistHead(head uintptr) (int, bool, bool) {
	if head == 0 {
		return 0, false, true
	}
	off, resolved := w.offset(head)
	return off, resolved, resolved
}

func (w *walker) unicastList(adapterOff int) ([]foundAddress, datacontract.Reason) {
	off, resolved, ok := w.sublistHead(w.ptr(adapterOff + adapterUnicast))
	if !ok {
		return nil, datacontract.ReasonInvalidSourceData
	}
	if !resolved {
		return nil, ""
	}
	var out []foundAddress
	for count := 0; ; count++ {
		if count >= maxSublistWalk || off+subNodeMin > len(w.buf) {
			return out, datacontract.ReasonInvalidSourceData
		}
		length := int(w.u32(off + subLength))
		if length < unicastNode || off+length > len(w.buf) {
			return out, datacontract.ReasonInvalidSourceData
		}
		addr, addrOK := w.sockaddr(off)
		if !addrOK {
			return out, datacontract.ReasonInvalidSourceData
		}
		prefix := int(w.buf[off+unicastPrefx])
		known := (addr.Is4() && prefix <= 32) || (!addr.Is4() && prefix <= 128)
		out = append(out, foundAddress{addr: addr, prefix: prefix, prefixKnown: known})
		next := w.ptr(off + subNext)
		if next == 0 {
			return out, ""
		}
		nextOff, nextOK := w.offset(next)
		if !nextOK {
			return out, datacontract.ReasonInvalidSourceData
		}
		off = nextOff
	}
}

func (w *walker) addressList(headFieldOff int) ([]netip.Addr, datacontract.Reason) {
	off, resolved, ok := w.sublistHead(w.ptr(headFieldOff))
	if !ok {
		return nil, datacontract.ReasonInvalidSourceData
	}
	if !resolved {
		return nil, ""
	}
	var out []netip.Addr
	for count := 0; ; count++ {
		if count >= maxSublistWalk || off+subNodeMin > len(w.buf) {
			return out, datacontract.ReasonInvalidSourceData
		}
		length := int(w.u32(off + subLength))
		if length < subNodeMin || off+length > len(w.buf) {
			return out, datacontract.ReasonInvalidSourceData
		}
		addr, addrOK := w.sockaddr(off)
		if !addrOK {
			return out, datacontract.ReasonInvalidSourceData
		}
		out = append(out, addr)
		next := w.ptr(off + subNext)
		if next == 0 {
			return out, ""
		}
		nextOff, nextOK := w.offset(next)
		if !nextOK {
			return out, datacontract.ReasonInvalidSourceData
		}
		off = nextOff
	}
}

// windowsKind maps IfType onto the closed kind set. The virtual
// set is exactly the enumerated tunnel-class types here.
func windowsKind(ifType uint32) string {
	switch ifType {
	case ifTypeLoopback:
		return kindLoopback
	case ifTypeWiFi:
		return kindWiFi
	case ifTypeTunnel, ifTypePPP, ifTypeWWANPP, ifTypeWWANPP2, ifTypeWiMAX, ifTypeIEEE1394:
		return kindVirtual
	case ifTypeEthernet:
		return kindEthernet
	}
	return kindUnknown
}

func windowsState(oper uint32) string {
	switch oper {
	case operUp:
		return stateUp
	case operDown, operNotPresent, operLowerDown:
		return stateDown
	}
	return stateUnknown
}
