package networkinterfaces

import (
	"errors"
	"syscall"
	"unsafe"
)

// GetAdaptersAddresses flags: skip anycast and multicast lists,
// include default gateways. Unicast addresses, DNS servers and
// friendly names come back by default.
const (
	gaaSkipAnycast    = 0x0002
	gaaSkipMulticast  = 0x0004
	gaaIncludeGateway = 0x0080
	adapterFlags      = gaaSkipAnycast | gaaSkipMulticast | gaaIncludeGateway
	afUnspec          = 0
	errorBufferBig    = syscall.Errno(111) // ERROR_BUFFER_OVERFLOW
	errorNoData       = syscall.Errno(232) // ERROR_NO_DATA
	initialBuffer     = 32 << 10
	maxSizingTries    = 4
)

var (
	iphlpapi        = syscall.NewLazyDLL("iphlpapi.dll")
	procGetAdapters = iphlpapi.NewProc("GetAdaptersAddresses")
	procGetIfEntry  = iphlpapi.NewProc("GetIfEntry2")
)

func hostEnumerator() (string, enumerator) {
	return "windows", windowsEnumerator(windowsAPI{
		adapters: windowsAdapters,
		counters: windowsCounters,
	})
}

var errAdapterCall = errors.New("adapter call failed")

// windowsAdapters runs the bounded sizing loop: the buffer
// starts at 32 KiB and is resized to the OS-reported need, hard
// capped at 1 MiB. ERROR_NO_DATA is a known-none empty result.
func windowsAdapters() ([]byte, error) {
	if procGetAdapters.Find() != nil {
		return nil, errAdapterCall
	}
	size := initialBuffer
	for try := 0; try < maxSizingTries; try++ {
		buffer := make([]byte, size)
		outLen := uint32(size)
		ret, _, _ := procGetAdapters.Call(
			afUnspec, adapterFlags, 0,
			uintptr(unsafe.Pointer(&buffer[0])),
			uintptr(unsafe.Pointer(&outLen)))
		switch syscall.Errno(ret) {
		case 0:
			if outLen > uint32(size) {
				return nil, errAdapterCall
			}
			return buffer[:outLen], nil
		case errorBufferBig:
			if outLen > maxAdapterBuffer {
				return nil, errAdapterCall
			}
			size = int(outLen)
			if size < 1 {
				return nil, errAdapterCall
			}
		case errorNoData:
			return []byte{}, nil
		default:
			return nil, errAdapterCall
		}
	}
	return nil, errAdapterCall
}

// mibIfRow2 mirrors MIB_IF_ROW2 (netioapi.h, Vista and later).
// Only the LUID key and the two octet counters are read; the
// field order and padding pin InOctets at 1208 and OutOctets at
// 1280 with a total size of 1352 on amd64 and arm64 (asserted in
// the windows tests).
type mibIfRow2 struct {
	InterfaceLUID               uint64
	InterfaceIndex              uint32
	InterfaceGUID               [16]byte
	Alias                       [257]uint16
	Description                 [257]uint16
	PhysicalAddressLength       uint32
	PhysicalAddress             [32]byte
	PermanentPhysicalAddress    [32]byte
	MTU                         uint32
	Type                        uint32
	TunnelType                  uint32
	MediaType                   uint32
	PhysicalMediumType          uint32
	AccessType                  uint32
	DirectionType               uint32
	InterfaceAndOperStatusFlags uint8
	OperStatus                  uint32
	AdminStatus                 uint32
	MediaConnectState           uint32
	NetworkGUID                 [16]byte
	ConnectionType              uint32
	TransmitLinkSpeed           uint64
	ReceiveLinkSpeed            uint64
	InOctets                    uint64
	InUcastPkts                 uint64
	InNUcastPkts                uint64
	InDiscards                  uint64
	InErrors                    uint64
	InUnknownProtos             uint64
	InUcastOctets               uint64
	InMulticastOctets           uint64
	InBroadcastOctets           uint64
	OutOctets                   uint64
	OutUcastPkts                uint64
	OutNUcastPkts               uint64
	OutDiscards                 uint64
	OutErrors                   uint64
	OutUcastOctets              uint64
	OutMulticastOctets          uint64
	OutBroadcastOctets          uint64
	OutQLen                     uint64
}

// windowsCounters reads InOctets/OutOctets for one interface
// LUID. The row is zeroed except the key, so nothing but the
// counters is interpreted.
func windowsCounters(luid uint64) (uint64, uint64, bool) {
	if procGetIfEntry.Find() != nil {
		return 0, 0, false
	}
	var row mibIfRow2
	row.InterfaceLUID = luid
	ret, _, _ := procGetIfEntry.Call(uintptr(unsafe.Pointer(&row)))
	if ret != 0 {
		return 0, 0, false
	}
	return row.InOctets, row.OutOctets, true
}
