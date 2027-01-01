// Package networkinterfaces implements the native network.interfaces
// command: a bounded, read-only view of the machine's own network
// interfaces. No scan, no capture, no ARP or route table, no
// connections, no active DNS, no shell. The rendering of the raw
// enumeration carries no build tag so both CI systems test it; the
// per-OS files only wire the native sources.
package networkinterfaces

import (
	"bytes"
	"cmp"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"io"
	"net/netip"
	"slices"
	"strings"
	"time"
	"unicode"
	"unicode/utf8"

	"github.com/sealrun/sealrun-agent/agent/internal/catalogue"
	"github.com/sealrun/sealrun-agent/agent/internal/datacontract"
	"github.com/sealrun/sealrun-agent/agent/internal/rejection"
)

const (
	schemaVersion  = 1
	maxInterfaces  = 128
	maxAddresses   = 32
	maxGateways    = 16
	maxDNSServers  = 16
	maxNameChars   = 128
	minMTU         = 68
	maxMTU         = 1000000
	outputCapBytes = 65536
	identityDomain = "sealrun-interface-v1"
)

// Kind and state values (closed sets).
const (
	kindEthernet = "ethernet"
	kindWiFi     = "wifi"
	kindLoopback = "loopback"
	kindVirtual  = "virtual"
	kindUnknown  = "unknown"

	stateUp      = "up"
	stateDown    = "down"
	stateUnknown = "unknown"
)

// Data is the network.interfaces result. Field order is the pinned
// JSON order.
type Data struct {
	datacontract.Envelope
	Interfaces []Interface `json:"interfaces"`
}

// Interface is one item. A nil MAC address is withheld or unknown;
// MTU and counters are nil exactly when an unavailable entry says
// why.
type Interface struct {
	ID               string    `json:"interface_id"`
	Name             string    `json:"name"`
	Kind             string    `json:"kind"`
	State            string    `json:"state"`
	MACAddress       *string   `json:"mac_address"`
	Addresses        []Address `json:"addresses"`
	GatewayAddresses []string  `json:"gateway_addresses"`
	DNSServers       []string  `json:"dns_servers"`
	MTU              *int      `json:"mtu"`
	RxBytes          *uint64   `json:"rx_bytes"`
	TxBytes          *uint64   `json:"tx_bytes"`
}

// Address is one unicast address with its prefix length.
type Address struct {
	Family       string `json:"family"`
	Address      string `json:"address"`
	PrefixLength int    `json:"prefix_length"`
}

type options struct {
	macAddress bool
	ipData     bool
}

// foundAddress is one enumerated address before rendering. An
// unknown prefix stays addressable so the render can omit it with
// source_unavailable instead of guessing.
type foundAddress struct {
	addr        netip.Addr
	prefix      int
	prefixKnown bool
}

// found is one enumerated interface before rendering.
type found struct {
	identity       string
	identityBroken bool
	name           string
	kind, state    string
	mac            []byte
	macMalformed   bool
	addresses      []foundAddress
	addressesNote  datacontract.Reason
	gateways       []netip.Addr
	gatewaysNote   datacontract.Reason
	dns            []netip.Addr
	dnsNote        datacontract.Reason
	mtu            int
	mtuReason      datacontract.Reason
	rx, tx         uint64
	rxReason       datacontract.Reason
	txReason       datacontract.Reason
}

// enumerator is the platform listing. An error means the primary
// source failed entirely; partial reports aggregate problems of
// the list itself.
type enumerator func(context.Context, options) ([]found, []datacontract.Reason, error)

// Command is the network.interfaces implementation.
type Command struct {
	platform  string
	enumerate enumerator
	now       func() time.Time
}

// New returns the command wired for the host platform.
func New() *Command {
	platform, enumerate := hostEnumerator()
	return &Command{platform: platform, enumerate: enumerate, now: time.Now}
}

// ID returns the command identifier.
func (c *Command) ID() string { return catalogue.NetworkInterfacesCommandID }

func parseParams(raw json.RawMessage) (options, error) {
	invalid := rejection.New(rejection.CodeParametersInvalid, "parameters do not match the declared schema")
	var fields map[string]json.RawMessage
	decoder := json.NewDecoder(bytes.NewReader(raw))
	if err := decoder.Decode(&fields); err != nil || fields == nil {
		return options{}, invalid
	}
	if _, err := decoder.Token(); err != io.EOF {
		return options{}, invalid
	}
	opts := options{macAddress: false, ipData: true}
	for name, value := range fields {
		var target *bool
		switch name {
		case "include_mac_address":
			target = &opts.macAddress
		case "include_ip_addresses":
			target = &opts.ipData
		default:
			return options{}, invalid
		}
		switch strings.TrimSpace(string(value)) {
		case "true":
			*target = true
		case "false":
			*target = false
		default:
			return options{}, invalid
		}
	}
	return opts, nil
}

// Execute collects the interfaces. A source that fails degrades
// only its own fields, except the primary enumeration, which
// fails the command.
func (c *Command) Execute(ctx context.Context, raw json.RawMessage) (any, error) {
	opts, err := parseParams(raw)
	if err != nil {
		return nil, err
	}
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	failed := rejection.New(rejection.CodeExecutionFailed, "command execution failed")
	if c.enumerate == nil {
		return nil, failed
	}
	list, partial, err := c.enumerate(ctx, opts)
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	if err != nil {
		return nil, failed
	}
	data := c.render(opts, list, partial)
	serialised, err := json.Marshal(data)
	if err != nil {
		return nil, failed
	}
	if len(serialised) > outputCapBytes {
		// The item and field caps bound the result, but cannot
		// guarantee the registry output cap in the abstract
		// worst case; the runner backstops tighter caps. Never
		// truncate JSON silently.
		return nil, rejection.New(rejection.CodeOutputTooLarge, "command output exceeds the local policy limit")
	}
	return data, nil
}

func interfaceID(platform, identity string) string {
	sum := sha256.Sum256([]byte(identityDomain + "\x00" + platform + "\x00" + identity))
	return hex.EncodeToString(sum[:16])
}

func validName(s string) bool {
	return s != "" && utf8.ValidString(s) && utf8.RuneCountInString(s) <= maxNameChars &&
		strings.IndexFunc(s, unicode.IsControl) < 0
}

func closedKind(kind string) string {
	switch kind {
	case kindEthernet, kindWiFi, kindLoopback, kindVirtual:
		return kind
	}
	return kindUnknown
}

func closedState(state string) string {
	switch state {
	case stateUp, stateDown:
		return state
	}
	return stateUnknown
}

// render sorts by interface_id, drops items whose name or stable
// identity cannot be represented, keeps the first 128 and reports
// every missing field of the kept items.
func (c *Command) render(opts options, list []found, partial []datacontract.Reason) Data {
	type identified struct {
		id string
		f  found
	}
	items := make([]identified, 0, len(list))
	for _, f := range list {
		items = append(items, identified{interfaceID(c.platform, f.identity), f})
	}
	slices.SortFunc(items, func(a, b identified) int { return cmp.Compare(a.id, b.id) })
	items = slices.CompactFunc(items, func(a, b identified) bool { return a.id == b.id })

	var unavailable []datacontract.Unavailable
	for _, reason := range partial {
		unavailable = append(unavailable, datacontract.Unavailable{Field: "interfaces", Reason: reason})
	}
	kept := items[:0]
	for _, it := range items {
		if it.f.identityBroken || !validName(it.f.name) {
			unavailable = append(unavailable, datacontract.Unavailable{Field: "interfaces", Reason: datacontract.ReasonInvalidSourceData})
			continue
		}
		kept = append(kept, it)
	}
	items = kept
	if len(items) > maxInterfaces {
		items = items[:maxInterfaces]
		unavailable = append(unavailable, datacontract.Unavailable{Field: "interfaces", Reason: datacontract.ReasonTruncated})
	}
	out := make([]Interface, 0, len(items))
	for _, it := range items {
		lack := func(field string, reason datacontract.Reason) {
			unavailable = append(unavailable, datacontract.Unavailable{Field: "interfaces." + it.id + "." + field, Reason: reason})
		}
		out = append(out, renderItem(opts, it.id, it.f, lack))
	}
	return Data{Envelope: datacontract.NewEnvelope(schemaVersion, c.now(), unavailable), Interfaces: out}
}

func renderItem(opts options, id string, f found, lack func(string, datacontract.Reason)) Interface {
	item := Interface{ID: id, Name: f.name, Kind: closedKind(f.kind), State: closedState(f.state)}
	item.MACAddress = renderMAC(opts, f, lack)
	item.Addresses = renderAddresses(opts, f, lack)
	item.GatewayAddresses = renderIPList(opts, f.gateways, f.gatewaysNote, "gateway_addresses", maxGateways, lack)
	item.DNSServers = renderIPList(opts, f.dns, f.dnsNote, "dns_servers", maxDNSServers, lack)
	switch {
	case f.mtuReason != "":
		lack("mtu", f.mtuReason)
	case f.mtu < minMTU || f.mtu > maxMTU:
		lack("mtu", datacontract.ReasonInvalidSourceData)
	default:
		mtu := f.mtu
		item.MTU = &mtu
	}
	if f.rxReason != "" {
		lack("rx_bytes", f.rxReason)
	} else {
		rx := f.rx
		item.RxBytes = &rx
	}
	if f.txReason != "" {
		lack("tx_bytes", f.txReason)
	} else {
		tx := f.tx
		item.TxBytes = &tx
	}
	return item
}

// renderMAC formats the hardware address. Withheld by parameter
// it is null with no entry; requested but absent or all-zero it
// is not_supported; malformed lengths are invalid_source_data.
func renderMAC(opts options, f found, lack func(string, datacontract.Reason)) *string {
	if !opts.macAddress {
		return nil
	}
	switch {
	case f.macMalformed || (len(f.mac) != 0 && len(f.mac) != 6 && len(f.mac) != 8):
		lack("mac_address", datacontract.ReasonInvalidSourceData)
		return nil
	case len(f.mac) == 0 || allZero(f.mac):
		lack("mac_address", datacontract.ReasonNotSupported)
		return nil
	}
	parts := make([]string, len(f.mac))
	for i, b := range f.mac {
		parts[i] = hex.EncodeToString([]byte{b})
	}
	text := strings.Join(parts, ":")
	return &text
}

func allZero(b []byte) bool {
	for _, v := range b {
		if v != 0 {
			return false
		}
	}
	return true
}

func familyOf(addr netip.Addr) (string, int) {
	if addr.Is4() {
		return "ipv4", 0
	}
	return "ipv6", 1
}

// compareIP orders by family (ipv4 before ipv6), then address
// bytes. An IPv4-mapped IPv6 address keeps its IPv6 family.
func compareIP(a, b netip.Addr) int {
	_, ra := familyOf(a)
	_, rb := familyOf(b)
	if ra != rb {
		return cmp.Compare(ra, rb)
	}
	ab, bb := a.As16(), b.As16()
	return slices.Compare(ab[:], bb[:])
}

func renderAddresses(opts options, f found, lack func(string, datacontract.Reason)) []Address {
	if !opts.ipData {
		return []Address{}
	}
	if f.addressesNote != "" {
		lack("addresses", f.addressesNote)
	}
	out := make([]Address, 0, min(len(f.addresses), maxAddresses))
	for _, fa := range f.addresses {
		if !fa.addr.IsValid() || !fa.prefixKnown {
			lack("addresses", datacontract.ReasonSourceUnavailable)
			continue
		}
		family, _ := familyOf(fa.addr)
		limit := 128
		if family == "ipv4" {
			limit = 32
		}
		if fa.prefix < 0 || fa.prefix > limit {
			lack("addresses", datacontract.ReasonSourceUnavailable)
			continue
		}
		out = append(out, Address{Family: family, Address: fa.addr.WithZone("").String(), PrefixLength: fa.prefix})
	}
	slices.SortFunc(out, func(a, b Address) int {
		ra, rb := 1, 1
		if a.Family == "ipv4" {
			ra = 0
		}
		if b.Family == "ipv4" {
			rb = 0
		}
		if ra != rb {
			return cmp.Compare(ra, rb)
		}
		aa, _ := netip.ParseAddr(a.Address)
		ba, _ := netip.ParseAddr(b.Address)
		if c := compareIP(aa, ba); c != 0 {
			return c
		}
		return cmp.Compare(a.PrefixLength, b.PrefixLength)
	})
	out = slices.Compact(out)
	if len(out) > maxAddresses {
		out = out[:maxAddresses]
		lack("addresses", datacontract.ReasonTruncated)
	}
	return out
}

// renderIPList canonicalises, sorts and caps a gateway or DNS
// list. Parameter-withheld IP data renders empty with no entry.
func renderIPList(opts options, list []netip.Addr, note datacontract.Reason, field string, cap int, lack func(string, datacontract.Reason)) []string {
	if !opts.ipData {
		return []string{}
	}
	if note != "" {
		lack(field, note)
	}
	seen := make(map[netip.Addr]bool, len(list))
	out := make([]netip.Addr, 0, min(len(list), cap))
	for _, addr := range list {
		if !addr.IsValid() {
			lack(field, datacontract.ReasonInvalidSourceData)
			continue
		}
		addr = addr.WithZone("")
		if seen[addr] {
			continue
		}
		seen[addr] = true
		out = append(out, addr)
	}
	slices.SortFunc(out, compareIP)
	if len(out) > cap {
		out = out[:cap]
		lack(field, datacontract.ReasonTruncated)
	}
	texts := make([]string, len(out))
	for i, addr := range out {
		texts[i] = addr.String()
	}
	return texts
}
