package securityposture

import (
	"context"
	"errors"
	"io/fs"
	"strings"
	"syscall"
	"testing"
	"time"

	"github.com/sealrun/sealrun-agent/agent/internal/datacontract"
)

type fakeLinuxSource struct {
	files    map[string][]byte
	fileErrs map[string]error
	stats    map[string][2]bool // path -> {exists, readable}
	dirs     map[string][]string
	dirErrs  map[string]error
	opened   []string
	onRead   func(path string)
}

func (f *fakeLinuxSource) readCapped(path string, capBytes int64) ([]byte, error) {
	f.opened = append(f.opened, path)
	if f.onRead != nil {
		f.onRead(path)
	}
	if err, ok := f.fileErrs[path]; ok {
		return nil, err
	}
	data, ok := f.files[path]
	if !ok {
		return nil, fs.ErrNotExist
	}
	if int64(len(data)) > capBytes {
		return nil, errOverCap
	}
	return append([]byte(nil), data...), nil
}

func (f *fakeLinuxSource) statPath(path string) (bool, bool) {
	if v, ok := f.stats[path]; ok {
		return v[0], v[1]
	}
	if _, ok := f.files[path]; ok {
		return true, true
	}
	if names, ok := f.dirs[path]; ok && names != nil {
		return true, true
	}
	// Paths with a parent dir entry in dirs count as existing.
	return false, true
}

func (f *fakeLinuxSource) listDir(path string) ([]string, error) {
	if err, ok := f.dirErrs[path]; ok {
		return nil, err
	}
	names, ok := f.dirs[path]
	if !ok {
		return nil, fs.ErrNotExist
	}
	return names, nil
}

func baseFakeLinux() *fakeLinuxSource {
	return &fakeLinuxSource{
		files: map[string][]byte{},
		stats: map[string][2]bool{},
		dirs:  map[string][]string{},
	}
}

func listLinux(t *testing.T, src *fakeLinuxSource) backendResult {
	t.Helper()
	backend := &linuxBackend{source: src}
	res, err := backend.List(context.Background(), context.Background(), requestOptions{includeProductNames: true})
	if err != nil {
		t.Fatalf("List: %v", err)
	}
	return res
}

func TestLinuxFirewallPrecedence(t *testing.T) {
	// ufw enabled wins.
	src := baseFakeLinux()
	src.files[ufwConfPath] = []byte("# ufw\nENABLED=yes\n")
	res := listLinux(t, src)
	if res.checks[0].state != stateEnabled {
		t.Errorf("ufw yes = %+v, want enabled", res.checks[0])
	}
	// ufw disabled.
	src = baseFakeLinux()
	src.files[ufwConfPath] = []byte("ENABLED=no\n")
	res = listLinux(t, src)
	if res.checks[0].state != stateDisabled || res.checks[0].detail != "framework_inactive" {
		t.Errorf("ufw no = %+v, want disabled/framework_inactive", res.checks[0])
	}
	// No remaining file evidence: unknown, never enabled.
	src = baseFakeLinux()
	res = listLinux(t, src)
	if res.checks[0].state != stateUnknown {
		t.Errorf("no remaining file evidence = %+v, want unknown (no false certainty)", res.checks[0])
	}
	// Nothing: unknown.
	src = baseFakeLinux()
	res = listLinux(t, src)
	if res.checks[0].state != stateUnknown {
		t.Errorf("no evidence = %+v, want unknown", res.checks[0])
	}
}

func TestLinuxEncryptionChain(t *testing.T) {
	plain := baseFakeLinux()
	plain.files[procMountsPath] = []byte("/dev/sda2 / ext4 rw,relatime 0 1\ntmpfs /run tmpfs rw 0 0\n")
	res := listLinux(t, plain)
	if res.checks[3].state != stateDisabled || res.checks[3].detail != "protection_off" {
		t.Errorf("plain root = %+v, want disabled/protection_off", res.checks[3])
	}

	luks := baseFakeLinux()
	luks.files[procMountsPath] = []byte("/dev/mapper/cryptroot / ext4 rw 0 1\n")
	luks.files[crypttabPath] = []byte("# crypttab\ncryptroot UUID=deadbeef none luks\n")
	res = listLinux(t, luks)
	if res.checks[3].state != stateEnabled {
		t.Errorf("LUKS root = %+v, want enabled", res.checks[3])
	}

	mapperNoCrypttab := baseFakeLinux()
	mapperNoCrypttab.files[procMountsPath] = []byte("/dev/mapper/vg0-root / ext4 rw 0 1\n")
	mapperNoCrypttab.files[crypttabPath] = []byte("# none here\n")
	res = listLinux(t, mapperNoCrypttab)
	if res.checks[3].state != stateUnknown {
		t.Errorf("mapper without crypttab = %+v, want unknown (LVM undecidable)", res.checks[3])
	}

	overlay := baseFakeLinux()
	overlay.files[procMountsPath] = []byte("overlay / overlay rw 0 0\n")
	res = listLinux(t, overlay)
	if res.checks[3].state != stateUnknown {
		t.Errorf("overlay root = %+v, want unknown", res.checks[3])
	}
}

func TestLinuxSecureBootAndTPM(t *testing.T) {
	src := baseFakeLinux()
	src.files[efivarsSecureBoot] = []byte{0x07, 0, 0, 0, 1}
	res := listLinux(t, src)
	if res.checks[4].state != stateEnabled {
		t.Errorf("efivar 1 = %+v, want enabled", res.checks[4])
	}
	src.files[efivarsSecureBoot] = []byte{0x07, 0, 0, 0, 0}
	res = listLinux(t, src)
	if res.checks[4].state != stateDisabled {
		t.Errorf("efivar 0 = %+v, want disabled", res.checks[4])
	}
	src.files[efivarsSecureBoot] = []byte{0x07, 0}
	res = listLinux(t, src)
	if res.checks[4].state != stateUnknown || res.checks[4].reason != datacontract.ReasonInvalidSourceData {
		t.Errorf("short efivar = %+v, want unknown/invalid", res.checks[4])
	}
	// No efivars file, no EFI dir: legacy NA.
	src = baseFakeLinux()
	res = listLinux(t, src)
	if res.checks[4].state != stateNotApplicable || res.checks[4].detail != "legacy_bios" {
		t.Errorf("no EFI dir = %+v, want not_applicable/legacy_bios", res.checks[4])
	}
	// EFI dir present but var missing: unknown.
	src = baseFakeLinux()
	src.dirs[efivarsDir] = []string{"BootOrder-8be4df61-93ca-11d2-aa0d-00e098032b8c"}
	res = listLinux(t, src)
	if res.checks[4].state != stateUnknown {
		t.Errorf("EFI dir without var = %+v, want unknown", res.checks[4])
	}

	// TPM absent -> disabled/not_present.
	src = baseFakeLinux()
	src.dirs[tpmClassDir] = []string{}
	res = listLinux(t, src)
	if res.checks[5].state != stateDisabled || res.checks[5].detail != "not_present" {
		t.Errorf("no TPM = %+v, want disabled/not_present", res.checks[5])
	}
	// TPM present with version -> enabled.
	src = baseFakeLinux()
	src.dirs[tpmClassDir] = []string{"tpm0"}
	src.files["/sys/class/tpm/tpm0/device/tpm_version"] = []byte("2.0\n")
	res = listLinux(t, src)
	if res.checks[5].state != stateEnabled {
		t.Errorf("TPM ready = %+v, want enabled", res.checks[5])
	}
	// TPM present without readable version -> present_not_ready.
	src = baseFakeLinux()
	src.dirs[tpmClassDir] = []string{"tpm0"}
	res = listLinux(t, src)
	if res.checks[5].state != stateDisabled || res.checks[5].detail != "present_not_ready" {
		t.Errorf("TPM no version = %+v, want disabled/present_not_ready", res.checks[5])
	}
	// Unrecognized version strings are present-not-ready,
	// never enabled from any non-empty content.
	for _, bogus := range []string{"9.9\n", "garbage\n", "2.0.1\n"} {
		src = baseFakeLinux()
		src.dirs[tpmClassDir] = []string{"tpm0"}
		src.files["/sys/class/tpm/tpm0/device/tpm_version"] = []byte(bogus)
		res = listLinux(t, src)
		if res.checks[5].state != stateDisabled || res.checks[5].detail != "present_not_ready" {
			t.Errorf("TPM version %q = %+v, want disabled/present_not_ready", bogus, res.checks[5])
		}
	}
	// Permission failure reading the version is unknown,
	// not present_not_ready.
	src = baseFakeLinux()
	src.dirs[tpmClassDir] = []string{"tpm0"}
	src.fileErrs = map[string]error{
		"/sys/class/tpm/tpm0/device/tpm_version": syscall.EACCES,
	}
	res = listLinux(t, src)
	if res.checks[5].state != stateUnknown || res.checks[5].reason != datacontract.ReasonPermissionDenied {
		t.Errorf("TPM version denied = %+v, want unknown/permission_denied", res.checks[5])
	}
}

func TestLinuxTimeoutAdminReason(t *testing.T) {
	src := baseFakeLinux()
	src.dirs[tpmClassDir] = []string{"tpm0"}
	src.files["/sys/class/tpm/tpm0/device/tpm_version"] = []byte("2.0\n")
	ctx, cancel := context.WithCancel(context.Background())
	src.onRead = func(path string) {
		if strings.Contains(path, "tpm_version") {
			cancel()
		}
	}
	backend := &linuxBackend{source: src}
	res, err := backend.List(ctx, ctx, requestOptions{includeProductNames: true})
	if err != nil {
		t.Fatal(err)
	}
	if !res.timedOut {
		t.Fatalf("timedOut = false, want true after cancel during TPM step")
	}
	if res.adminReason != datacontract.ReasonTimeout {
		t.Errorf("adminReason = %q, want timeout", res.adminReason)
	}
	if res.checks[5].state != stateEnabled {
		t.Errorf("collected TPM check lost: %+v", res.checks[5])
	}
	if res.checks[6].state != stateUnknown || res.checks[6].reason != datacontract.ReasonTimeout {
		t.Errorf("uncollected reboot check = %+v, want unknown/timeout", res.checks[6])
	}
}

func TestLinuxAdminCountLocalFilesOnly(t *testing.T) {
	src := baseFakeLinux()
	src.files[passwdPath] = []byte(
		"root:x:0:0:root:/root:/bin/sh\n" +
			"toor:x:0:0::/root:/bin/sh\n" +
			"alice:x:1000:1000::/home/alice:/bin/sh\n" +
			"bob:x:1001:1001::/home/bob:/bin/sh\n")
	src.files[groupPath] = []byte(
		"root:x:0:\n" +
			"sudo:x:27:alice,carol\n" +
			"wheel:x:10:bob,alice\n" +
			"users:x:100:\n")
	res := listLinux(t, src)
	if res.adminCount == nil || *res.adminCount != 5 {
		t.Fatalf("admin count = %v, want 5 distinct (root,toor,alice,bob,carol)", res.adminCount)
	}
}

func TestLinuxAdminCountMalformedAndDenied(t *testing.T) {
	src := baseFakeLinux()
	src.files[passwdPath] = []byte("root:x:0:0:root:/root:/bin/sh\nbroken-line\n")
	src.files[groupPath] = []byte("sudo:x:27:alice\n")
	res := listLinux(t, src)
	if res.adminCount != nil || res.adminReason != datacontract.ReasonInvalidSourceData {
		t.Errorf("malformed passwd = %v/%q, want null/invalid", res.adminCount, res.adminReason)
	}

	src = baseFakeLinux()
	src.fileErrs = map[string]error{passwdPath: syscall.EACCES}
	res = listLinux(t, src)
	if res.adminCount != nil || res.adminReason != datacontract.ReasonPermissionDenied {
		t.Errorf("denied passwd = %v/%q, want null/permission_denied", res.adminCount, res.adminReason)
	}
}

func TestLinuxParsersStrict(t *testing.T) {
	// ufw parse table.
	for in, want := range map[string]triState{
		"ENABLED=yes\n": triYes, "ENABLED=no\n": triNo,
		"#ENABLED=yes\nENABLED=no\n": triNo,
		"ENABLED=YES\n":              triYes, "OTHER=1\n": triUnknown, "": triUnknown,
	} {
		if got := parseUfwEnabled([]byte(in)); got != want {
			t.Errorf("parseUfwEnabled(%q) = %v, want %v", in, got, want)
		}
	}
	// Mounts root extraction + octal unescape.
	src, ok := rootMountSource([]byte("/dev/mapper/my\\040disk / ext4 rw 0 1\n"))
	if !ok || src != "/dev/mapper/my disk" {
		t.Errorf("rootMountSource = %q %v", src, ok)
	}
	if !crypttabHasMapper([]byte("# c\ncryptroot UUID=x none luks\n"), "cryptroot") {
		t.Errorf("crypttabHasMapper missed entry")
	}
	if crypttabHasMapper([]byte("cryptroot2 UUID=x none luks\n"), "cryptroot") {
		t.Errorf("crypttabHasMapper matched prefix collision")
	}
	// Account parsers reject malformed lines anywhere.
	if _, ok := countUID0([]byte("root:x:notanumber:0::/:/bin/sh\n")); ok {
		t.Errorf("countUID0 accepted non-numeric uid")
	}
	if _, ok := adminGroupMembers([]byte("sudo:x:notanumber:alice\n")); ok {
		t.Errorf("adminGroupMembers accepted non-numeric gid")
	}
	if _, ok := countUID0([]byte(strings.Repeat("a", maxAccountLineBytes+10) + "\n")); ok {
		t.Errorf("countUID0 accepted oversized line file")
	}
	// EFIVAR decode.
	if v, ok := decodeSecureBootVar([]byte{7, 0, 0, 0, 1, 9}); !ok || v != 1 {
		t.Errorf("decodeSecureBootVar = %d %v", v, ok)
	}
	if _, ok := decodeSecureBootVar([]byte{7, 0, 0, 0}); ok {
		t.Errorf("decodeSecureBootVar accepted short body")
	}
	_ = time.Now
	_ = errors.New
}
