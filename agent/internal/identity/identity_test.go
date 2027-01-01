package identity

import (
	"bytes"
	"crypto/ecdsa"
	"crypto/ed25519"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/sha256"
	"crypto/x509"
	"encoding/hex"
	"encoding/pem"
	"errors"
	"os"
	"path/filepath"
	"runtime"
	"sort"
	"strings"
	"testing"

	"github.com/sealrun/sealrun-agent/agent/internal/paths"
	"github.com/sealrun/sealrun-agent/agent/internal/rejection"
)

const validMachineID = "123e4567-e89b-42d3-a456-426614174000"

func expectCode(t *testing.T, err error, want string) {
	t.Helper()
	if err == nil {
		t.Fatalf("succeeded, want %s", want)
	}
	if got := rejection.CodeOf(err); got != want {
		t.Fatalf("code = %q, want %q (err %v)", got, want, err)
	}
}

type failingReader struct{}

func (failingReader) Read([]byte) (int, error) { return 0, errors.New("no randomness") }

type shortReader struct{ n int }

func (r *shortReader) Read(p []byte) (int, error) {
	if r.n <= 0 {
		return 0, errors.New("no randomness")
	}
	r.n--
	p[0] = 7
	return 1, nil
}

func snapshotDir(t *testing.T, dir string) map[string]string {
	t.Helper()
	entries, err := os.ReadDir(dir)
	if err != nil {
		t.Fatalf("snapshot ReadDir: %v", err)
	}
	out := make(map[string]string, len(entries))
	for _, e := range entries {
		data, err := os.ReadFile(filepath.Join(dir, e.Name()))
		if err != nil {
			t.Fatalf("snapshot read %s: %v", e.Name(), err)
		}
		out[e.Name()] = string(data)
	}
	return out
}

func assertSnapshotUnchanged(t *testing.T, dir string, before map[string]string) {
	t.Helper()
	after := snapshotDir(t, dir)
	if len(before) != len(after) {
		t.Fatalf("directory changed: before %v, after %v", keys(before), keys(after))
	}
	for name, content := range before {
		if after[name] != content {
			t.Errorf("file %s bytes changed", name)
		}
	}
}

func keys(m map[string]string) []string {
	out := make([]string, 0, len(m))
	for k := range m {
		out = append(out, k)
	}
	sort.Strings(out)
	return out
}

func validKeyPEM(t *testing.T) (ed25519.PrivateKey, ed25519.PublicKey, []byte) {
	t.Helper()
	pub, priv, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	der, err := x509.MarshalPKCS8PrivateKey(priv)
	if err != nil {
		t.Fatal(err)
	}
	return priv, pub, pem.EncodeToMemory(&pem.Block{Type: "PRIVATE KEY", Bytes: der})
}

func writePair(t *testing.T, stateDir, machineIDContent string, keyContent []byte) string {
	t.Helper()
	dir := Dir(stateDir)
	if err := os.MkdirAll(dir, 0o750); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(dir, machineIDFileName), []byte(machineIDContent), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(dir, privateKeyFileName), keyContent, 0o600); err != nil {
		t.Fatal(err)
	}
	return dir
}

func TestDir(t *testing.T) {
	state := filepath.Join("some", "state")
	if got, want := Dir(state), filepath.Join(state, "identity"); got != want {
		t.Errorf("Dir = %q, want %q", got, want)
	}
	if Dir(state) != paths.IdentityDir(state) {
		t.Errorf("Dir does not match paths.IdentityDir")
	}
	if paths.IdentityDirName != "identity" {
		t.Errorf("IdentityDirName = %q", paths.IdentityDirName)
	}
}

func TestEnsureCreatesLoadRoundTripAndSecondEnsureNoWrite(t *testing.T) {
	base := t.TempDir()
	stateDir := filepath.Join(base, "state") // does not exist yet
	id, created, err := Ensure(stateDir)
	if err != nil {
		t.Fatalf("Ensure: %v", err)
	}
	if !created {
		t.Fatal("created = false, want true")
	}
	dir := Dir(stateDir)
	entries := snapshotDir(t, dir)
	if len(entries) != 2 {
		t.Fatalf("identity dir has %d files %v, want exactly machine-id and identity.key", len(entries), keys(entries))
	}
	if _, ok := entries[machineIDFileName]; !ok {
		t.Errorf("missing machine-id file: %v", keys(entries))
	}
	if _, ok := entries[privateKeyFileName]; !ok {
		t.Errorf("missing identity.key file: %v", keys(entries))
	}

	// machine-id format: canonical UUIDv4 + single LF.
	content := entries[machineIDFileName]
	if len(content) != 37 || !strings.HasSuffix(content, "\n") {
		t.Fatalf("machine-id content = %q, want 37 bytes with LF", content)
	}
	machineID := strings.TrimSuffix(content, "\n")
	if machineID != id.MachineID {
		t.Errorf("file machine_id %q != returned %q", machineID, id.MachineID)
	}
	if !isCanonicalUUIDv4(machineID) {
		t.Errorf("machine_id %q is not canonical UUIDv4", machineID)
	}
	if machineID[14] != '4' {
		t.Errorf("version nibble = %c, want 4", machineID[14])
	}
	if v := machineID[19]; v != '8' && v != '9' && v != 'a' && v != 'b' {
		t.Errorf("variant nibble = %c", v)
	}

	// Key format and relationships (never fixed key bytes).
	priv, pub, ok := parsePrivateKey([]byte(entries[privateKeyFileName]))
	if !ok {
		t.Fatal("written identity.key does not parse as canonical PKCS#8 Ed25519")
	}
	if !bytes.Equal(priv, id.PrivateKey) {
		t.Error("returned private key differs from file")
	}
	if !bytes.Equal(pub, id.PublicKey) {
		t.Error("returned public key differs from derived")
	}
	sum := sha256.Sum256(id.PublicKey)
	if want := hex.EncodeToString(sum[:]); id.Fingerprint != want {
		t.Errorf("Fingerprint = %q, want SHA-256 of raw public key %q", id.Fingerprint, want)
	}
	if len(id.PrivateKey) != 64 {
		t.Errorf("private key length = %d, want 64", len(id.PrivateKey))
	}
	if !bytes.Equal([]byte(id.PrivateKey[32:]), []byte(id.PublicKey)) {
		t.Error("private key second half is not the public key")
	}
	if !bytes.HasSuffix([]byte(entries[privateKeyFileName]), []byte("\n")) {
		t.Error("identity.key has no trailing newline")
	}
	if bytes.Contains([]byte(entries[privateKeyFileName]), []byte{'\r'}) {
		t.Error("identity.key contains CR")
	}

	loaded, err := Load(stateDir)
	if err != nil {
		t.Fatalf("Load: %v", err)
	}
	if loaded.MachineID != id.MachineID || loaded.Fingerprint != id.Fingerprint ||
		!bytes.Equal(loaded.PrivateKey, id.PrivateKey) || !bytes.Equal(loaded.PublicKey, id.PublicKey) {
		t.Errorf("Load round-trip mismatch: %+v vs %+v", loaded, id)
	}
	// Stable across loads.
	for i := 0; i < 3; i++ {
		again, err := Load(stateDir)
		if err != nil {
			t.Fatal(err)
		}
		if again.MachineID != id.MachineID {
			t.Errorf("machine_id changed across loads")
		}
	}

	// Second Ensure: exists, no writes.
	before := snapshotDir(t, dir)
	id2, created2, err := Ensure(stateDir)
	if err != nil {
		t.Fatalf("second Ensure: %v", err)
	}
	if created2 {
		t.Error("second Ensure created = true, want false (exists)")
	}
	if id2.MachineID != id.MachineID || id2.Fingerprint != id.Fingerprint {
		t.Errorf("second Ensure identity mismatch")
	}
	assertSnapshotUnchanged(t, dir, before)
}

func TestEnsurePermissionsLinux(t *testing.T) {
	if runtime.GOOS != "linux" {
		t.Skip("mode-bit assertions are Linux-only; Windows ACL hardening is deferred to phase-3 packaging and only behaviour/content are asserted there")
	}
	base := t.TempDir()
	stateDir := filepath.Join(base, "state")
	if _, _, err := Ensure(stateDir); err != nil {
		t.Fatalf("Ensure: %v", err)
	}
	check := func(path string, want os.FileMode) {
		t.Helper()
		info, err := os.Stat(path)
		if err != nil {
			t.Fatal(err)
		}
		if got := info.Mode().Perm(); got != want {
			t.Errorf("%s mode = %o, want %o", path, got, want)
		}
	}
	check(stateDir, 0o700)
	check(Dir(stateDir), 0o700)
	check(filepath.Join(Dir(stateDir), machineIDFileName), 0o600)
	check(filepath.Join(Dir(stateDir), privateKeyFileName), 0o600)
}

func TestLoadMissingCases(t *testing.T) {
	t.Run("state dir does not exist", func(t *testing.T) {
		base := t.TempDir()
		stateDir := filepath.Join(base, "nope", "state")
		_, err := Load(stateDir)
		expectCode(t, err, rejection.CodeIdentityMissing)
		if _, serr := os.Stat(stateDir); !os.IsNotExist(serr) {
			t.Errorf("Load created the state directory (stat err %v)", serr)
		}
	})
	t.Run("state dir exists empty", func(t *testing.T) {
		stateDir := t.TempDir()
		_, err := Load(stateDir)
		expectCode(t, err, rejection.CodeIdentityMissing)
		if _, serr := os.Stat(Dir(stateDir)); !os.IsNotExist(serr) {
			t.Errorf("Load created the identity directory (stat err %v)", serr)
		}
	})
	t.Run("identity dir exists empty", func(t *testing.T) {
		stateDir := t.TempDir()
		if err := os.Mkdir(Dir(stateDir), 0o700); err != nil {
			t.Fatal(err)
		}
		_, err := Load(stateDir)
		expectCode(t, err, rejection.CodeIdentityMissing)
	})
}

func TestPartialIdentityRejectedNoWrites(t *testing.T) {
	_, _, keyPEM := validKeyPEM(t)
	t.Run("key only", func(t *testing.T) {
		stateDir := t.TempDir()
		dir := Dir(stateDir)
		if err := os.MkdirAll(dir, 0o750); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(filepath.Join(dir, privateKeyFileName), keyPEM, 0o600); err != nil {
			t.Fatal(err)
		}
		before := snapshotDir(t, dir)
		_, err := Load(stateDir)
		expectCode(t, err, rejection.CodeIdentityInvalid)
		assertSnapshotUnchanged(t, dir, before)
		_, created, err := Ensure(stateDir)
		expectCode(t, err, rejection.CodeIdentityInvalid)
		if created {
			t.Error("Ensure reported created on partial identity")
		}
		assertSnapshotUnchanged(t, dir, before)
	})
	t.Run("machine id only", func(t *testing.T) {
		stateDir := t.TempDir()
		dir := Dir(stateDir)
		if err := os.MkdirAll(dir, 0o750); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(filepath.Join(dir, machineIDFileName), []byte(validMachineID+"\n"), 0o600); err != nil {
			t.Fatal(err)
		}
		before := snapshotDir(t, dir)
		_, err := Load(stateDir)
		expectCode(t, err, rejection.CodeIdentityInvalid)
		assertSnapshotUnchanged(t, dir, before)
		_, _, err = Ensure(stateDir)
		expectCode(t, err, rejection.CodeIdentityInvalid)
		assertSnapshotUnchanged(t, dir, before)
	})
}

func TestMalformedMachineIDRejectedNoWrites(t *testing.T) {
	_, _, keyPEM := validKeyPEM(t)
	cases := []struct{ name, content string }{
		{"uppercase", strings.ToUpper(validMachineID) + "\n"},
		{"missing LF", validMachineID},
		{"CRLF", validMachineID + "\r\n"},
		{"double LF", validMachineID + "\n\n"},
		{"version 5", validMachineID[:14] + "5" + validMachineID[15:] + "\n"},
		{"variant c", validMachineID[:19] + "c" + validMachineID[20:] + "\n"},
		{"non hex", "g" + validMachineID[1:] + "\n"},
		{"braced", "{" + validMachineID + "}\n"},
		{"empty", ""},
		{"BOM", "\ufeff" + validMachineID + "\n"},
		{"space before", " " + validMachineID + "\n"},
		{"extra line", validMachineID + "\n" + validMachineID + "\n"},
		{"too long over 64", validMachineID + strings.Repeat("a", 40) + "\n"},
		{"missing hyphen", strings.Replace(validMachineID, "-", "a", 1) + "\n"},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			stateDir := t.TempDir()
			dir := writePair(t, stateDir, tc.content, keyPEM)
			before := snapshotDir(t, dir)
			_, err := Load(stateDir)
			expectCode(t, err, rejection.CodeIdentityInvalid)
			assertSnapshotUnchanged(t, dir, before)
			_, _, err = Ensure(stateDir)
			expectCode(t, err, rejection.CodeIdentityInvalid)
			assertSnapshotUnchanged(t, dir, before)
		})
	}
}

func TestMalformedPrivateKeyRejectedNoWrites(t *testing.T) {
	_, pub, keyPEM := validKeyPEM(t)
	_ = pub
	// Non-Ed25519 PKCS#8.
	ecKey, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	ecDER, err := x509.MarshalPKCS8PrivateKey(ecKey)
	if err != nil {
		t.Fatal(err)
	}
	ecPEM := pem.EncodeToMemory(&pem.Block{Type: "PRIVATE KEY", Bytes: ecDER})

	crlf := bytes.ReplaceAll(keyPEM, []byte("\n"), []byte("\r\n"))
	cases := []struct {
		name    string
		content []byte
	}{
		{"truncated PEM", keyPEM[:len(keyPEM)/2]},
		{"wrong PEM type", pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: []byte("not a key")})},
		{"non-Ed25519 PKCS8", ecPEM},
		{"empty", []byte{}},
		{"garbage", []byte("not a pem file\n")},
		{"CRLF endings", crlf},
		{"no trailing newline", bytes.TrimSuffix(keyPEM, []byte("\n"))},
		{"extra blank line", append(append([]byte{}, keyPEM...), '\n')},
		{"text before PEM", append([]byte("hello\n"), keyPEM...)},
		{"two PEM blocks", append(append([]byte{}, keyPEM...), keyPEM...)},
		{"oversized", append(append([]byte{}, keyPEM...), bytes.Repeat([]byte("a"), 5000)...)},
		{"only header", []byte("-----BEGIN PRIVATE KEY-----\n")},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			stateDir := t.TempDir()
			dir := writePair(t, stateDir, validMachineID+"\n", tc.content)
			before := snapshotDir(t, dir)
			_, err := Load(stateDir)
			expectCode(t, err, rejection.CodeIdentityInvalid)
			assertSnapshotUnchanged(t, dir, before)
			_, _, err = Ensure(stateDir)
			expectCode(t, err, rejection.CodeIdentityInvalid)
			assertSnapshotUnchanged(t, dir, before)
			if strings.Contains(err.Error(), "PRIVATE KEY") {
				t.Errorf("error echoes key material markers: %v", err)
			}
		})
	}
}

func TestExtraFilesRejectedNoWrites(t *testing.T) {
	_, _, keyPEM := validKeyPEM(t)
	t.Run("both valid plus notes.txt", func(t *testing.T) {
		stateDir := t.TempDir()
		dir := writePair(t, stateDir, validMachineID+"\n", keyPEM)
		if err := os.WriteFile(filepath.Join(dir, "notes.txt"), []byte("hello\n"), 0o600); err != nil {
			t.Fatal(err)
		}
		before := snapshotDir(t, dir)
		_, err := Load(stateDir)
		expectCode(t, err, rejection.CodeIdentityInvalid)
		assertSnapshotUnchanged(t, dir, before)
		_, _, err = Ensure(stateDir)
		expectCode(t, err, rejection.CodeIdentityInvalid)
		assertSnapshotUnchanged(t, dir, before)
	})
	t.Run("both valid plus own tmp leftover is not cleaned", func(t *testing.T) {
		stateDir := t.TempDir()
		dir := writePair(t, stateDir, validMachineID+"\n", keyPEM)
		if err := os.WriteFile(filepath.Join(dir, "identity.key.tmp-123456"), []byte("partial"), 0o600); err != nil {
			t.Fatal(err)
		}
		before := snapshotDir(t, dir)
		_, err := Load(stateDir)
		expectCode(t, err, rejection.CodeIdentityInvalid)
		_, _, err = Ensure(stateDir)
		expectCode(t, err, rejection.CodeIdentityInvalid)
		assertSnapshotUnchanged(t, dir, before)
	})
	t.Run("no identity files plus other extra", func(t *testing.T) {
		stateDir := t.TempDir()
		dir := Dir(stateDir)
		if err := os.MkdirAll(dir, 0o750); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(filepath.Join(dir, "notes.txt"), []byte("hello\n"), 0o600); err != nil {
			t.Fatal(err)
		}
		before := snapshotDir(t, dir)
		_, err := Load(stateDir)
		expectCode(t, err, rejection.CodeIdentityInvalid)
		_, _, err = Ensure(stateDir)
		expectCode(t, err, rejection.CodeIdentityInvalid)
		assertSnapshotUnchanged(t, dir, before)
		if _, serr := os.Stat(filepath.Join(dir, machineIDFileName)); !os.IsNotExist(serr) {
			t.Error("Ensure created machine-id despite extra file")
		}
	})
}

func TestOwnTempLeftoverCleanedOnlyWhenAbsent(t *testing.T) {
	t.Run("tmp only then Ensure creates", func(t *testing.T) {
		stateDir := t.TempDir()
		dir := Dir(stateDir)
		if err := os.MkdirAll(dir, 0o750); err != nil {
			t.Fatal(err)
		}
		for name, content := range map[string]string{
			"identity.key.tmp-123456": "partial key",
			"machine-id.tmp-999":      "partial id",
		} {
			if err := os.WriteFile(filepath.Join(dir, name), []byte(content), 0o600); err != nil {
				t.Fatal(err)
			}
		}
		// Load never cleans: a tmp-only directory is not a
		// missing identity, it is an unexpected-extra invalid.
		_, err := Load(stateDir)
		expectCode(t, err, rejection.CodeIdentityInvalid)

		id, created, err := Ensure(stateDir)
		if err != nil {
			t.Fatalf("Ensure: %v", err)
		}
		if !created {
			t.Error("created = false, want true")
		}
		entries := snapshotDir(t, dir)
		if len(entries) != 2 {
			t.Fatalf("after Ensure entries = %v, want only the two identity files", keys(entries))
		}
		loaded, err := Load(stateDir)
		if err != nil {
			t.Fatalf("Load after Ensure: %v", err)
		}
		if loaded.MachineID != id.MachineID {
			t.Error("machine_id mismatch after cleanup-create")
		}
	})
	t.Run("partial identity plus tmp is not cleaned", func(t *testing.T) {
		_, _, keyPEM := validKeyPEM(t)
		stateDir := t.TempDir()
		dir := writePair(t, stateDir, validMachineID+"\n", keyPEM)
		if err := os.Remove(filepath.Join(dir, machineIDFileName)); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(filepath.Join(dir, "identity.key.tmp-42"), []byte("partial"), 0o600); err != nil {
			t.Fatal(err)
		}
		before := snapshotDir(t, dir)
		_, _, err := Ensure(stateDir)
		expectCode(t, err, rejection.CodeIdentityInvalid)
		assertSnapshotUnchanged(t, dir, before)
	})
}

func TestSymlinkedIdentityFilesRejected(t *testing.T) {
	_, _, keyPEM := validKeyPEM(t)
	t.Run("symlinked key file", func(t *testing.T) {
		stateDir := t.TempDir()
		dir := writePair(t, stateDir, validMachineID+"\n", keyPEM)
		target := filepath.Join(t.TempDir(), "elsewhere.key")
		if err := os.WriteFile(target, keyPEM, 0o600); err != nil {
			t.Fatal(err)
		}
		if err := os.Remove(filepath.Join(dir, privateKeyFileName)); err != nil {
			t.Fatal(err)
		}
		if err := os.Symlink(target, filepath.Join(dir, privateKeyFileName)); err != nil {
			t.Skipf("cannot create symlink on this host: %v", err)
		}
		_, err := Load(stateDir)
		expectCode(t, err, rejection.CodeIdentityInvalid)
		_, _, err = Ensure(stateDir)
		expectCode(t, err, rejection.CodeIdentityInvalid)
		// The link and its target are untouched.
		linkInfo, lerr := os.Lstat(filepath.Join(dir, privateKeyFileName))
		if lerr != nil || linkInfo.Mode()&os.ModeSymlink == 0 {
			t.Errorf("symlink was replaced (err %v)", lerr)
		}
		targetBytes, rerr := os.ReadFile(target)
		if rerr != nil || !bytes.Equal(targetBytes, keyPEM) {
			t.Errorf("symlink target changed (err %v)", rerr)
		}
	})
	t.Run("symlinked machine-id file", func(t *testing.T) {
		stateDir := t.TempDir()
		dir := writePair(t, stateDir, validMachineID+"\n", keyPEM)
		target := filepath.Join(t.TempDir(), "elsewhere.id")
		if err := os.WriteFile(target, []byte(validMachineID+"\n"), 0o600); err != nil {
			t.Fatal(err)
		}
		if err := os.Remove(filepath.Join(dir, machineIDFileName)); err != nil {
			t.Fatal(err)
		}
		if err := os.Symlink(target, filepath.Join(dir, machineIDFileName)); err != nil {
			t.Skipf("cannot create symlink on this host: %v", err)
		}
		_, err := Load(stateDir)
		expectCode(t, err, rejection.CodeIdentityInvalid)
		_, _, err = Ensure(stateDir)
		expectCode(t, err, rejection.CodeIdentityInvalid)
	})
}

func TestRandomnessFailureLeavesNoPartialIdentity(t *testing.T) {
	t.Run("immediate failure creates nothing", func(t *testing.T) {
		stateDir := filepath.Join(t.TempDir(), "state")
		id, created, err := ensureWithRand(stateDir, failingReader{})
		expectCode(t, err, rejection.CodeIdentityInvalid)
		if created {
			t.Error("created = true on randomness failure")
		}
		if id.MachineID != "" {
			t.Errorf("MachineID = %q on failure", id.MachineID)
		}
		if _, serr := os.Stat(stateDir); !os.IsNotExist(serr) {
			t.Errorf("randomness failure created state dir (stat err %v)", serr)
		}
	})
	t.Run("short reader creates nothing", func(t *testing.T) {
		stateDir := filepath.Join(t.TempDir(), "state")
		_, _, err := ensureWithRand(stateDir, &shortReader{n: 3})
		expectCode(t, err, rejection.CodeIdentityInvalid)
		if _, serr := os.Stat(stateDir); !os.IsNotExist(serr) {
			t.Errorf("short randomness created state dir (stat err %v)", serr)
		}
	})
	t.Run("failure with pre-existing tmp leaves bytes unchanged", func(t *testing.T) {
		stateDir := t.TempDir()
		dir := Dir(stateDir)
		if err := os.MkdirAll(dir, 0o750); err != nil {
			t.Fatal(err)
		}
		tmpPath := filepath.Join(dir, "identity.key.tmp-7")
		if err := os.WriteFile(tmpPath, []byte("partial"), 0o600); err != nil {
			t.Fatal(err)
		}
		before := snapshotDir(t, dir)
		_, _, err := ensureWithRand(stateDir, failingReader{})
		expectCode(t, err, rejection.CodeIdentityInvalid)
		assertSnapshotUnchanged(t, dir, before)
	})
}

func TestEmptyAndNonDirectoryStateDir(t *testing.T) {
	t.Run("empty state dir", func(t *testing.T) {
		_, err := Load("")
		expectCode(t, err, rejection.CodeIdentityInvalid)
		_, _, err = Ensure("")
		expectCode(t, err, rejection.CodeIdentityInvalid)
	})
	t.Run("state dir is a file", func(t *testing.T) {
		path := filepath.Join(t.TempDir(), "statefile")
		content := []byte("not a dir\n")
		if err := os.WriteFile(path, content, 0o600); err != nil {
			t.Fatal(err)
		}
		_, err := Load(path)
		expectCode(t, err, rejection.CodeIdentityInvalid)
		_, _, err = Ensure(path)
		expectCode(t, err, rejection.CodeIdentityInvalid)
		after, rerr := os.ReadFile(path)
		if rerr != nil || !bytes.Equal(after, content) {
			t.Errorf("state file changed (err %v)", rerr)
		}
	})
	t.Run("identity path is a file", func(t *testing.T) {
		stateDir := t.TempDir()
		content := []byte("not a dir\n")
		if err := os.WriteFile(Dir(stateDir), content, 0o600); err != nil {
			t.Fatal(err)
		}
		_, err := Load(stateDir)
		expectCode(t, err, rejection.CodeIdentityInvalid)
		_, _, err = Ensure(stateDir)
		expectCode(t, err, rejection.CodeIdentityInvalid)
		after, rerr := os.ReadFile(Dir(stateDir))
		if rerr != nil || !bytes.Equal(after, content) {
			t.Errorf("identity path file changed (err %v)", rerr)
		}
	})
}

func TestManuallyWrittenPairLoadsAndFingerprintMatches(t *testing.T) {
	priv, pub, keyPEM := validKeyPEM(t)
	_ = priv
	stateDir := t.TempDir()
	writePair(t, stateDir, validMachineID+"\n", keyPEM)
	id, err := Load(stateDir)
	if err != nil {
		t.Fatalf("Load: %v", err)
	}
	sum := sha256.Sum256(pub)
	if want := hex.EncodeToString(sum[:]); id.Fingerprint != want {
		t.Errorf("Fingerprint = %q, want %q", id.Fingerprint, want)
	}
	if id.MachineID != validMachineID {
		t.Errorf("MachineID = %q", id.MachineID)
	}
}

func TestErrorsNeverContainKeyMaterial(t *testing.T) {
	_, _, keyPEM := validKeyPEM(t)
	stateDir := t.TempDir()
	// Corrupt machine-id; the resulting error must not leak the
	// (valid) key file content that sits next to it.
	writePair(t, stateDir, "not-a-uuid\n", keyPEM)
	_, err := Load(stateDir)
	expectCode(t, err, rejection.CodeIdentityInvalid)
	if strings.Contains(err.Error(), string(keyPEM)) || strings.Contains(err.Error(), "PRIVATE KEY") {
		t.Errorf("error contains key material: %v", err)
	}
	if strings.Contains(err.Error(), "not-a-uuid") {
		t.Errorf("error echoes offending file content: %v", err)
	}
}
