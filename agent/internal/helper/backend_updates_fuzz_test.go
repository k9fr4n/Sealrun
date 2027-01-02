//go:build linux

package helper

import "testing"

// FuzzParseDBusPackages exercises the bounded PackageKit
// Packages-signal decoder against arbitrary bytes
// (issue #72): no input may panic, and every accepted
// entry stays inside the decoder bounds.
func FuzzParseDBusPackages(f *testing.F) {
	f.Add(encodePkPackagesBodyForFuzz())
	f.Add([]byte{})
	f.Add([]byte{0, 0, 0, 0})
	f.Add([]byte{255, 255, 255, 255})
	f.Fuzz(func(t *testing.T, data []byte) {
		pkgs, err := parseDBusPackages(data)
		if err != nil {
			return
		}
		if len(pkgs) > maxDBusPackages {
			t.Fatalf("accepted %d packages over the bound", len(pkgs))
		}
		for _, pkg := range pkgs {
			if len(pkg.ID) > maxDBusStringBytes {
				t.Fatalf("accepted oversized package id")
			}
		}
		_, _, _ = parseDBusFinished(data)
		_, _, _ = parseDBusErrorCode(data)
		_, _ = parseDBusStatusChanged(data)
	})
}

func encodePkPackagesBodyForFuzz() []byte {
	fake := newFakePKTransport()
	fake.packages = []dbusPackage{{ID: "openssl;3.0.0;amd64;repo", Info: 13, Severity: 4, HasSeverity: true}}
	return encodePkPackagesBody(fake.packages)
}
