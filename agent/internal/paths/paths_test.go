package paths

import (
	"os"
	"path/filepath"
	"runtime"
	"testing"
)

func TestFileNameConstants(t *testing.T) {
	tests := []struct {
		name string
		got  string
		want string
	}{
		{"catalogue", CatalogueFileName, "catalogue.json"},
		{"trust dir", TrustDirName, "trust"},
		{"policy", PolicyFileName, "policy.yaml"},
		{"catalogue state", CatalogueStateFileName, "catalogue-state.json"},
		{"audit log", AuditLogFileName, "audit.log"},
		{"config file", ConfigFileName, "config.yaml"},
		{"identity dir", IdentityDirName, "identity"},
		{"enrolment dir", EnrolmentDirName, "enrolment"},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			if tc.got != tc.want {
				t.Errorf("constant = %q, want %q", tc.got, tc.want)
			}
		})
	}
}

func TestDecide(t *testing.T) {
	winProgramData := `C:\ProgramData`
	winConfig := filepath.Join(winProgramData, "Sealrun")
	winState := filepath.Join(winProgramData, "Sealrun", "state")
	tests := []struct {
		name        string
		goos        string
		programData string
		wantConfig  string
		wantState   string
		wantErr     bool
	}{
		{name: "linux", goos: "linux", wantConfig: filepath.Join("/etc", "sealrun"), wantState: filepath.Join("/var", "lib", "sealrun")},
		{name: "linux ignores programData", goos: "linux", programData: `C:\Elsewhere`, wantConfig: filepath.Join("/etc", "sealrun"), wantState: filepath.Join("/var", "lib", "sealrun")},
		{name: "windows", goos: "windows", programData: winProgramData, wantConfig: winConfig, wantState: winState},
		{name: "windows forward slash", goos: "windows", programData: "C:/ProgramData", wantConfig: filepath.Join("C:/ProgramData", "Sealrun"), wantState: filepath.Join("C:/ProgramData", "Sealrun", "state")},
		{name: "windows unset ProgramData", goos: "windows", programData: "", wantErr: true},
		{name: "windows relative ProgramData", goos: "windows", programData: "ProgramData", wantErr: true},
		{name: "windows drive-relative ProgramData", goos: "windows", programData: `C:ProgramData`, wantErr: true},
		{name: "windows rooted without drive", goos: "windows", programData: `\ProgramData`, wantErr: true},
		{name: "darwin unsupported", goos: "darwin", wantErr: true},
		{name: "freebsd unsupported", goos: "freebsd", programData: winProgramData, wantErr: true},
		{name: "empty goos unsupported", goos: "", wantErr: true},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			configDir, stateDir, err := decide(tc.goos, tc.programData)
			if tc.wantErr {
				if err == nil {
					t.Fatalf("decide(%q, %q) succeeded with %q/%q, want error", tc.goos, tc.programData, configDir, stateDir)
				}
				if configDir != "" || stateDir != "" {
					t.Errorf("on error paths = %q/%q, want empty", configDir, stateDir)
				}
				return
			}
			if err != nil {
				t.Fatalf("decide(%q, %q) error: %v", tc.goos, tc.programData, err)
			}
			if configDir != tc.wantConfig {
				t.Errorf("config = %q, want %q", configDir, tc.wantConfig)
			}
			if stateDir != tc.wantState {
				t.Errorf("state = %q, want %q", stateDir, tc.wantState)
			}
		})
	}
}

func TestPhase2PathHelpers(t *testing.T) {
	configDir := filepath.Join("root", "config")
	stateDir := filepath.Join("root", "state")
	tests := []struct {
		name string
		got  string
		want string
	}{
		{"config file", ConfigFile(configDir), filepath.Join(configDir, "config.yaml")},
		{"identity dir", IdentityDir(stateDir), filepath.Join(stateDir, "identity")},
		{"enrolment dir", EnrolmentDir(stateDir), filepath.Join(stateDir, "enrolment")},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			if tc.got != tc.want {
				t.Errorf("got %q, want %q", tc.got, tc.want)
			}
		})
	}
}

// TestMigrateLegacyCatalogue pins amendment J': a legacy
// config-directory catalogue is copied into state only when
// the state catalogue is absent; it never overwrites an
// existing state catalogue and never deletes the legacy file.
func TestMigrateLegacyCatalogue(t *testing.T) {
	configDir := t.TempDir()
	stateDir := t.TempDir()
	legacyPath := filepath.Join(configDir, CatalogueFileName)
	statePath := filepath.Join(stateDir, CatalogueFileName)
	legacy := []byte(`{"legacy":true}` + "\n")
	if err := os.WriteFile(legacyPath, legacy, 0o600); err != nil {
		t.Fatal(err)
	}
	if !MigrateLegacyCatalogue(configDir, stateDir) {
		t.Fatal("migration = false, want copy installed")
	}
	got, err := os.ReadFile(statePath)
	if err != nil || string(got) != string(legacy) {
		t.Fatalf("state catalogue = %q (err %v), want legacy bytes", got, err)
	}
	if _, err := os.Stat(legacyPath); err != nil {
		t.Fatalf("legacy catalogue removed by migration: %v", err)
	}
	// Second run: state exists, nothing changes.
	if MigrateLegacyCatalogue(configDir, stateDir) {
		t.Fatal("second migration = true, want no-op")
	}
	// Never overwrite: a different state catalogue + legacy
	// content leaves both byte-identical.
	stateBytes := []byte(`{"state":true}` + "\n")
	if err := os.WriteFile(statePath, stateBytes, 0o600); err != nil {
		t.Fatal(err)
	}
	if MigrateLegacyCatalogue(configDir, stateDir) {
		t.Fatal("migration over existing state = true, want no-op")
	}
	got, _ = os.ReadFile(statePath)
	if string(got) != string(stateBytes) {
		t.Fatalf("state catalogue overwritten: %q", got)
	}
	// Absent legacy: no-op, no state file created.
	config2, state2 := t.TempDir(), t.TempDir()
	if MigrateLegacyCatalogue(config2, state2) {
		t.Fatal("migration without legacy = true, want no-op")
	}
	if _, err := os.Stat(filepath.Join(state2, CatalogueFileName)); !os.IsNotExist(err) {
		t.Fatalf("state catalogue created without legacy (err %v)", err)
	}
	// Oversize legacy (over the 1 MiB cap) is not copied.
	big := make([]byte, (1<<20)+1)
	if err := os.WriteFile(filepath.Join(config2, CatalogueFileName), big, 0o600); err != nil {
		t.Fatal(err)
	}
	if MigrateLegacyCatalogue(config2, state2) {
		t.Fatal("oversize legacy migration = true, want no-op")
	}
}

func TestExportedDefaultsMatchDecide(t *testing.T) {
	wantConfig, wantState, wantErr := decide(runtime.GOOS, os.Getenv("ProgramData"))
	configDir, err := DefaultConfigDir()
	if (err != nil) != (wantErr != nil) {
		t.Fatalf("DefaultConfigDir err = %v, decide err = %v", err, wantErr)
	}
	if err == nil && configDir != wantConfig {
		t.Errorf("DefaultConfigDir = %q, want %q", configDir, wantConfig)
	}
	stateDir, err := DefaultStateDir()
	if (err != nil) != (wantErr != nil) {
		t.Fatalf("DefaultStateDir err = %v, decide err = %v", err, wantErr)
	}
	if err == nil && stateDir != wantState {
		t.Errorf("DefaultStateDir = %q, want %q", stateDir, wantState)
	}
}
