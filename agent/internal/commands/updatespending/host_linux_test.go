package updatespending

import (
	"os"
	"path/filepath"
	"testing"
)

// Real-source containment: symlinks escaping the lists
// directory are counted and excluded; contained symlinks
// and plain files enumerate; excluded names never appear.
func TestRealLinuxSourceListsContainment(t *testing.T) {
	root := t.TempDir()
	lists := filepath.Join(root, "lists")
	outside := filepath.Join(root, "outside")
	if err := os.MkdirAll(lists, 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.MkdirAll(outside, 0o755); err != nil {
		t.Fatal(err)
	}
	write := func(path, content string) {
		if err := os.WriteFile(path, []byte(content), 0o644); err != nil {
			t.Fatal(err)
		}
	}
	write(filepath.Join(lists, "a_Packages"), "Package: x\n")
	write(filepath.Join(outside, "evil_Packages"), "Package: evil\n")
	// Contained symlink (target inside lists) and escaping one.
	if err := os.Symlink(filepath.Join(lists, "a_Packages"), filepath.Join(lists, "b_Packages")); err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink(filepath.Join(outside, "evil_Packages"), filepath.Join(lists, "c_Packages")); err != nil {
		t.Fatal(err)
	}
	write(filepath.Join(lists, "lock"), "")
	write(filepath.Join(lists, "x_InRelease"), "x")
	if err := os.Mkdir(filepath.Join(lists, "partial"), 0o755); err != nil {
		t.Fatal(err)
	}

	src := realLinuxSource{listsDir: lists}
	files, escaped, err := src.listListFiles()
	if err != nil {
		t.Fatal(err)
	}
	if escaped != 1 {
		t.Errorf("escaped = %d, want 1", escaped)
	}
	var paths []string
	for _, f := range files {
		paths = append(paths, filepath.Base(f.path))
		if !f.mtimeOK {
			t.Errorf("file %s missing mtime", f.path)
		}
	}
	if len(paths) != 2 || paths[0] != "a_Packages" || paths[1] != "b_Packages" {
		t.Errorf("files = %v, want [a_Packages b_Packages] only", paths)
	}
}

func TestRealLinuxSourceMarkersAndEvidence(t *testing.T) {
	root := t.TempDir()
	marker := filepath.Join(root, "reboot-required")
	src := realLinuxSource{markerPaths: []string{marker}}
	present, readable := src.rebootMarker()
	if present || !readable {
		t.Errorf("absent marker = %v/%v, want false/true", present, readable)
	}
	if err := os.WriteFile(marker, nil, 0o644); err != nil {
		t.Fatal(err)
	}
	present, readable = src.rebootMarker()
	if !present || !readable {
		t.Errorf("present marker = %v/%v, want true/true", present, readable)
	}

	dnfDir := filepath.Join(root, "dnf")
	dnfSrc := realLinuxSource{dnfDirs: []string{dnfDir}}
	if dnfSrc.dnfEvidence() {
		t.Errorf("dnf evidence true for missing dir")
	}
	if err := os.Mkdir(dnfDir, 0o755); err != nil {
		t.Fatal(err)
	}
	if !dnfSrc.dnfEvidence() {
		t.Errorf("dnf evidence false for existing dir")
	}

	// A regular file where a directory is expected is not
	// evidence.
	regFile := filepath.Join(root, "notdir")
	if err := os.WriteFile(regFile, nil, 0o644); err != nil {
		t.Fatal(err)
	}
	if (realLinuxSource{dnfDirs: []string{regFile}}).dnfEvidence() {
		t.Errorf("dnf evidence true for a regular file")
	}
}
