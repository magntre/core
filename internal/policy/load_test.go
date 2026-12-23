package policy

import (
	"errors"
	"io/fs"
	"os"
	"path/filepath"
	"testing"
)

const (
	writable   = "the configuration can be written by its group or others"
	notRegular = "the configuration is not a regular file"
)

func TestLoad(t *testing.T) {
	for name, test := range map[string]struct {
		mode os.FileMode
		want string
	}{
		"private":          {0o600, ""},
		"readable by all":  {0o644, ""},
		"group can write":  {0o620, writable},
		"others can write": {0o602, writable},
	} {
		path := filepath.Join(t.TempDir(), "policy.json")
		if err := os.WriteFile(path, encode(t, configuration()), 0o600); err != nil {
			t.Fatal(err)
		}
		if err := os.Chmod(path, test.mode); err != nil {
			t.Fatal(err)
		}
		_, err := Load(path)
		if test.want == "" && err != nil || test.want != "" && (err == nil || err.Error() != test.want) {
			t.Errorf("%s: error = %v", name, err)
		}
	}
}

func TestLoadRefusesWhatIsNotAFile(t *testing.T) {
	if _, err := Load(t.TempDir()); err == nil || err.Error() != notRegular {
		t.Errorf("a directory: %v", err)
	}
	if _, err := Load(filepath.Join(t.TempDir(), "missing")); !errors.Is(err, fs.ErrNotExist) {
		t.Errorf("a missing file: %v", err)
	}
}
