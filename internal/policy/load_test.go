package policy

import (
	"os"
	"path/filepath"
	"testing"
)

func TestLoad(t *testing.T) {
	for name, test := range map[string]struct {
		mode    os.FileMode
		refused bool
	}{
		"private":          {0o600, false},
		"readable by all":  {0o644, false},
		"group can write":  {0o620, true},
		"others can write": {0o602, true},
	} {
		path := filepath.Join(t.TempDir(), "policy.json")
		if err := os.WriteFile(path, encode(t, configuration()), 0o600); err != nil {
			t.Fatal(err)
		}
		if err := os.Chmod(path, test.mode); err != nil {
			t.Fatal(err)
		}
		if _, err := Load(path); (err != nil) != test.refused {
			t.Errorf("%s: error = %v", name, err)
		}
	}
}

func TestLoadRefusesWhatIsNotAFile(t *testing.T) {
	for name, path := range map[string]string{
		"missing":   filepath.Join(t.TempDir(), "missing"),
		"directory": t.TempDir(),
	} {
		if _, err := Load(path); err == nil {
			t.Errorf("%s: accepted", name)
		}
	}
}
