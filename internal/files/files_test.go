package files

import (
	"errors"
	"io/fs"
	"os"
	"path/filepath"
	"testing"
)

func TestRead(t *testing.T) {
	for name, test := range map[string]struct {
		mode    fs.FileMode
		refused fs.FileMode
		want    error
	}{
		"nothing refused":            {0o666, 0, nil},
		"readable where only writes": {0o644, 0o022, nil},
		"group can write":            {0o620, 0o022, ErrMode},
		"others can write":           {0o602, 0o022, ErrMode},
		"group can read where none":  {0o640, 0o077, ErrMode},
		"the owner alone":            {0o400, 0o077, nil},
	} {
		path := filepath.Join(t.TempDir(), "file")
		if err := os.WriteFile(path, []byte("content"), 0o600); err != nil {
			t.Fatal(err)
		}
		if err := os.Chmod(path, test.mode); err != nil {
			t.Fatal(err)
		}
		data, err := Read(path, test.refused)
		if !errors.Is(err, test.want) || (err == nil) != (string(data) == "content") {
			t.Errorf("%s: %q, %v", name, data, err)
		}
	}
}

func TestReadRefusesWhatIsNotAFile(t *testing.T) {
	if _, err := Read(t.TempDir(), 0); !errors.Is(err, ErrNotRegular) {
		t.Errorf("a directory: %v", err)
	}
	if _, err := Read(filepath.Join(t.TempDir(), "missing"), 0); !errors.Is(err, fs.ErrNotExist) {
		t.Errorf("a missing file: %v", err)
	}
}
