package files

import (
	"errors"
	"io"
	"io/fs"
	"os"
)

var (
	ErrNotRegular = errors.New("files: not a regular file")
	ErrMode       = errors.New("files: the mode of the file is refused")
)

func Read(path string, refused fs.FileMode) ([]byte, error) {
	file, err := os.Open(path)
	if err != nil {
		return nil, err
	}
	defer file.Close()
	info, err := file.Stat()
	if err != nil {
		return nil, err
	}
	if !info.Mode().IsRegular() {
		return nil, ErrNotRegular
	}
	if info.Mode().Perm()&refused != 0 {
		return nil, ErrMode
	}
	return io.ReadAll(file)
}
