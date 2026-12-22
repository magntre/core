package policy

import (
	"errors"
	"io"
	"os"
)

const writableByOthers = 0o022

func Load(path string) (*Policy, error) {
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
		return nil, errors.New("the configuration is not a regular file")
	}
	if info.Mode().Perm()&writableByOthers != 0 {
		return nil, errors.New("the configuration can be written by its group or others")
	}
	data, err := io.ReadAll(file)
	if err != nil {
		return nil, err
	}
	return Parse(data)
}
