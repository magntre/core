package policy

import (
	"errors"

	"github.com/magntre/core/internal/files"
)

const writableByOthers = 0o022

func Load(path string) (*Policy, error) {
	data, err := Read(path)
	if err != nil {
		return nil, err
	}
	return Parse(data)
}

func Read(path string) ([]byte, error) {
	data, err := files.Read(path, writableByOthers)
	switch {
	case errors.Is(err, files.ErrNotRegular):
		return nil, errors.New("the configuration is not a regular file")
	case errors.Is(err, files.ErrMode):
		return nil, errors.New("the configuration can be written by its group or others")
	case err != nil:
		return nil, err
	}
	return data, nil
}
