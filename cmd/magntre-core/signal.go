package main

import (
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"slices"
	"strconv"
	"strings"
	"syscall"
)

type served struct {
	pid    int
	file   string
	handle handle
}

func askToReload(wanted string, running process) (string, error) {
	var asked os.FileInfo
	if wanted != "" {
		info, err := os.Stat(wanted)
		if err != nil {
			return "", err
		}
		asked = info
	}
	cores, err := runningCores(running)
	if err != nil {
		return "", err
	}
	defer func() {
		for _, core := range cores {
			core.handle.Release()
		}
	}()
	chosen := cores
	if asked != nil {
		chosen = slices.DeleteFunc(slices.Clone(cores), func(core served) bool { return !sameFile(core.file, asked) })
	}
	switch {
	case len(cores) == 0:
		return "", errors.New("no running core of this user and this program was found: run this as the user that runs the core, or send it SIGHUP")
	case len(chosen) == 0:
		return "", fmt.Errorf("no running core of this user serves %s:%s", wanted, listed(cores))
	case len(chosen) > 1 && asked == nil:
		return "", fmt.Errorf("several cores are running: name the file of one, or send SIGHUP to its process:%s", listed(chosen))
	case len(chosen) > 1:
		return "", fmt.Errorf("several cores serve %s: send SIGHUP to the process you mean:%s", wanted, listed(chosen))
	}
	core := chosen[0]
	_, digest, err := load(core.file)
	if err != nil {
		return "", fmt.Errorf("nothing was sent to process %d, whose file is refused:\n%w", core.pid, err)
	}
	if err := core.handle.Signal(syscall.SIGHUP); err != nil {
		return "", fmt.Errorf("process %d: %w", core.pid, err)
	}
	return fmt.Sprintf("sent SIGHUP to process %d, which serves %s with sha384 %s: its log says whether it applied the file", core.pid, core.file, digest), nil
}

func listed(cores []served) string {
	var lines strings.Builder
	for _, core := range cores {
		fmt.Fprintf(&lines, "\nprocess %d serves %s", core.pid, core.file)
	}
	return lines.String()
}

func runningCores(running process) ([]served, error) {
	self, err := os.Stat(filepath.Join(running.processes, "self", "exe"))
	if err != nil {
		return nil, fmt.Errorf("the processes of this system cannot be read, so send the core SIGHUP: %w", err)
	}
	entries, err := os.ReadDir(running.processes)
	if err != nil {
		return nil, err
	}
	var cores []served
	for _, entry := range entries {
		pid, err := strconv.Atoi(entry.Name())
		if err != nil {
			continue
		}
		directory := filepath.Join(running.processes, entry.Name())
		if _, serving := servedFile(directory); !serving {
			continue
		}
		held, err := running.find(pid)
		if err != nil {
			continue
		}
		file, serving := servedFile(directory)
		if serving && ownedBy(directory, running.user) && runs(directory, self) {
			cores = append(cores, served{pid, file, held})
		} else {
			held.Release()
		}
	}
	return cores, nil
}

func arguments(directory string) []string {
	data, err := os.ReadFile(filepath.Join(directory, "cmdline"))
	if err != nil {
		return nil
	}
	return strings.Split(strings.TrimSuffix(string(data), "\x00"), "\x00")
}

func servedFile(directory string) (string, bool) {
	given := arguments(directory)
	if len(given) != 3 || given[1] != "serve" {
		return "", false
	}
	if filepath.IsAbs(given[2]) {
		return given[2], true
	}
	from, err := os.Readlink(filepath.Join(directory, "cwd"))
	if err != nil {
		return "", false
	}
	return filepath.Join(from, given[2]), true
}

func ownedBy(directory string, user int) bool {
	data, err := os.ReadFile(filepath.Join(directory, "status"))
	if err != nil {
		return false
	}
	for line := range strings.Lines(string(data)) {
		if fields := strings.Fields(line); len(fields) == 5 && fields[0] == "Uid:" {
			return fields[2] == strconv.Itoa(user)
		}
	}
	return false
}

func runs(directory string, executable os.FileInfo) bool {
	info, err := os.Stat(filepath.Join(directory, "exe"))
	return err == nil && os.SameFile(info, executable)
}

func sameFile(path string, other os.FileInfo) bool {
	info, err := os.Stat(path)
	return err == nil && os.SameFile(info, other)
}
