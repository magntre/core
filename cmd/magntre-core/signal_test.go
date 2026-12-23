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
	"testing"
)

const coreUser = 1000

type system struct {
	t          *testing.T
	processes  string
	program    string
	directory  string
	signalled  []int
	held       int
	refusal    error
	onFind     func(pid int)
	unfindable int
}

type held struct {
	system *system
	pid    int
}

func (h held) Signal(sent os.Signal) error {
	if sent != syscall.SIGHUP {
		h.system.t.Errorf("sent %v", sent)
	}
	if h.system.refusal != nil {
		return h.system.refusal
	}
	h.system.signalled = append(h.system.signalled, h.pid)
	return nil
}

func (h held) Release() error {
	h.system.held--
	return nil
}

func newSystem(t *testing.T) *system {
	t.Helper()
	s := &system{t: t, processes: t.TempDir(), directory: t.TempDir()}
	s.program = s.write("magntre-core", "program")
	s.link(s.program, "self", "exe")
	if err := os.Mkdir(filepath.Join(s.processes, "net"), 0o700); err != nil {
		t.Fatal(err)
	}
	return s
}

func (s *system) write(name, content string) string {
	s.t.Helper()
	path := filepath.Join(s.directory, name)
	if err := os.WriteFile(path, []byte(content), 0o600); err != nil {
		s.t.Fatal(err)
	}
	return path
}

func (s *system) file(name string) (string, []byte) {
	s.t.Helper()
	path := filepath.Join(s.directory, name)
	return path, save(s.t, path, document())
}

func (s *system) link(target string, names ...string) {
	s.t.Helper()
	path := filepath.Join(append([]string{s.processes}, names...)...)
	if err := os.MkdirAll(filepath.Dir(path), 0o700); err != nil {
		s.t.Fatal(err)
	}
	if err := os.Symlink(target, path); err != nil {
		s.t.Fatal(err)
	}
}

func (s *system) entry(pid int, name, content string) {
	s.t.Helper()
	directory := filepath.Join(s.processes, strconv.Itoa(pid))
	if err := os.MkdirAll(directory, 0o700); err != nil {
		s.t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(directory, name), []byte(content), 0o600); err != nil {
		s.t.Fatal(err)
	}
}

func (s *system) process(pid, user int, program string, args ...string) {
	s.t.Helper()
	s.entry(pid, "cmdline", strings.Join(args, "\x00")+"\x00")
	s.entry(pid, "status", fmt.Sprintf("Name:\tcore\nUid:\t%d\t%d\t%d\t%d\nGid:\t1\t1\t1\t1\n", user, user, user, user))
	if program != "" {
		s.link(program, strconv.Itoa(pid), "exe")
	}
	s.link(s.directory, strconv.Itoa(pid), "cwd")
}

func (s *system) core(pid int, file string) {
	s.t.Helper()
	s.process(pid, coreUser, s.program, "/magntre-core", "serve", file)
}

func (s *system) reload(args ...string) (int, string, string) {
	s.t.Helper()
	running := quiet()
	running.processes, running.user = s.processes, coreUser
	running.find = func(pid int) (handle, error) {
		if pid == s.unfindable {
			return nil, os.ErrProcessDone
		}
		if s.onFind != nil {
			s.onFind(pid)
		}
		s.held++
		return held{s, pid}, nil
	}
	var out, errs strings.Builder
	code := run(s.t.Context(), append([]string{"reload"}, args...), strings.NewReader(""), &out, &errs, running)
	if s.held != 0 {
		s.t.Errorf("%d handles not released", s.held)
	}
	return code, out.String(), errs.String()
}

func TestReloadSignalsTheCore(t *testing.T) {
	s := newSystem(t)
	file, data := s.file("config of the core.json")
	s.core(41, file)
	s.process(42, coreUser+1, s.program, "/magntre-core", "serve", file)
	s.process(43, coreUser, s.write("another-program", "other"), "/magntre-core", "serve", file)
	s.process(44, coreUser, "", "/magntre-core", "serve", file)
	s.process(45, coreUser, s.program, "/magntre-core", "check", file)
	s.entry(46, "cmdline", "")
	s.process(47, coreUser, s.program, "/magntre-core", "serve", file)
	s.unfindable = 47

	code, stdout, stderr := s.reload()

	want := fmt.Sprintf("sent SIGHUP to process 41, which serves %s with sha384 %s: its log says whether it applied the file\n", file, digestOfFile(data))
	if code != 0 || stdout != want || stderr != "" || !slices.Equal(s.signalled, []int{41}) {
		t.Errorf("%d, %q, %q, signalled %v", code, stdout, stderr, s.signalled)
	}
}

func TestReloadTellsCoresApartByTheirFiles(t *testing.T) {
	s := newSystem(t)
	first, _ := s.file("first.json")
	second, _ := s.file("second.json")
	s.core(41, first)
	s.core(42, "second.json")

	code, stdout, stderr := s.reload()

	want := fmt.Sprintf("process 41 serves %s\nprocess 42 serves %s\n", first, second)
	if code != 1 || stdout != "" || !strings.Contains(stderr, "several cores") || !strings.Contains(stderr, want) || s.signalled != nil {
		t.Errorf("%d, %q, %q, signalled %v", code, stdout, stderr, s.signalled)
	}

	code, stdout, stderr = s.reload(second)

	if code != 0 || !strings.Contains(stdout, "process 42, which serves "+second) || !slices.Equal(s.signalled, []int{42}) {
		t.Errorf("%d, %q, %q, signalled %v", code, stdout, stderr, s.signalled)
	}
}

func TestReloadSendsNothing(t *testing.T) {
	for name, test := range map[string]struct {
		arrange func(s *system, file string) []string
		want    string
	}{
		"no core": {func(*system, string) []string { return nil }, "no running core of this user"},
		"a core of another user": {func(s *system, file string) []string {
			s.process(41, 0, s.program, "/magntre-core", "serve", file)
			return nil
		}, "no running core of this user"},
		"a core that only started as this user": {func(s *system, file string) []string {
			s.core(41, file)
			s.entry(41, "status", fmt.Sprintf("Uid:\t%d\t%d\t%d\t%d\n", coreUser, coreUser+1, coreUser, coreUser))
			return nil
		}, "no running core of this user and this program was found"},
		"no core for the file": {func(s *system, file string) []string {
			other, _ := s.file("other.json")
			s.core(41, file)
			return []string{other}
		}, "other.json:\nprocess 41 serves "},
		"the same file twice": {func(s *system, file string) []string {
			s.core(41, file)
			s.core(42, file)
			return []string{file}
		}, "several cores serve "},
		"a process that changes once it is held": {func(s *system, file string) []string {
			s.core(41, file)
			s.onFind = func(int) { s.entry(41, "cmdline", "/bin/other\x00") }
			return nil
		}, "no running core of this user"},
		"a refused file": {func(s *system, file string) []string {
			s.core(41, file)
			s.write("config.json", `{"unexpected": 1}`)
			return nil
		}, "nothing was sent to process 41, whose file is refused:\nline 1: unknown member"},
		"a file that is not there": {func(s *system, file string) []string {
			s.core(41, file)
			return []string{file + ".missing"}
		}, "no such file"},
		"a signal that fails": {func(s *system, file string) []string {
			s.core(41, file)
			s.refusal = errors.New("operation not permitted")
			return nil
		}, "process 41: operation not permitted"},
		"no processes to read": {func(s *system, _ string) []string {
			s.processes = filepath.Join(s.directory, "none")
			return nil
		}, "send the core SIGHUP"},
	} {
		t.Run(name, func(t *testing.T) {
			s := newSystem(t)
			file, _ := s.file("config.json")
			args := test.arrange(s, file)

			code, stdout, stderr := s.reload(args...)

			if code != 1 || stdout != "" || !strings.Contains(stderr, test.want) || s.signalled != nil {
				t.Errorf("%d, %q, %q, signalled %v", code, stdout, stderr, s.signalled)
			}
		})
	}
}

func TestTheProcessesOfTheSystemAreReadAsTheyAreWritten(t *testing.T) {
	if got := arguments("/proc/self"); !slices.Equal(got, os.Args) {
		t.Errorf("%q, not %q", got, os.Args)
	}
	if !ownedBy("/proc/self", os.Geteuid()) || ownedBy("/proc/self", os.Geteuid()+1) {
		t.Error("the owner of this process is read wrongly")
	}
	path, err := os.Executable()
	if err != nil {
		t.Fatal(err)
	}
	executable, err := os.Stat(path)
	if err != nil || !runs("/proc/self", executable) || runs("/proc/1", executable) {
		t.Errorf("which processes run this program is read wrongly: %v", err)
	}
}
