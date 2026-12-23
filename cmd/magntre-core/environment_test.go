package main

import (
	"crypto/fips140"
	"os"
	"os/exec"
	"strings"
	"testing"
)

func TestTheProcessIsRefusedByCheckAndServe(t *testing.T) {
	path := configuration(t, `{"issuer":"core.example","targets":[],"callers":[]}`)
	with := func(name, value string) process {
		running := quiet()
		running.getenv = func(asked string) string {
			if asked == name {
				return value
			}
			return ""
		}
		return running
	}
	fips := quiet()
	fips.fips = true

	for name, test := range map[string]struct {
		running process
		want    string
	}{
		"FIPS 140-3 mode": {fips, "FIPS 140-3"},
		"binary logging":  {with("GRPC_BINARY_LOG_FILTER", "*"), "GRPC_BINARY_LOG_FILTER is set"},
		"HTTP/2 debug":    {with("GODEBUG", "cpu.aes=off,http2debug=2"), "http2debug"},
	} {
		for _, command := range []string{"check", "serve"} {
			code, stdout, stderr := started(t, test.running, command, path)

			if code != 1 || stdout != "" || !strings.Contains(stderr, test.want) {
				t.Errorf("%s, %s: %d, %q, %q", name, command, code, stdout, stderr)
			}
		}
	}
	if code, _, stderr := started(t, with("GODEBUG", "cpu.aes=off"), "check", path); code != 0 {
		t.Errorf("another GODEBUG setting: %d, %q", code, stderr)
	}
}

func TestFIPSModeIsSeen(t *testing.T) {
	command := exec.CommandContext(t.Context(), os.Args[0], "-test.run=^TestRefusesInFIPSMode$", "-test.v")
	command.Env = append(command.Environ(), "GODEBUG=fips140=on", "GORACE=atexit_sleep_ms=0")
	output, err := command.CombinedOutput()
	if err != nil || !strings.Contains(string(output), "--- PASS: TestRefusesInFIPSMode") {
		t.Fatalf("%v\n%s", err, output)
	}
}

func TestRefusesInFIPSMode(t *testing.T) {
	if !fips140.Enabled() {
		t.Skip("TestFIPSModeIsSeen runs this in FIPS 140-3 mode")
	}

	if err := refuseProcess(host()); err == nil || !strings.Contains(err.Error(), "FIPS 140-3") {
		t.Errorf("%v", err)
	}
}
