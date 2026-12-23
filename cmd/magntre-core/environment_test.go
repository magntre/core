package main

import (
	"crypto/fips140"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
)

func TestCheckRefusesTheProcess(t *testing.T) {
	path := filepath.Join(t.TempDir(), "policy.json")
	if err := os.WriteFile(path, []byte(`{"issuer":"core.example","targets":[],"callers":[]}`), 0o600); err != nil {
		t.Fatal(err)
	}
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
		code    int
		want    string
	}{
		"FIPS 140-3 mode": {fips, 1, "FIPS 140-3"},
		"binary logging":  {with("GRPC_BINARY_LOG_FILTER", "*"), 1, "GRPC_BINARY_LOG_FILTER is set"},
		"HTTP/2 debug":    {with("GODEBUG", "cpu.aes=off,http2debug=2"), 1, "http2debug"},
		"another setting": {with("GODEBUG", "cpu.aes=off"), 0, ""},
	} {
		var out, errs strings.Builder

		code := run([]string{"check", path}, strings.NewReader(""), &out, &errs, test.running)

		if code != test.code || (code != 0 && out.String() != "") || !strings.Contains(errs.String(), test.want) {
			t.Errorf("%s: %d, %q, %q", name, code, out.String(), errs.String())
		}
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
