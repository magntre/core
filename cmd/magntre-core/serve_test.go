package main

import (
	"context"
	"errors"
	"net"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"google.golang.org/grpc/test/bufconn"
)

func started(t *testing.T, running process, command, path string) (int, string, string) {
	t.Helper()
	ctx, cancel := context.WithCancel(t.Context())
	cancel()
	var out, errs strings.Builder
	code := run(ctx, []string{command, path}, strings.NewReader(""), &out, &errs, running)
	return code, out.String(), errs.String()
}

func configuration(t *testing.T, content string) string {
	t.Helper()
	path := filepath.Join(t.TempDir(), "policy.json")
	if err := os.WriteFile(path, []byte(content), 0o600); err != nil {
		t.Fatal(err)
	}
	return path
}

func TestServe(t *testing.T) {
	path, _ := serverConfiguration(t)
	listening := quiet()
	var asked string
	listening.listen = func(network, address string) (net.Listener, error) {
		asked = network + " " + address
		return bufconn.Listen(1), nil
	}

	code, stdout, stderr := started(t, listening, "serve", path)

	if code != 0 || stdout != "" || asked != "tcp 127.0.0.1:8443" {
		t.Errorf("%d, %q, %q, listened on %q", code, stdout, stderr, asked)
	}
	if !strings.Contains(stderr, `"msg":"serving"`) {
		t.Error(stderr)
	}

	listening.listen = func(string, string) (net.Listener, error) { return nil, errors.New("the address is taken") }
	if code, _, stderr := started(t, listening, "serve", path); code != 1 || !strings.Contains(stderr, "the address is taken") {
		t.Errorf("%d, %q", code, stderr)
	}
}

func TestServeRefuses(t *testing.T) {
	for name, test := range map[string]struct{ path, want string }{
		"no server member": {configuration(t, `{"issuer":"core.example","targets":[],"callers":[]}`), "server: serve needs this member"},
		"a refused file":   {configuration(t, "{}"), "issuer: must be"},
	} {
		code, stdout, stderr := started(t, quiet(), "serve", test.path)

		if code != 1 || stdout != "" || !strings.Contains(stderr, test.want) {
			t.Errorf("%s: %d, %q, %q", name, code, stdout, stderr)
		}
	}
}
