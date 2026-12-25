package main

import (
	"context"
	"crypto/x509"
	"encoding/pem"
	"errors"
	"net"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"

	"google.golang.org/grpc/test/bufconn"

	"github.com/magntre/core/internal/certtest"
)

func servingInMemory(t *testing.T, path string) (process, *string, lines, func()) {
	t.Helper()
	listener := bufconn.Listen(1 << 16)
	running := quiet()
	running.listen = func(string, string) (net.Listener, error) { return listener, nil }
	dialled := new(string)
	running.dial = func(ctx context.Context, _, address string) (net.Conn, error) {
		*dialled = address
		return listener.DialContext(ctx)
	}
	logged := make(lines, 100)
	ctx, cancel := context.WithCancel(t.Context())
	done := make(chan int)
	go func() {
		done <- run(ctx, []string{"serve", path}, strings.NewReader(""), &strings.Builder{}, logged, running)
	}()
	stop := sync.OnceFunc(func() {
		cancel()
		<-done
	})
	t.Cleanup(stop)
	logged.await(t, `"msg":"serving"`)
	return running, dialled, logged, stop
}

func asked(t *testing.T, running process, path string) (int, string, string) {
	t.Helper()
	var out, errs strings.Builder
	code := run(t.Context(), []string{"status", path}, strings.NewReader(""), &out, &errs, running)
	return code, out.String(), errs.String()
}

func TestStatus(t *testing.T) {
	path, files := serverConfiguration(t)
	running, dialled, logged, stop := servingInMemory(t, path)
	if err := os.Remove(filepath.Join(files.directory, "server.key")); err != nil {
		t.Fatal(err)
	}

	code, stdout, stderr := asked(t, running, path)

	want := "ok: 127.0.0.1:8443 serves server.certificate, which expires " + files.server.Certificate.NotAfter.UTC().Format(time.RFC3339) + "\n"
	if code != 0 || stdout != want || stderr != "" || *dialled != "127.0.0.1:8443" {
		t.Errorf("%d, %q, %q, dialled %q", code, stdout, stderr, *dialled)
	}

	stop()
	for len(logged) > 0 {
		if line := <-logged; strings.Contains(line, "handshake") {
			t.Errorf("the core logged %q", line)
		}
	}
}

func TestStatusRefusesAnotherCertificate(t *testing.T) {
	path, files := serverConfiguration(t)
	running, _, _, _ := servingInMemory(t, path)
	renewed := certtest.Leaf(t, files.server.Key, files.root, x509.ExtKeyUsageServerAuth)
	block := pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: renewed.Certificate.Raw})
	if err := os.WriteFile(filepath.Join(files.directory, "server.pem"), block, 0o600); err != nil {
		t.Fatal(err)
	}

	code, stdout, stderr := asked(t, running, path)

	if code != 1 || stdout != "" || !strings.Contains(stderr, "presents another certificate than server.certificate") {
		t.Errorf("%d, %q, %q", code, stdout, stderr)
	}
}

func TestStatusFails(t *testing.T) {
	path, _ := serverConfiguration(t)
	unreadable, files := serverConfiguration(t)
	if err := os.Remove(filepath.Join(files.directory, "server.pem")); err != nil {
		t.Fatal(err)
	}
	refusing := quiet()
	refusing.dial = func(ctx context.Context, _, _ string) (net.Conn, error) {
		if deadline, set := ctx.Deadline(); !set || time.Until(deadline) > statusDeadline {
			t.Errorf("dialled with the deadline %v, %v", deadline, set)
		}
		return nil, net.UnknownNetworkError("nothing listens")
	}
	for name, test := range map[string]struct{ path, want string }{
		"no certificate":    {unreadable, "server.certificate: cannot be read"},
		"nothing listening": {path, "127.0.0.1:8443: unknown network nothing listens"},
		"no server member":  {configuration(t, `{"issuer":"core.example","targets":[],"callers":[]}`), "server: status needs this member"},
		"a refused file":    {configuration(t, "{}"), "issuer: must be"},
	} {
		code, stdout, stderr := asked(t, refusing, test.path)

		if code != 1 || stdout != "" || !strings.Contains(stderr, test.want) {
			t.Errorf("%s: %d, %q, %q", name, code, stdout, stderr)
		}
	}
}

func TestStatusRefusesAnExpiredCertificate(t *testing.T) {
	path, files := serverConfiguration(t)
	running, _, _, _ := servingInMemory(t, path)
	config, err := expecting(files.server.Certificate)
	if err != nil {
		t.Fatal(err)
	}
	config.Time = func() time.Time { return files.server.Certificate.NotAfter.Add(time.Second) }

	err = handshake(t.Context(), "127.0.0.1:8443", config, running)

	var invalid x509.CertificateInvalidError
	if !errors.As(err, &invalid) || invalid.Reason != x509.Expired {
		t.Error(err)
	}
}

func TestStatusAsksThisHost(t *testing.T) {
	for listen, want := range map[string]string{
		"0.0.0.0:8443":      "127.0.0.1:8443",
		"[::]:8443":         "[::1]:8443",
		"10.1.2.3:8443":     "10.1.2.3:8443",
		"core.example:8443": "core.example:8443",
	} {
		if got, err := local(listen); err != nil || got != want {
			t.Errorf("%s: %q, %v", listen, got, err)
		}
	}
}
