package main

import (
	"context"
	"crypto"
	"crypto/mldsa"
	"crypto/rand"
	"crypto/x509"
	"encoding/json/v2"
	"encoding/pem"
	"math/big"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"
	"testing/iotest"
	"time"

	"github.com/magntre/core/internal/certtest"
	"github.com/magntre/core/internal/serverfiles"
	"github.com/magntre/core/internal/syntax"
	"github.com/magntre/core/token"
)

func quiet() process {
	return process{
		getenv: func(string) string { return "" },
		notify: func(chan<- os.Signal, ...os.Signal) {},
		ignore: func(chan<- os.Signal) {},
	}
}

func execute(stdin string, args ...string) (code int, stdout, stderr string) {
	var out, errs strings.Builder
	code = run(context.Background(), args, strings.NewReader(stdin), &out, &errs, quiet())
	return code, out.String(), errs.String()
}

func TestRunRefusesWithoutEchoingArguments(t *testing.T) {
	for name, args := range map[string][]string{
		"no command":                 nil,
		"unknown command":            {"unexpected-input"},
		"check without a file":       {"check"},
		"check with too much":        {"check", "a", "unexpected-input"},
		"reload with too much":       {"reload", "a", "unexpected-input"},
		"a certificate as argument":  {"thumbprint", "unexpected-input"},
		"a secret given as argument": {"secret-digest", "unexpected-input"},
	} {
		t.Run(name, func(t *testing.T) {
			code, stdout, stderr := execute("", args...)

			if code != 2 || stdout != "" {
				t.Errorf("exit code = %d, stdout = %q", code, stdout)
			}
			if !strings.Contains(stderr, "usage:") || strings.Contains(stderr, "unexpected-input") {
				t.Errorf("stderr = %q", stderr)
			}
		})
	}
}

func TestSecretDigestPrintsOnlyTheDigest(t *testing.T) {
	secret := syntax.EncodeBase64(make([]byte, 32))

	for name, stdin := range map[string]string{"bare": secret, "line": secret + "\n", "windows line": secret + "\r\n"} {
		code, stdout, stderr := execute(stdin, "secret-digest")

		if code != 0 || stdout != syntax.SHA384([]byte(secret))+"\n" || stderr != "" {
			t.Errorf("%s: %d, %q, %q", name, code, stdout, stderr)
		}
	}
}

func TestCommandsRefuseBadInputWithoutEchoingIt(t *testing.T) {
	for _, command := range []string{"thumbprint", "secret-digest"} {
		code, stdout, stderr := execute("unexpected-input\nsecond line\n", command)

		if code != 1 || stdout != "" || stderr == "" || strings.Contains(stderr, "unexpected-input") {
			t.Errorf("%s: %d, %q, %q", command, code, stdout, stderr)
		}
	}
}

func TestCommandsReportAFailedRead(t *testing.T) {
	for _, command := range []string{"thumbprint", "secret-digest"} {
		var out, errs strings.Builder

		code := run(context.Background(), []string{command}, iotest.ErrReader(os.ErrClosed), &out, &errs, quiet())

		if code != 1 || out.String() != "" || !strings.Contains(errs.String(), os.ErrClosed.Error()) {
			t.Errorf("%s: %d, %q, %q", command, code, out.String(), errs.String())
		}
	}
}

func TestThumbprintPrintsTheValueForTheFile(t *testing.T) {
	key, err := mldsa.GenerateKey(mldsa.MLDSA87())
	if err != nil {
		t.Fatal(err)
	}
	template := &x509.Certificate{SerialNumber: big.NewInt(1), ExtKeyUsage: []x509.ExtKeyUsage{x509.ExtKeyUsageClientAuth}}
	der, err := x509.CreateCertificate(rand.Reader, template, template, key.Public(), key)
	if err != nil {
		t.Fatal(err)
	}

	encoded := string(pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der}))

	code, stdout, stderr := execute(encoded, "thumbprint")

	if code != 0 || stdout != syntax.SHA384(der)+"\n" || stderr != "" {
		t.Errorf("%d, %q, %q", code, stdout, stderr)
	}

	code, stdout, stderr = execute(encoded+strings.Repeat(" ", maxInputBytes), "thumbprint")

	if code != 1 || stdout != "" || !strings.Contains(stderr, "too long") {
		t.Errorf("too long: %d, %q, %q", code, stdout, stderr)
	}
}

func TestCheck(t *testing.T) {
	valid := `{"issuer":"core.example","targets":[],"callers":[]}`
	for name, test := range map[string]struct {
		content        string
		code           int
		stdout, stderr string
	}{
		"valid":   {valid, 0, "ok: targets 0, callers 0\n", ""},
		"refused": {"{}", 1, "", "issuer: must be"},
	} {
		path := filepath.Join(t.TempDir(), "policy.json")
		if err := os.WriteFile(path, []byte(test.content), 0o600); err != nil {
			t.Fatal(err)
		}

		code, stdout, stderr := execute("", "check", path)

		if code != test.code || stdout != test.stdout || !strings.Contains(stderr, test.stderr) {
			t.Errorf("%s: %d, %q, %q", name, code, stdout, stderr)
		}
	}
}

func TestDescribeSaysWhatHasExpired(t *testing.T) {
	now := time.Date(2030, 1, 2, 0, 0, 0, 0, time.UTC)
	files := &serverfiles.Loaded{KeyIDs: []string{"one", "two"}, Expiries: []serverfiles.Expiry{
		{Place: "server.callerCAs[0]", At: now.Add(-24 * time.Hour)},
		{Place: "server.callerCAs[1]", At: now.Add(24 * time.Hour)},
	}}

	got := describe(files, now)

	want := []string{
		"signing key one",
		"published key two",
		"server.callerCAs[0] expired 2030-01-01T00:00:00Z",
		"server.callerCAs[1] expires 2030-01-03T00:00:00Z",
	}
	if !slices.Equal(got, want) {
		t.Errorf("%q", got)
	}
}

type written struct {
	directory  string
	signingKey crypto.Signer
	server     certtest.Issued
	callers    certtest.Issued
	root       certtest.Issued
}

func serverConfiguration(t *testing.T) (string, written) {
	t.Helper()
	directory := t.TempDir()
	write := func(name, kind string, der []byte) string {
		path := filepath.Join(directory, name)
		if err := os.WriteFile(path, pem.EncodeToMemory(&pem.Block{Type: kind, Bytes: der}), 0o600); err != nil {
			t.Fatal(err)
		}
		return path
	}
	private := func(key crypto.Signer) []byte {
		der, err := x509.MarshalPKCS8PrivateKey(key)
		if err != nil {
			t.Fatal(err)
		}
		return der
	}
	serverKey, signingKey := certtest.Key(t, mldsa.MLDSA87()), certtest.Key(t, mldsa.MLDSA87())
	root := certtest.Root(t, certtest.Key(t, mldsa.MLDSA87()))
	server := certtest.Leaf(t, serverKey, root, x509.ExtKeyUsageServerAuth)
	callers := certtest.Root(t, certtest.Key(t, mldsa.MLDSA87()))
	configuration, err := json.Marshal(map[string]any{
		"issuer": "core.example", "targets": []any{}, "callers": []any{},
		"server": map[string]any{
			"listen":      "127.0.0.1:8443",
			"certificate": write("server.pem", "CERTIFICATE", server.Certificate.Raw),
			"key":         write("server.key", "PRIVATE KEY", private(serverKey)),
			"callerCAs":   write("callers.pem", "CERTIFICATE", callers.Certificate.Raw),
			"signingKey":  write("signing.key", "PRIVATE KEY", private(signingKey)),
		},
	})
	if err != nil {
		t.Fatal(err)
	}
	path := filepath.Join(directory, "policy.json")
	if err := os.WriteFile(path, configuration, 0o600); err != nil {
		t.Fatal(err)
	}
	return path, written{directory, signingKey, server, callers, root}
}

func TestCheckReadsTheServerFiles(t *testing.T) {
	path, files := serverConfiguration(t)
	directory, signingKey, server, callers := files.directory, files.signingKey, files.server, files.callers

	code, stdout, stderr := execute("", "check", path)

	public := signingKey.Public().(*mldsa.PublicKey)
	want := "ok: targets 0, callers 0\n" +
		"signing key " + token.KeyID(public) + "\n" +
		"server.certificate[0] expires " + server.Certificate.NotAfter.UTC().Format(time.RFC3339) + "\n" +
		"server.callerCAs[0] expires " + callers.Certificate.NotAfter.UTC().Format(time.RFC3339) + "\n"
	if code != 0 || stdout != want || stderr != "" {
		t.Errorf("%d, %q, %q", code, stdout, stderr)
	}

	if err := os.Remove(filepath.Join(directory, "signing.key")); err != nil {
		t.Fatal(err)
	}
	code, stdout, stderr = execute("", "check", path)
	if code != 1 || stdout != "" || !strings.Contains(stderr, "server.signingKey: cannot be read") {
		t.Errorf("without the signing key: %d, %q, %q", code, stdout, stderr)
	}
}
