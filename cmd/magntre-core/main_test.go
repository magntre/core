package main

import (
	"crypto/mldsa"
	"crypto/rand"
	"crypto/x509"
	"encoding/pem"
	"math/big"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"testing/iotest"

	"github.com/magntre/core/internal/syntax"
)

func execute(stdin string, args ...string) (code int, stdout, stderr string) {
	var out, errs strings.Builder
	code = run(args, strings.NewReader(stdin), &out, &errs)
	return code, out.String(), errs.String()
}

func TestRunRefusesWithoutEchoingArguments(t *testing.T) {
	for name, args := range map[string][]string{
		"no command":                 nil,
		"unknown command":            {"unexpected-input"},
		"check without a file":       {"check"},
		"check with too much":        {"check", "a", "unexpected-input"},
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

		code := run([]string{command}, iotest.ErrReader(os.ErrClosed), &out, &errs)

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
