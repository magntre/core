package main

import (
	"bytes"
	"os"
	"path/filepath"
	"testing"
)

func TestUnusableArgumentsEndWithTheSetupCode(t *testing.T) {
	notACertificate := filepath.Join(t.TempDir(), "ca.pem")
	if err := os.WriteFile(notACertificate, []byte("nothing"), 0o600); err != nil {
		t.Fatal(err)
	}
	for name, arguments := range map[string][]string{
		"nothing":          {},
		"help":             {"-h"},
		"unknown flag":     {"-nothing"},
		"missing CA file":  {"-target-ca", notACertificate + ".absent"},
		"no certificate":   {"-target-ca", notACertificate},
		"a stray argument": {"-target-ca", notACertificate, "stray"},
	} {
		var out, errorsTo bytes.Buffer
		if code := run(t.Context(), arguments, &out, &errorsTo); code != exitSetup {
			t.Errorf("%s: ended with %d", name, code)
		}
	}
}
