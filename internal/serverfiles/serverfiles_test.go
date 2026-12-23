package serverfiles

import (
	"bytes"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/mldsa"
	"crypto/rand"
	"crypto/x509"
	"encoding/base64"
	"encoding/pem"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/magntre/core/internal/certtest"
	"github.com/magntre/core/internal/policy"
	"github.com/magntre/core/token"
)

type fixture struct {
	config                             policy.Server
	directory                          string
	serverRoot, callerRoot, server     certtest.Issued
	signingKey, retiringKey, serverKey *mldsa.PrivateKey
}

func key(t *testing.T) *mldsa.PrivateKey {
	t.Helper()
	return certtest.Key(t, mldsa.MLDSA87()).(*mldsa.PrivateKey)
}

func newFixture(t *testing.T) *fixture {
	t.Helper()
	f := &fixture{directory: t.TempDir(), signingKey: key(t), retiringKey: key(t), serverKey: key(t)}
	f.serverRoot = certtest.Root(t, key(t))
	f.callerRoot = certtest.Root(t, key(t))
	f.server = certtest.Leaf(t, f.serverKey, f.serverRoot, x509.ExtKeyUsageServerAuth)
	f.config = policy.Server{
		Listen:        "127.0.0.1:8443",
		Certificate:   f.write(t, "server.pem", certificates(f.server.TLS().Certificate...), 0o644),
		Key:           f.write(t, "server.key", private(t, f.serverKey), 0o600),
		CallerCAs:     f.write(t, "callers.pem", certificates(f.callerRoot.Certificate.Raw), 0o644),
		SigningKey:    f.write(t, "signing.key", private(t, f.signingKey), 0o400),
		PublishedKeys: []string{f.write(t, "retiring.pub", public(t, f.retiringKey.PublicKey()), 0o644)},
	}
	return f
}

func (f *fixture) write(t *testing.T, name string, content []byte, mode os.FileMode) string {
	t.Helper()
	path := filepath.Join(f.directory, name)
	if err := os.WriteFile(path, content, 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.Chmod(path, mode); err != nil {
		t.Fatal(err)
	}
	return path
}

func block(kind string, der []byte) []byte {
	return pem.EncodeToMemory(&pem.Block{Type: kind, Bytes: der})
}

func certificates(chain ...[]byte) []byte {
	var encoded []byte
	for _, der := range chain {
		encoded = append(encoded, block("CERTIFICATE", der)...)
	}
	return encoded
}

func private(t *testing.T, key any) []byte {
	t.Helper()
	der, err := x509.MarshalPKCS8PrivateKey(key)
	if err != nil {
		t.Fatal(err)
	}
	return block("PRIVATE KEY", der)
}

func public(t *testing.T, key any) []byte {
	t.Helper()
	der, err := x509.MarshalPKIXPublicKey(key)
	if err != nil {
		t.Fatal(err)
	}
	return block("PUBLIC KEY", der)
}

func TestLoad(t *testing.T) {
	f := newFixture(t)

	loaded, err := Load(f.config, time.Now())
	if err != nil {
		t.Fatal(err)
	}

	signing, retiring := token.KeyID(f.signingKey.PublicKey()), token.KeyID(f.retiringKey.PublicKey())
	if !slices.Equal(loaded.KeyIDs, []string{signing, retiring}) {
		t.Errorf("key ids %v", loaded.KeyIDs)
	}
	published, err := token.EncodeKeySet(f.signingKey.PublicKey(), f.retiringKey.PublicKey())
	if err != nil || !bytes.Equal(loaded.KeySet, published) {
		t.Errorf("key set %s, %v", loaded.KeySet, err)
	}
	places := []string{}
	for _, expiry := range loaded.Expiries {
		places = append(places, expiry.Place)
	}
	if want := []string{"server.certificate[0]", "server.certificate[1]", "server.callerCAs[0]"}; !slices.Equal(places, want) {
		t.Errorf("expiries of %v", places)
	}
	if !loaded.Expiries[0].At.Equal(f.server.Certificate.NotAfter) {
		t.Errorf("the certificate expires at %v", loaded.Expiries[0].At)
	}
	if len(loaded.TLS.Certificates) != 1 || !f.serverKey.Equal(loaded.TLS.Certificates[0].PrivateKey) {
		t.Error("TLS does not use the key of the server certificate")
	}
	if !loaded.TLS.ClientCAs.Equal(f.callerRoot.Pool()) {
		t.Error("TLS does not verify callers against the CA of callers")
	}
	signsWith(t, loaded.Signer, f.signingKey.PublicKey())
}

func signsWith(t *testing.T, signer *token.Signer, public *mldsa.PublicKey) {
	t.Helper()
	signed, _, err := signer.Sign(token.Claims{
		Issuer: "core.example", Audience: "records", Subject: "caller", Tenant: "tenant-a",
		Methods: []string{"/example.v1.RecordService/Get"}, IssuedAt: 1_800_000_000, Expires: 1_800_000_060,
	})
	if err != nil {
		t.Fatal(err)
	}
	input, encoded, _ := strings.CutLast(signed.Reveal(), ".")
	signature, err := base64.RawURLEncoding.DecodeString(encoded)
	if err != nil {
		t.Fatal(err)
	}
	if err := mldsa.Verify(public, []byte(input), signature, nil); err != nil {
		t.Errorf("the signer does not use the signing key: %v", err)
	}
}

func TestLoadRefuses(t *testing.T) {
	classical, err := ecdsa.GenerateKey(elliptic.P384(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	smaller := certtest.Key(t, mldsa.MLDSA65()).(*mldsa.PrivateKey)

	for name, test := range map[string]struct {
		change func(t *testing.T, f *fixture)
		later  time.Duration
		want   string
	}{
		"a missing file": {change: func(t *testing.T, f *fixture) {
			f.config.Key = filepath.Join(f.directory, "absent")
		}, want: "server.key: cannot be read"},
		"a directory": {change: func(t *testing.T, f *fixture) {
			f.config.CallerCAs = f.directory
		}, want: "server.callerCAs: is not a regular file"},
		"a key others can read": {change: func(t *testing.T, f *fixture) {
			f.config.SigningKey = f.write(t, "signing.key", private(t, f.signingKey), 0o640)
		}, want: "server.signingKey: has permissions"},
		"a certificate others can write": {change: func(t *testing.T, f *fixture) {
			f.config.Certificate = f.write(t, "server.pem", certificates(f.server.TLS().Certificate...), 0o666)
		}, want: "server.certificate: can be written"},
		"a published key others can write": {change: func(t *testing.T, f *fixture) {
			f.config.PublishedKeys[0] = f.write(t, "retiring.pub", public(t, f.retiringKey.PublicKey()), 0o664)
		}, want: "server.publishedKeys[0]: can be written"},
		"no PEM": {change: func(t *testing.T, f *fixture) {
			f.config.CallerCAs = f.write(t, "callers.pem", []byte("text"), 0o644)
		}, want: "server.callerCAs: must hold PEM blocks"},
		"a damaged block before a whole one": {change: func(t *testing.T, f *fixture) {
			damaged := append([]byte("-----BEGIN CERTIFICATE-----\n!\n"), certificates(f.callerRoot.Certificate.Raw)...)
			f.config.CallerCAs = f.write(t, "callers.pem", damaged, 0o644)
		}, want: "server.callerCAs: must hold PEM blocks"},
		"a key where a certificate belongs": {change: func(t *testing.T, f *fixture) {
			f.config.Certificate = f.config.Key
			f.write(t, "server.key", private(t, f.serverKey), 0o600)
		}, want: "server.certificate: must hold PEM blocks of the type CERTIFICATE"},
		"a block that is no certificate": {change: func(t *testing.T, f *fixture) {
			f.config.CallerCAs = f.write(t, "callers.pem", certificates([]byte("text")), 0o644)
		}, want: "server.callerCAs: holds a certificate that cannot be parsed"},
		"two keys in one file": {change: func(t *testing.T, f *fixture) {
			two := append(private(t, f.signingKey), private(t, f.retiringKey)...)
			f.config.SigningKey = f.write(t, "two.key", two, 0o600)
		}, want: "server.signingKey: must hold one PRIVATE KEY block"},
		"a classical private key": {change: func(t *testing.T, f *fixture) {
			f.config.SigningKey = f.write(t, "other.key", private(t, classical), 0o600)
		}, want: "server.signingKey: is not an ML-DSA-87 private key"},
		"an ML-DSA-65 private key": {change: func(t *testing.T, f *fixture) {
			f.config.Key = f.write(t, "other.key", private(t, smaller), 0o600)
		}, want: "server.key: is not an ML-DSA-87 private key"},
		"an ML-DSA-65 public key": {change: func(t *testing.T, f *fixture) {
			f.config.PublishedKeys[0] = f.write(t, "other.pub", public(t, smaller.PublicKey()), 0o644)
		}, want: "server.publishedKeys[0]: is not an ML-DSA-87 public key"},
		"the signing key published again": {change: func(t *testing.T, f *fixture) {
			f.config.PublishedKeys[0] = f.write(t, "again.pub", public(t, f.signingKey.PublicKey()), 0o644)
		}, want: "server.publishedKeys[0]: this key is published already"},
		"a key published twice": {change: func(t *testing.T, f *fixture) {
			f.config.PublishedKeys = append(f.config.PublishedKeys, f.config.PublishedKeys[0])
		}, want: "server.publishedKeys[1]: this key is published already"},
		"the key of another certificate": {change: func(t *testing.T, f *fixture) {
			f.config.Key = f.config.SigningKey
		}, want: "server.key: is not the key of the server certificate"},
		"a certificate for clients": {change: func(t *testing.T, f *fixture) {
			wrong := certtest.Leaf(t, f.serverKey, f.serverRoot, x509.ExtKeyUsageClientAuth)
			f.config.Certificate = f.write(t, "server.pem", certificates(wrong.TLS().Certificate...), 0o644)
		}, want: "server.certificate: the certificate's extended key usage"},
		"a weak caller CA": {change: func(t *testing.T, f *fixture) {
			weak := certtest.Root(t, smaller)
			f.config.CallerCAs = f.write(t, "callers.pem", certificates(f.callerRoot.Certificate.Raw, weak.Certificate.Raw), 0o644)
		}, want: "server.callerCAs[1]: the certificate's key is not ML-DSA-87"},
		"a caller CA that is no CA": {change: func(t *testing.T, f *fixture) {
			f.config.CallerCAs = f.write(t, "callers.pem", certificates(f.server.Certificate.Raw), 0o644)
		}, want: "server.callerCAs[0]: is not a CA certificate"},
		"one CA for both": {change: func(t *testing.T, f *fixture) {
			f.config.CallerCAs = f.write(t, "callers.pem", certificates(f.serverRoot.Certificate.Raw), 0o644)
		}, want: "server.certificate: chains to a CA of caller certificates"},
		"a server CA under a caller CA": {change: func(t *testing.T, f *fixture) {
			intermediate := certtest.Intermediate(t, key(t), f.callerRoot)
			under := certtest.Leaf(t, f.serverKey, intermediate, x509.ExtKeyUsageServerAuth)
			f.config.Certificate = f.write(t, "server.pem", certificates(under.TLS().Certificate...), 0o644)
		}, want: "server.certificate: chains to a CA of caller certificates"},
		"the TLS key signs tokens": {change: func(t *testing.T, f *fixture) {
			f.config.SigningKey = f.config.Key
		}, want: "server.signingKey: is also the key of server.certificate[0]"},
		"the key of the server CA signs tokens": {change: func(t *testing.T, f *fixture) {
			f.config.SigningKey = f.write(t, "ca.key", private(t, f.serverRoot.Key), 0o600)
		}, want: "server.signingKey: is also the key of server.certificate[1]"},
		"the key of a caller CA signs tokens": {change: func(t *testing.T, f *fixture) {
			f.config.SigningKey = f.write(t, "ca.key", private(t, f.callerRoot.Key), 0o600)
		}, want: "server.signingKey: is also the key of server.callerCAs[0]"},
		"the TLS key published": {change: func(t *testing.T, f *fixture) {
			f.config.PublishedKeys[0] = f.write(t, "tls.pub", public(t, f.serverKey.PublicKey()), 0o644)
		}, want: "server.publishedKeys[0]: is also the key of server.certificate[0]"},
		"the key of a caller CA published": {change: func(t *testing.T, f *fixture) {
			f.config.PublishedKeys[0] = f.write(t, "ca.pub", public(t, f.callerRoot.Certificate.PublicKey), 0o644)
		}, want: "server.publishedKeys[0]: is also the key of server.callerCAs[0]"},
		"the TLS key signs tokens and the caller CAs are missing": {change: func(t *testing.T, f *fixture) {
			f.config.SigningKey = f.config.Key
			f.config.CallerCAs = filepath.Join(f.directory, "absent")
		}, want: "server.signingKey: is also the key of server.certificate[0]"},
		"an expired certificate":      {later: 2 * time.Hour, want: "server.certificate[0]: expired at"},
		"a certificate not yet valid": {later: -2 * time.Hour, want: "server.certificate[0]: is not valid before"},
	} {
		t.Run(name, func(t *testing.T) {
			f := newFixture(t)
			if test.change != nil {
				test.change(t, f)
			}

			loaded, err := Load(f.config, time.Now().Add(test.later))

			if loaded != nil || err == nil || !strings.Contains(err.Error(), test.want) {
				t.Fatalf("%v", err)
			}
			if strings.Contains(err.Error(), f.directory) {
				t.Errorf("the error repeats a path: %v", err)
			}
		})
	}
}

func TestLoadReportsEveryProblem(t *testing.T) {
	f := newFixture(t)
	f.config.Key = filepath.Join(f.directory, "absent")
	f.config.SigningKey = f.config.Key

	_, err := Load(f.config, time.Now())

	if err == nil || !strings.Contains(err.Error(), "server.key:") || !strings.Contains(err.Error(), "server.signingKey:") {
		t.Errorf("%v", err)
	}
}
